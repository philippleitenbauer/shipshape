"""Applying updates: compose projects, plain containers, health verification, rollback, self-update."""
from __future__ import annotations

import copy
import logging
import re
import shlex
import time
from typing import Callable, Protocol

from docker.errors import APIError, NotFound

from ..core.refs import parse
from ..core.util import short_digest
from .compose import ComposeError, ComposeRunner, base_args
from .dockerapi import DockerHost

log = logging.getLogger("shipshape.updater")
_ANON_VOLUME = re.compile(r"^[0-9a-f]{64}$")


class UpdateError(Exception):
    def __init__(self, message: str, rolled_back: bool = False):
        super().__init__(message)
        self.rolled_back = rolled_back


class Ctx(Protocol):
    def log(self, msg: str) -> None: ...
    def progress(self, msg: str) -> None: ...


# ================================================================== pulling
def pull_image(docker: DockerHost, ref: str, auth: dict | None, ctx: Ctx) -> str | None:
    """Pull ref and return the resulting local image id."""
    p = parse(ref)
    if not p:
        raise UpdateError(f"cannot pull {ref!r}: not a registry reference")
    repo, tag = _split_repo_tag(ref)
    if p.digest:
        tag = p.digest  # the engine accepts a digest in the tag parameter
    ctx.log(f"Pulling {ref}")
    last_status = ""
    errors = []
    try:
        for ev in docker.api.pull(repo, tag=tag, stream=True, decode=True, auth_config=auth):
            if "error" in ev:
                errors.append(ev.get("error"))
            status = ev.get("status") or ""
            if status.startswith(("Digest:", "Status:")) and status != last_status:
                ctx.log("  " + status)
                last_status = status
    except APIError as e:
        raise UpdateError(f"pull failed: {e.explanation or e}") from e
    if errors:
        raise UpdateError("pull failed: " + "; ".join(str(e) for e in errors[:3]))
    return docker.image_id_for(ref)


# ================================================================== health verification
def wait_healthy(docker: DockerHost, cid: str, timeout: int, stable: int, ctx: Ctx) -> tuple[bool, str]:
    start = time.time()
    running_since: float | None = None
    restarts0: int | None = None
    health = None
    last_note = ""
    while time.time() - start < timeout:
        try:
            info = docker.api.inspect_container(cid)
        except NotFound:
            return False, "container disappeared"
        st = info.get("State") or {}
        rc = info.get("RestartCount", 0)
        if restarts0 is None:
            restarts0 = rc
        status = st.get("Status")
        health = (st.get("Health") or {}).get("Status")
        if status in ("exited", "dead"):
            return False, f"container stopped (exit code {st.get('ExitCode')}){_last_logs(docker, cid)}"
        if st.get("Restarting") or rc > restarts0:
            return False, f"container is restarting (crash loop){_last_logs(docker, cid)}"
        if health == "unhealthy":
            logs = (st.get("Health") or {}).get("Log") or []
            detail = (logs[-1].get("Output") or "").strip()[-300:] if logs else ""
            return False, f"healthcheck reports unhealthy {detail}".strip()
        if status == "running":
            if health == "healthy":
                return True, "healthy"
            if health is None:
                running_since = running_since or time.time()
                if time.time() - running_since >= stable:
                    return True, f"running for {stable}s without restarts"
            note = f"waiting ({health or 'running'})"
            if note != last_note:
                ctx.progress(note)
                last_note = note
        time.sleep(2)
    if health == "starting":
        return False, f"healthcheck still 'starting' after {timeout}s"
    return False, f"not stable within {timeout}s"


def _last_logs(docker: DockerHost, cid: str, lines: int = 8) -> str:
    try:
        out = docker.api.logs(cid, stdout=True, stderr=True, tail=lines).decode("utf-8", errors="replace").strip()
        return f"\n--- last log lines ---\n{out}" if out else ""
    except Exception:  # noqa: BLE001
        return ""


# ================================================================== recreate (plain containers)
def build_create_payload(inspect: dict, old_image: dict | None, ref: str) -> tuple[dict, list[tuple[str, dict]]]:
    """Build a /containers/create payload that reproduces `inspect` on a new image.

    Values that only exist because the *old image* defined them (env, labels, cmd,
    entrypoint, exposed ports, volumes, workdir, user, healthcheck) are dropped so the
    new image's defaults apply - otherwise e.g. an image's VERSION env var would be
    frozen at the old value.  Anonymous volumes are re-attached so data survives.
    Returns (payload, extra_networks) where extra networks are connected after create.
    """
    cfg = copy.deepcopy(inspect.get("Config") or {})
    hc = copy.deepcopy(inspect.get("HostConfig") or {})
    cid = inspect.get("Id", "")
    netmode = hc.get("NetworkMode") or "default"
    img_cfg = (old_image or {}).get("Config") or {}
    cfg["Image"] = ref

    if old_image:
        img_env = set(img_cfg.get("Env") or [])
        cfg["Env"] = [e for e in cfg.get("Env") or [] if e not in img_env]
        img_labels = img_cfg.get("Labels") or {}
        cfg["Labels"] = {k: v for k, v in (cfg.get("Labels") or {}).items() if img_labels.get(k) != v}
        for key in ("Cmd", "Entrypoint", "WorkingDir", "User", "Healthcheck", "StopSignal", "Shell", "OnBuild"):
            if key in cfg and cfg.get(key) == img_cfg.get(key):
                cfg.pop(key, None)
        for key in ("ExposedPorts", "Volumes"):
            img = img_cfg.get(key) or {}
            remaining = {k: v for k, v in (cfg.get(key) or {}).items() if k not in img}
            cfg[key] = remaining or None

    # docker assigns the short container id as hostname unless one was given
    if cfg.get("Hostname") and cid.startswith(cfg["Hostname"]):
        cfg.pop("Hostname", None)
    if netmode == "host" or netmode.startswith("container:"):
        for key in ("Hostname", "Domainname", "ExposedPorts", "MacAddress"):
            cfg.pop(key, None)
        if netmode.startswith("container:"):
            hc.pop("PortBindings", None)
            hc.pop("Dns", None)
            hc.pop("DnsOptions", None)
            hc.pop("DnsSearch", None)
            hc.pop("ExtraHosts", None)
            hc["PublishAllPorts"] = False

    # re-attach anonymous volumes (compose does the same) so their data is not orphaned
    explicit_targets = set()
    for b in hc.get("Binds") or []:
        parts = b.split(":")
        if len(parts) >= 2:
            explicit_targets.add(parts[1])
    for m in hc.get("Mounts") or []:
        explicit_targets.add(m.get("Target"))
    anon_mounts = []
    for m in inspect.get("Mounts") or []:
        if m.get("Type") == "volume" and _ANON_VOLUME.match(m.get("Name") or "") and m.get("Destination") not in explicit_targets:
            anon_mounts.append({"Type": "volume", "Source": m["Name"], "Target": m["Destination"], "ReadOnly": not m.get("RW", True)})
    if anon_mounts:
        hc["Mounts"] = (hc.get("Mounts") or []) + anon_mounts
        if cfg.get("Volumes"):
            for am in anon_mounts:
                cfg["Volumes"].pop(am["Target"], None)
            cfg["Volumes"] = cfg["Volumes"] or None

    networking: dict = {}
    extra: list[tuple[str, dict]] = []
    if netmode not in ("host", "none") and not netmode.startswith("container:"):
        nets = (inspect.get("NetworkSettings") or {}).get("Networks") or {}
        endpoints = {}
        for name, ep in nets.items():
            conf: dict = {}
            if ep.get("IPAMConfig"):
                conf["IPAMConfig"] = ep["IPAMConfig"]
            if ep.get("Links"):
                conf["Links"] = ep["Links"]
            aliases = [a for a in ep.get("Aliases") or [] if not (cid.startswith(a) and len(a) >= 12)]
            if aliases and name != "bridge":
                conf["Aliases"] = aliases
            if ep.get("DriverOpts"):
                conf["DriverOpts"] = ep["DriverOpts"]
            endpoints[name] = conf
        primary = netmode if netmode in endpoints else ("bridge" if netmode == "default" and "bridge" in endpoints else None)
        if primary is None and endpoints:
            primary = next(iter(endpoints))
        if primary:
            networking = {"EndpointsConfig": {primary: endpoints[primary]}}
            extra = [(n, c) for n, c in endpoints.items() if n != primary]

    payload = dict(cfg)
    payload["HostConfig"] = hc
    if networking:
        payload["NetworkingConfig"] = networking
    return payload, extra


def _connect_extra(docker: DockerHost, cid: str, extra: list[tuple[str, dict]]) -> None:
    for name, conf in extra:
        ipam = conf.get("IPAMConfig") or {}
        docker.api.connect_container_to_network(
            cid, name,
            aliases=conf.get("Aliases"),
            links=[tuple(lnk.split(":", 1)) for lnk in conf.get("Links") or [] if ":" in lnk] or None,
            ipv4_address=ipam.get("IPv4Address") or None,
            ipv6_address=ipam.get("IPv6Address") or None,
            link_local_ips=ipam.get("LinkLocalIPs") or None,
            driver_opt=conf.get("DriverOpts"),
        )


def dependents_of(docker: DockerHost, inspect: dict) -> list[dict]:
    """Containers sharing this container's network namespace (network_mode: container:X / service:X)."""
    cid, name = inspect["Id"], (inspect.get("Name") or "").lstrip("/")
    out = []
    for c in docker.list_containers():
        nm = (c.get("HostConfig") or {}).get("NetworkMode") or ""
        if nm in (f"container:{cid}", f"container:{name}") and c["Id"] != cid:
            out.append(c)
    return out


def recreate_container(docker: DockerHost, cid: str, ref: str, ctx: Ctx, verify_timeout: int = 120,
                       stable_seconds: int = 15, rollback: bool = True, network_mode: str | None = None,
                       handle_dependents: bool = True) -> dict:
    """Recreate a container from (an updated) image with identical configuration.

    Old container is stopped and renamed, the new one created and verified.  On failure
    the new container is removed and the old one renamed back and restarted.
    """
    api = docker.api
    old = api.inspect_container(cid)
    name = (old.get("Name") or "").lstrip("/")
    if (old.get("HostConfig") or {}).get("AutoRemove"):
        raise UpdateError(f"{name} was started with --rm (auto-remove); it can not be recreated safely")
    was_running = bool((old.get("State") or {}).get("Running"))
    old_image = docker.inspect_image(old["Image"])
    if old_image is None:
        ctx.log("  warning: the old image is gone, image defaults can not be separated from container settings")
    payload, extra = build_create_payload(old, old_image, ref)
    if network_mode:
        payload["HostConfig"]["NetworkMode"] = network_mode
    deps = dependents_of(docker, old) if handle_dependents else []
    stop_timeout = int((old.get("Config") or {}).get("StopTimeout") or 10)
    backup_name = f"{name}-shipshape-old-{int(time.time())}"

    if was_running:
        ctx.log(f"Stopping {name}")
        api.stop(cid, timeout=max(10, stop_timeout))
    api.rename(cid, backup_name)
    new_id = None

    def restore(reason: str) -> None:
        ctx.log(f"Rolling back {name}: {reason}")
        if new_id:
            try:
                api.remove_container(new_id, force=True, v=False)
            except Exception as e:  # noqa: BLE001
                ctx.log(f"  could not remove new container: {e}")
        api.rename(cid, name)
        if was_running:
            api.start(cid)
            ok, msg = wait_healthy(docker, cid, max(30, verify_timeout // 2), min(stable_seconds, 10), ctx)
            ctx.log(f"  previous container restored ({msg})")

    try:
        ctx.log(f"Creating new container {name} from {ref}")
        created = api.create_container_from_config(payload, name=name)
        new_id = created["Id"]
        for w in created.get("Warnings") or []:
            ctx.log(f"  docker warning: {w}")
        _connect_extra(docker, new_id, extra)
        if was_running:
            api.start(new_id)
            ok, msg = wait_healthy(docker, new_id, verify_timeout, stable_seconds, ctx)
            if not ok:
                if rollback:
                    restore(msg)
                    raise UpdateError(f"{name}: verification failed - {msg}", rolled_back=True)
                ctx.log(f"  verification failed ({msg}) - rollback disabled, keeping new container")
            else:
                ctx.log(f"  {name} verified: {msg}")
    except UpdateError:
        raise
    except Exception as e:  # noqa: BLE001
        try:
            restore(str(e))
        except Exception as e2:  # noqa: BLE001
            raise UpdateError(f"{name}: update failed ({e}) AND rollback failed ({e2}). "
                              f"The previous container is kept as '{backup_name}'.") from e2
        raise UpdateError(f"{name}: update failed - {e}", rolled_back=True) from e

    try:
        api.remove_container(cid, v=False, force=True)
    except Exception as e:  # noqa: BLE001
        ctx.log(f"  note: could not remove old container {backup_name}: {e}")

    for d in deps:
        dname = (d.get("Name") or "").lstrip("/")
        ctx.log(f"Recreating dependent {dname} (shares the network namespace of {name})")
        try:
            recreate_container(docker, d["Id"], (d.get("Config") or {}).get("Image"), ctx, verify_timeout,
                               stable_seconds, rollback, network_mode=f"container:{new_id}", handle_dependents=False)
        except UpdateError as e:
            ctx.log(f"  dependent {dname}: {e}")
    return {"container": name, "new_id": new_id, "old_image": old["Image"]}


# ================================================================== compose projects
def update_compose(
    docker: DockerHost,
    runner: ComposeRunner,
    project: dict,
    containers: list[dict],
    services: list[str] | None,
    auth_for: Callable[[str], dict | None],
    ctx: Ctx,
    verify_timeout: int = 120,
    stable_seconds: int = 15,
    rollback: bool = True,
    rebuild: bool = False,
) -> dict:
    """Update services of a compose project: pull, `up -d --no-deps`, verify, roll back on failure."""
    by_service: dict[str, list[dict]] = {}
    for c in containers:
        if c.get("service"):
            by_service.setdefault(c["service"], []).append(c)
    targets = [s for s in (services or list(by_service)) if s in by_service]
    if not targets:
        raise UpdateError("no matching services with containers in this project")
    svc_info = project.get("services") or {}
    plan: dict[str, dict] = {}
    for svc in targets:
        first = by_service[svc][0]
        ref = (svc_info.get(svc) or {}).get("image") or first["image_ref"]
        plan[svc] = {"ref": ref, "old_ids": {c["image_id"] for c in by_service[svc]}, "build": (svc_info.get(svc) or {}).get("build")}

    changed: list[str] = []
    if rebuild:
        build_svcs = [s for s in targets if plan[s]["build"]]
        if build_svcs:
            ctx.progress("Rebuilding images (pulling fresh base images)")
            code = runner.run(project, ["build", "--pull", *build_svcs], ctx.log)
            if code != 0:
                raise UpdateError(f"compose build failed (exit {code})")
    for svc in targets:
        info = plan[svc]
        ref = info["ref"]
        p = parse(ref)
        if info["build"] and not rebuild:
            ctx.log(f"{svc}: built locally from a Dockerfile - skipped (use 'Rebuild' to rebuild with fresh base images)")
            continue
        if not info["build"]:
            if not p:
                ctx.log(f"{svc}: image {ref!r} is not a registry reference - skipped")
                continue
            if p.digest:
                ctx.log(f"{svc}: pinned by digest ({short_digest(p.digest)}) - skipped")
                continue
            ctx.progress(f"Pulling {ref}")
            try:
                new_id = pull_image(docker, ref, auth_for(ref), ctx)
            except UpdateError as e:
                raise UpdateError(f"{svc}: {e}") from e
        else:
            new_id = docker.image_id_for(ref) if ref else None
        info["new_id"] = new_id
        if new_id and (info["old_ids"] - {new_id}):
            changed.append(svc)
            ctx.log(f"{svc}: new image {short_digest(new_id)} (was {', '.join(short_digest(i) for i in info['old_ids'])})")
        else:
            ctx.log(f"{svc}: already running the newest image")

    if not changed:
        return {"changed": [], "message": "everything already up to date"}

    ctx.progress(f"Recreating {', '.join(changed)}")
    code = runner.run(project, ["up", "-d", "--no-deps", *changed], ctx.log)
    failure = None
    if code != 0:
        failure = f"docker compose up failed (exit {code})"
    else:
        for svc in changed:
            for c in _service_containers(docker, project["name"], svc):
                ok, msg = wait_healthy(docker, c["Id"], verify_timeout, stable_seconds, ctx)
                cname = c.get("Names", ["?"])[0].lstrip("/")
                if not ok:
                    failure = f"{cname}: {msg}"
                    break
                ctx.log(f"  {cname} verified: {msg}")
            if failure:
                break

    if failure:
        if not rollback:
            raise UpdateError(failure + " (rollback disabled)")
        ctx.log(f"Update failed: {failure}")
        ctx.progress("Rolling back")
        rolled = _compose_rollback(docker, runner, project, plan, changed, ctx)
        raise UpdateError(f"{failure} - " + ("rolled back to the previous images" if rolled else "ROLLBACK FAILED, check the project"),
                          rolled_back=rolled)

    _repair_netns_dependents(docker, runner, project, ctx, verify_timeout, stable_seconds)
    return {"changed": changed, "old_images": sorted({i for s in changed for i in plan[s]["old_ids"]})}


def _service_containers(docker: DockerHost, project: str, service: str) -> list[dict]:
    return docker.api.containers(all=True, filters={"label": [f"com.docker.compose.project={project}",
                                                             f"com.docker.compose.service={service}"]})


def _compose_rollback(docker: DockerHost, runner: ComposeRunner, project: dict, plan: dict, changed: list[str], ctx: Ctx) -> bool:
    try:
        for svc in changed:
            ref = plan[svc]["ref"]
            old_ids = list(plan[svc]["old_ids"])
            if not old_ids or not ref or plan[svc].get("build"):
                continue
            repo, tag = _split_repo_tag(ref)
            ctx.log(f"Re-tagging previous image {short_digest(old_ids[0])} as {repo}:{tag}")
            docker.api.tag(old_ids[0], repo, tag=tag, force=True)
        code = runner.run(project, ["up", "-d", "--no-deps", "--pull", "never", *changed], ctx.log)
        if code != 0:
            code = runner.run(project, ["up", "-d", "--no-deps", *changed], ctx.log)
        return code == 0
    except (APIError, ComposeError, OSError) as e:
        ctx.log(f"Rollback error: {e}")
        return False


def _split_repo_tag(ref: str) -> tuple[str, str]:
    base = ref.split("@")[0]
    last = base.rsplit("/", 1)[-1]
    if ":" in last:
        repo, tag = base.rsplit(":", 1)
        return repo, tag
    return base, "latest"


def _repair_netns_dependents(docker: DockerHost, runner: ComposeRunner, project: dict, ctx: Ctx,
                             verify_timeout: int, stable_seconds: int) -> None:
    """Containers whose network namespace pointed at a container that no longer exists are broken."""
    try:
        all_c = docker.list_containers()
    except Exception:  # noqa: BLE001
        return
    ids = {c["Id"] for c in all_c}
    names = {(c.get("Name") or "").lstrip("/") for c in all_c}
    for c in all_c:
        nm = (c.get("HostConfig") or {}).get("NetworkMode") or ""
        if not nm.startswith("container:"):
            continue
        target = nm.split(":", 1)[1]
        if target in ids or target in names:
            continue
        labels = (c.get("Config") or {}).get("Labels") or {}
        cname = (c.get("Name") or "").lstrip("/")
        if labels.get("com.docker.compose.project") == project["name"] and labels.get("com.docker.compose.service"):
            svc = labels["com.docker.compose.service"]
            ctx.log(f"{cname} shared the network of a recreated container - recreating it")
            runner.run(project, ["up", "-d", "--no-deps", "--force-recreate", svc], ctx.log)
        else:
            ctx.log(f"warning: {cname} uses network_mode {nm} which no longer exists - recreate it manually")


# ================================================================== self update
def self_update_command(project: dict | None, service: str | None, rebuild: bool) -> list[str]:
    """Shell command for the detached helper that restarts Shipshape on its new image."""
    if project and service:
        base = shlex.join(["docker", *base_args(project)])
        parts = ["sleep 5"]
        if rebuild:
            parts.append(f"{base} build --pull {shlex.quote(service)}")
        # after a rebuild force the recreate: an unchanged image would otherwise leave the
        # container alone and the job could not tell "nothing to do" from "helper failed"
        recreate = " --force-recreate" if rebuild else ""
        parts.append(f"{base} up -d --no-deps{recreate} {shlex.quote(service)}")
        return ["sh", "-c", " && ".join(parts)]
    raise ValueError("compose project required")
