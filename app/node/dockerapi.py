"""Docker daemon access: connection, self-detection, discovery and helper containers."""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from typing import Any

import docker
from docker import types as dtypes
from docker.errors import APIError, DockerException, ImageNotFound, NotFound

from ..core.policy import LABEL_HELPER, LABEL_SELF
from ..core.util import parse_iso

log = logging.getLogger("shipshape.docker")

SOCKET_CANDIDATES = ("/var/run/docker.sock", "/run/docker.sock", "/var/run/system-docker.sock")
_HEX64 = re.compile(r"[0-9a-f]{64}")


class DockerUnavailable(RuntimeError):
    pass


def _default_base_url() -> str | None:
    if os.environ.get("DOCKER_HOST"):
        return None  # docker-py reads it
    for p in SOCKET_CANDIDATES:
        if os.path.exists(p):
            return f"unix://{p}"
    return None


class DockerHost:
    """Thread-safe-ish wrapper: one docker client per thread."""

    def __init__(self):
        self._local = threading.local()
        self._self_info: dict | None = None
        self._self_checked = False
        self.last_error: str | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------ connection
    def _make_client(self) -> docker.DockerClient:
        base = _default_base_url()
        if base:
            return docker.DockerClient(base_url=base, version="auto", timeout=120)
        return docker.from_env(version="auto", timeout=120)

    @property
    def client(self) -> docker.DockerClient:
        c = getattr(self._local, "client", None)
        if c is None:
            try:
                c = self._make_client()
                c.ping()
            except (DockerException, OSError, Exception) as e:  # noqa: BLE001 - surface any connection issue
                self.last_error = f"Docker not reachable: {e}"
                raise DockerUnavailable(self.last_error) from e
            self._local.client = c
            self.last_error = None
        return c

    @property
    def api(self) -> docker.APIClient:
        return self.client.api

    def reset(self) -> None:
        c = getattr(self._local, "client", None)
        if c is not None:
            try:
                c.close()
            except Exception:  # noqa: BLE001
                pass
        self._local.client = None

    def available(self) -> bool:
        try:
            self.api.ping()
            return True
        except DockerUnavailable:
            return False
        except Exception as e:  # noqa: BLE001
            self.last_error = str(e)
            self.reset()
            return False

    def info(self) -> dict:
        api = self.api
        info = api.info()
        ver = api.version()
        return {
            "hostname": info.get("Name"),
            "os": info.get("OperatingSystem"),
            "kernel": info.get("KernelVersion"),
            "arch": info.get("Architecture"),
            "cpus": info.get("NCPU"),
            "memory": info.get("MemTotal"),
            "docker_version": ver.get("Version"),
            "api_version": ver.get("ApiVersion"),
            "containers": info.get("Containers"),
            "images": info.get("Images"),
            "storage_driver": info.get("Driver"),
            "docker_root": info.get("DockerRootDir"),
            "security_options": info.get("SecurityOptions") or [],
        }

    # ------------------------------------------------------------ self detection
    def self_info(self, refresh: bool = False) -> dict | None:
        """Inspect data of the container this process runs in (None outside docker)."""
        with self._lock:
            if self._self_checked and not refresh:
                return self._self_info
            self._self_checked = True
            self._self_info = self._detect_self()
            return self._self_info

    def _detect_self(self) -> dict | None:
        candidates: list[str] = []
        env = os.environ.get("SELF_CONTAINER", "").strip()
        if env:
            candidates.append(env)
        for path in ("/proc/self/mountinfo", "/proc/self/cgroup"):
            try:
                with open(path, encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except OSError:
                continue
            for m in re.finditer(r"containers/([0-9a-f]{64})/", text):
                candidates.append(m.group(1))
            for m in re.finditer(r"docker[-/]([0-9a-f]{64})", text):
                candidates.append(m.group(1))
        host = os.environ.get("HOSTNAME") or ""
        if host:
            candidates.append(host)
        seen = set()
        for cand in candidates:
            if cand in seen:
                continue
            seen.add(cand)
            try:
                info = self.api.inspect_container(cand)
            except (NotFound, APIError, DockerUnavailable):
                continue
            except Exception:  # noqa: BLE001
                continue
            # hostname candidates can collide with other containers' names: require id match or label
            if cand == host and not info["Id"].startswith(host) and (info.get("Config", {}).get("Labels") or {}).get(LABEL_SELF) != "true":
                continue
            return info
        # last resort: a unique container carrying the self label
        try:
            lst = self.api.containers(filters={"label": f"{LABEL_SELF}=true", "status": "running"})
            if len(lst) == 1:
                return self.api.inspect_container(lst[0]["Id"])
        except Exception:  # noqa: BLE001
            pass
        return None

    def self_id(self) -> str | None:
        s = self.self_info()
        return s["Id"] if s else None

    # ------------------------------------------------------------ discovery
    def list_containers(self) -> list[dict]:
        out = []
        for summary in self.api.containers(all=True):
            try:
                out.append(self.api.inspect_container(summary["Id"]))
            except NotFound:
                continue  # removed while listing
        return out

    def inspect_image(self, ref_or_id: str) -> dict | None:
        try:
            return self.api.inspect_image(ref_or_id)
        except (ImageNotFound, NotFound):
            return None
        except APIError as e:
            if e.status_code == 404:
                return None
            raise

    def image_id_for(self, ref: str) -> str | None:
        img = self.inspect_image(ref)
        return img["Id"] if img else None

    # ------------------------------------------------------------ helper containers
    def socket_mount(self) -> tuple[list[dtypes.Mount], dict[str, str], str | None]:
        """Mounts / env / network that give a helper container the same docker access we have."""
        mounts: list[dtypes.Mount] = []
        env: dict[str, str] = {}
        network: str | None = None
        me = self.self_info()
        docker_host = os.environ.get("DOCKER_HOST", "")
        if docker_host.startswith("tcp://") or docker_host.startswith("ssh://"):
            env["DOCKER_HOST"] = docker_host
            for k in ("DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
                if os.environ.get(k):
                    env[k] = os.environ[k]
            if me:
                nets = list(((me.get("NetworkSettings") or {}).get("Networks") or {}).keys())
                named = [n for n in nets if n not in ("bridge", "host", "none")]
                network = named[0] if named else (nets[0] if nets else None)
            return mounts, env, network
        sock_in_container = docker_host[len("unix://"):] if docker_host.startswith("unix://") else None
        if not sock_in_container:
            for p in SOCKET_CANDIDATES:
                if os.path.exists(p):
                    sock_in_container = p
                    break
        source = None
        if me and sock_in_container:
            for m in me.get("Mounts") or []:
                if m.get("Destination") == sock_in_container:
                    source = m.get("Source")
                    break
        if not source:
            source = "/var/run/docker.sock"
        target = "/var/run/docker.sock"
        mounts.append(dtypes.Mount(target=target, source=source, type="bind", read_only=False))
        env["DOCKER_HOST"] = f"unix://{target}"
        return mounts, env, network

    def helper_image(self) -> str | None:
        me = self.self_info()
        return me["Image"] if me else None

    def run_helper(
        self,
        command: list[str],
        binds: list[tuple[str, str, bool]] | None = None,
        env: dict[str, str] | None = None,
        timeout: int = 900,
        detach: bool = False,
        workdir: str | None = None,
        purpose: str = "task",
    ) -> tuple[int, str]:
        """Run a short-lived container from our own image.

        binds: list of (host_path, container_path, read_only).  Uses the Mount API, so a
        missing host path fails instead of being silently created as an empty directory.
        Returns (exit_code, combined output).  With detach=True returns (0, container_id)
        immediately and the container removes itself when done.
        """
        image = self.helper_image()
        if not image:
            raise RuntimeError("Helper containers need Shipshape to run inside a container")
        mounts, henv, network = self.socket_mount()
        for src, dst, ro in binds or []:
            mounts.append(dtypes.Mount(target=dst, source=src, type="bind", read_only=ro))
        henv.update(env or {})
        host_config = self.api.create_host_config(
            mounts=mounts,
            network_mode=network or "bridge",
            auto_remove=detach,
            security_opt=["no-new-privileges:true"],
        )
        c = self.api.create_container(
            image=image,
            entrypoint=command,
            command=[],
            environment=henv,
            working_dir=workdir,
            host_config=host_config,
            labels={LABEL_HELPER: "true", "shipshape.purpose": purpose},
            detach=True,
        )
        cid = c["Id"]
        try:
            self.api.start(cid)
        except Exception:
            self._remove_quiet(cid)
            raise
        if detach:
            return 0, cid
        try:
            try:
                res = self.api.wait(cid, timeout=timeout)
                code = int(res.get("StatusCode", 1))
            except Exception:  # timeout (requests ReadTimeout / ConnectionError)
                try:
                    self.api.kill(cid)
                except Exception:  # noqa: BLE001
                    pass
                code = 124
            out = self.api.logs(cid, stdout=True, stderr=True).decode("utf-8", errors="replace")
            if code == 124:
                out += f"\n[helper timed out after {timeout}s]"
            return code, out
        finally:
            self._remove_quiet(cid)

    def _remove_quiet(self, cid: str) -> None:
        try:
            self.api.remove_container(cid, force=True, v=True)
        except Exception:  # noqa: BLE001
            pass

    def cleanup_helpers(self, older_than: int = 3600) -> int:
        """Remove stale helper containers left behind by crashes."""
        removed = 0
        try:
            for c in self.api.containers(all=True, filters={"label": f"{LABEL_HELPER}=true"}):
                if c.get("State") == "running" and time.time() - c.get("Created", 0) < 6 * 3600:
                    continue
                if time.time() - c.get("Created", 0) < older_than:
                    continue
                self._remove_quiet(c["Id"])
                removed += 1
        except Exception as e:  # noqa: BLE001
            log.debug("helper cleanup failed: %s", e)
        return removed


# ---------------------------------------------------------------- normalisation
def published_ports(inspect: dict) -> list[dict]:
    ports = []
    for cport, bindings in ((inspect.get("NetworkSettings") or {}).get("Ports") or {}).items():
        if not bindings:
            continue
        port, _, proto = cport.partition("/")
        for b in bindings:
            ports.append({
                "ip": b.get("HostIp") or "",
                "host_port": b.get("HostPort"),
                "container_port": port,
                "proto": proto or "tcp",
            })
    # host network mode exposes everything the process listens on
    return ports


def is_exposed(container: dict) -> bool:
    if container.get("network_mode") == "host":
        return True
    for p in container.get("ports") or []:
        if p.get("ip") in ("", "0.0.0.0", "::", "[::]"):
            return True
    return False


def normalize(inspect: dict, image: dict | None, self_id: str | None) -> dict:
    cfg = inspect.get("Config") or {}
    hc = inspect.get("HostConfig") or {}
    state = inspect.get("State") or {}
    labels = cfg.get("Labels") or {}
    project = labels.get("com.docker.compose.project")
    health = (state.get("Health") or {}).get("Status")
    image_created = parse_iso(image.get("Created")) if image else None
    return {
        "id": inspect["Id"],
        "name": (inspect.get("Name") or "").lstrip("/"),
        "image_ref": cfg.get("Image") or "",
        "image_id": inspect.get("Image") or "",
        "image_created": image_created,
        "image_size": image.get("Size") if image else None,
        "image_platform": f"{image.get('Os')}/{image.get('Architecture')}" if image else None,
        "state": state.get("Status") or "unknown",
        "health": health,
        "exit_code": state.get("ExitCode"),
        "started_at": parse_iso(state.get("StartedAt")),
        "created": parse_iso(inspect.get("Created")),
        "restart_count": inspect.get("RestartCount", 0),
        "restart_policy": (hc.get("RestartPolicy") or {}).get("Name") or "no",
        "project": project,
        "service": labels.get("com.docker.compose.service"),
        "compose_working_dir": labels.get("com.docker.compose.project.working_dir"),
        "compose_config_files": [p for p in (labels.get("com.docker.compose.project.config_files") or "").split(",") if p],
        "compose_env_files": [p for p in (labels.get("com.docker.compose.project.environment_file") or "").split(",") if p],
        "labels": {k: v for k, v in labels.items() if k.startswith("shipshape.")},
        "ports": published_ports(inspect),
        "network_mode": hc.get("NetworkMode") or "",
        "networks": list(((inspect.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
        "auto_remove": bool(hc.get("AutoRemove")),
        "is_self": bool(self_id and inspect["Id"] == self_id),
        "is_helper": labels.get(LABEL_HELPER) == "true",
    }
