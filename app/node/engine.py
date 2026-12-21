"""The node engine: everything that happens on one Docker host.

A Node is used in-process by the hub (standalone / server with local docker) and by the
agent process.  It never talks to the hub directly - it reports through a Sink:

    sink.get_config()        -> effective configuration for this node
    sink.job_update(dict)    -> progress / log / status of jobs
    sink.report_changed()    -> new state available via node.build_report()
"""
from __future__ import annotations

import logging
import os
import queue
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Protocol

from .. import __version__
from ..config import Config
from ..core.db import DB
from ..core.defaults import deep_merge, node_config_defaults
from ..core.policy import effective_policy, in_window, next_run, scan_enabled
from ..core.refs import find_newer_tag, parse, parse_version_tag, repo_digests_for
from ..core.util import jdump, jload, new_id, now, short_digest, stable_hash
from ..core.vulns import SUMMARY_VERSION, summarize, worse
from .audit import audit_container
from ..core.eol import detect_software
from .compose import ComposeRunner, project_from_containers
from .dockerapi import DockerHost, DockerUnavailable, normalize
from .registry import RegistryClient, RegistryError
from .scanner import ScanError, TrivyScanner
from .updater import UpdateError, pull_image, recreate_container, self_update_command, update_compose

log = logging.getLogger("shipshape.node")

JOB_TYPES = ("check", "refresh", "scan", "update", "scan_candidate", "self_update")
MUTATING_JOBS = ("update", "self_update")


class Sink(Protocol):
    def get_config(self) -> dict: ...
    def job_update(self, update: dict) -> None: ...
    def report_changed(self) -> None: ...


class JobCancelled(Exception):
    pass


# ====================================================================== job context
class JobContext:
    def __init__(self, node: "Node", cmd: dict):
        self.node = node
        self.id = cmd["id"]
        self.type = cmd["type"]
        self.params = cmd.get("params") or {}
        self.origin = cmd.get("origin", "user")
        self.requested_by = cmd.get("requested_by")
        self._buf: list[str] = []
        self._progress = ""
        self._last_flush = 0.0
        self._lock = threading.Lock()
        self.warnings: list[str] = []
        self.started_at = now()

    def _send(self, **extra: Any) -> None:
        with self._lock:
            text = "\n".join(self._buf)
            self._buf = []
            self._last_flush = time.time()
        upd = {
            "id": self.id, "type": self.type, "params": self.params, "origin": self.origin,
            "requested_by": self.requested_by, "progress": self._progress, "started_at": self.started_at,
        }
        if text:
            upd["log_append"] = text
        upd.update(extra)
        try:
            self.node.sink.job_update(upd)
        except Exception as e:  # noqa: BLE001
            log.warning("job update delivery failed: %s", e)

    def log(self, msg: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        with self._lock:
            for line in str(msg).splitlines() or [""]:
                self._buf.append(f"[{stamp}] {line}")
        if time.time() - self._last_flush > 0.8:
            self._send(status="running")

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)
        self.log(f"WARNING: {msg}")

    def progress(self, msg: str) -> None:
        self._progress = msg
        if time.time() - self._last_flush > 0.8:
            self._send(status="running")

    def start(self) -> None:
        self._send(status="running")

    def finish(self, status: str, result: dict | None = None, message: str | None = None) -> None:
        if message:
            self.log(message)
        self._progress = message or self._progress
        self._send(status=status, result=result or {}, finished_at=now())


# ====================================================================== node
class Node:
    def __init__(self, cfg: Config, db: DB, sink: Sink):
        self.cfg = cfg
        self.db = db
        self.sink = sink
        self.docker = DockerHost()
        self.scanner = TrivyScanner(cfg.trivy_bin, os.path.join(cfg.data_dir, "trivy-cache"))
        self.runner = ComposeRunner(self.docker, cfg.docker_bin)
        self.readonly = cfg.agent_readonly
        self._queue: "queue.Queue[dict]" = queue.Queue()
        self._pending: dict[str, dict] = {}       # job id -> cmd (queued + running)
        self._pending_lock = threading.Lock()
        self._current: JobContext | None = None
        self._disc: dict | None = None
        self._disc_lock = threading.Lock()
        self._host_info: dict = {}
        self._host_info_at = 0.0
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._last_cleanup = 0.0

    # ------------------------------------------------------------ lifecycle
    def start(self) -> None:
        for target, name in ((self._worker, "node-worker"), (self._scheduler, "node-scheduler")):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)
        threading.Thread(target=self._startup, name="node-startup", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    def _startup(self) -> None:
        try:
            self._finalize_self_update()
        except Exception as e:  # noqa: BLE001
            log.warning("self-update finalisation failed: %s", e)
        try:
            self.docker.cleanup_helpers()
        except Exception:  # noqa: BLE001
            pass
        self.sink.report_changed()

    def config(self) -> dict:
        try:
            raw = self.sink.get_config() or {}
        except Exception as e:  # noqa: BLE001
            log.warning("could not get config: %s", e)
            raw = {}
        return deep_merge(node_config_defaults(), raw)

    # ------------------------------------------------------------ job queue
    def active_jobs(self) -> list[str]:
        with self._pending_lock:
            return list(self._pending)

    def submit(self, cmd: dict) -> tuple[bool, str]:
        """Validate and queue a typed command.  Only an allow-list of job types exists."""
        jtype = cmd.get("type")
        if jtype not in JOB_TYPES:
            return False, f"unknown job type {jtype!r}"
        if jtype in MUTATING_JOBS and self.readonly:
            return False, "this node runs in read-only mode (AGENT_READONLY=true)"
        params = cmd.get("params") or {}
        if not isinstance(params, dict):
            return False, "invalid parameters"
        if jtype == "update":
            env = params.get("env")
            if not isinstance(env, str) or not env.startswith(("project:", "container:")):
                return False, "update requires params.env = project:<name> | container:<name>"
            svcs = params.get("services")
            if svcs is not None and (not isinstance(svcs, list) or not all(isinstance(s, str) for s in svcs)):
                return False, "params.services must be a list of names"
        if jtype == "scan_candidate" and not isinstance(params.get("ref"), str):
            return False, "scan_candidate requires params.ref"
        cmd = {**cmd, "id": cmd.get("id") or new_id(), "params": params}
        with self._pending_lock:
            if cmd["id"] in self._pending:
                return True, "already queued"
            # coalesce duplicate work
            for other in self._pending.values():
                if other["type"] == jtype and other.get("params") == params and jtype in ("check", "refresh", "update", "self_update"):
                    if other["id"] != cmd["id"]:
                        self._emit_skipped(cmd, f"an identical {jtype} job is already queued")
                        return True, "duplicate"
            self._pending[cmd["id"]] = cmd
        self.sink.job_update({"id": cmd["id"], "type": jtype, "params": params, "origin": cmd.get("origin", "user"),
                              "requested_by": cmd.get("requested_by"), "status": "queued"})
        self._queue.put(cmd)
        return True, "queued"

    def _emit_skipped(self, cmd: dict, why: str) -> None:
        self.sink.job_update({"id": cmd.get("id") or new_id(), "type": cmd["type"], "params": cmd.get("params") or {},
                              "origin": cmd.get("origin", "user"), "requested_by": cmd.get("requested_by"),
                              "status": "cancelled", "log_append": why, "finished_at": now()})

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                cmd = self._queue.get(timeout=1)
            except queue.Empty:
                continue
            ctx = JobContext(self, cmd)
            self._current = ctx
            ctx.start()
            try:
                handler = getattr(self, f"_job_{cmd['type']}")
                status, result, message = handler(ctx)
                ctx.finish(status, result, message)
            except DockerUnavailable as e:
                ctx.finish("failed", {"error": str(e)}, str(e))
            except UpdateError as e:
                ctx.finish("failed", {"error": str(e), "rolled_back": e.rolled_back}, f"FAILED: {e}")
            except Exception as e:  # noqa: BLE001
                log.exception("job %s failed", cmd["type"])
                ctx.log(traceback.format_exc(limit=6))
                ctx.finish("failed", {"error": str(e)}, f"FAILED: {e}")
            finally:
                self._current = None
                with self._pending_lock:
                    self._pending.pop(cmd["id"], None)
                self.invalidate()
                self.sink.report_changed()

    # ------------------------------------------------------------ scheduler
    def _scheduler(self) -> None:
        time.sleep(3)
        while not self._stop.is_set():
            try:
                self._tick()
            except Exception as e:  # noqa: BLE001
                log.warning("scheduler tick failed: %s", e)
            self._stop.wait(20)

    def _tick(self) -> None:
        cfg = self.config()
        t = now()
        nxt = next_check_time(self.db, cfg["schedule"], t, self._seed())
        self.db.kv_set("n_state", "next_check", nxt if nxt != float("inf") else None)
        if t >= nxt and not self._has_pending("check"):
            self.db.kv_set("n_state", "last_check_started", t)
            self.submit({"type": "check", "origin": "schedule"})
        if not self.readonly and in_window(cfg["updates"]["window"], t) and not self._has_pending("check"):
            for params in self.plan_auto_updates(cfg):
                if not self._has_pending("update", params):
                    self.submit({"type": "update", "params": params, "origin": "auto"})
            if self._self_update_due(cfg) and not self._has_pending("self_update"):
                self.submit({"type": "self_update", "origin": "auto"})
        if t - self._last_cleanup > 3600:
            self._last_cleanup = t
            self.docker.cleanup_helpers()

    def _has_pending(self, jtype: str, params: dict | None = None) -> bool:
        with self._pending_lock:
            return any(c["type"] == jtype and (params is None or c.get("params") == params) for c in self._pending.values())

    def _seed(self) -> str:
        return self._host_info.get("hostname") or os.environ.get("HOSTNAME", "node")

    # ------------------------------------------------------------ discovery
    def invalidate(self) -> None:
        with self._disc_lock:
            self._disc = None

    def discover(self, max_age: float = 0) -> dict:
        with self._disc_lock:
            if self._disc and max_age and time.time() - self._disc["at"] < max_age:
                return self._disc
        raw = self.docker.list_containers()
        self_id = self.docker.self_id()
        image_cache: dict[str, dict | None] = {}
        ref_ids: dict[str, str | None] = {}
        containers = []
        for ins in raw:
            img_id = ins.get("Image") or ""
            if img_id not in image_cache:
                image_cache[img_id] = self.docker.inspect_image(img_id)
            image = image_cache[img_id]
            c = normalize(ins, image, self_id)
            if c["is_helper"]:
                continue
            ref = c["image_ref"]
            if ref not in ref_ids:
                ref_ids[ref] = self.docker.image_id_for(ref) if parse(ref) else None
            c["ref_image_id"] = ref_ids[ref]
            c["audit"] = audit_container(ins, image, c["is_self"])
            c["software"] = detect_software(ref, image)
            containers.append(c)
        t = time.time()
        if t - self._host_info_at > 600 or not self._host_info:
            try:
                self._host_info = self.docker.info()
                self._host_info_at = t
            except Exception as e:  # noqa: BLE001
                log.debug("docker info failed: %s", e)
        disc = {"at": time.time(), "containers": containers,
                "images": {k: v for k, v in image_cache.items() if v}}
        with self._disc_lock:
            self._disc = disc
        return disc

    @staticmethod
    def environments(containers: list[dict]) -> list[dict]:
        envs: dict[str, dict] = {}
        for c in containers:
            if c.get("project"):
                key = f"project:{c['project']}"
                env = envs.setdefault(key, {"id": key, "kind": "compose", "name": c["project"], "containers": []})
            else:
                key = f"container:{c['name']}"
                env = envs.setdefault(key, {"id": key, "kind": "standalone", "name": c["name"], "containers": []})
            env["containers"].append(c)
        for env in envs.values():
            env["containers"].sort(key=lambda c: (c.get("service") or "", c["name"]))
        return sorted(envs.values(), key=lambda e: e["name"].lower())

    # ------------------------------------------------------------ compose probing
    def probe_projects(self, containers: list[dict], ctx: JobContext | None = None, only: str | None = None) -> dict[str, dict]:
        groups: dict[str, list[dict]] = {}
        for c in containers:
            if c.get("project"):
                groups.setdefault(c["project"], []).append(c)
        out = {}
        for name, members in groups.items():
            if only and name != only:
                continue
            proj = project_from_containers(name, members)
            if ctx:
                ctx.progress(f"Reading compose project {name}")
            info = self.runner.probe(proj)
            if ctx and info.get("error"):
                ctx.log(f"compose project {name}: {info['error']}")
            self.db.execute(
                "INSERT INTO n_projects(name, data, probed_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET data=excluded.data, probed_at=excluded.probed_at",
                (name, jdump(info), now()),
            )
            out[name] = info
        if not only:
            if groups:
                ph = ",".join("?" * len(groups))
                self.db.execute(f"DELETE FROM n_projects WHERE name NOT IN ({ph})", tuple(groups))
            else:
                self.db.execute("DELETE FROM n_projects")
        return out

    def project_info(self, name: str) -> dict | None:
        row = self.db.one("SELECT data FROM n_projects WHERE name=?", (name,))
        return jload(row["data"]) if row else None

    # ------------------------------------------------------------ update checks
    def _registry(self, cfg: dict) -> RegistryClient:
        return RegistryClient(cfg.get("registries") or [])

    def auth_for(self, cfg: dict):
        reg = self._registry(cfg)

        def fn(ref: str) -> dict | None:
            p = parse(ref)
            cred = reg.credential_for(p.registry) if p else None
            return {"username": cred.username, "password": cred.password} if cred else None
        return fn

    def check_updates(self, containers: list[dict], cfg: dict, ctx: JobContext | None = None, refs: list[str] | None = None) -> None:
        policies = cfg.get("policies") or {}
        default = cfg["updates"]["default_policy"]
        by_ref: dict[str, list[dict]] = {}
        for c in containers:
            by_ref.setdefault(c["image_ref"], []).append(c)
        if refs is not None:
            by_ref = {r: v for r, v in by_ref.items() if r in refs}
        reg = self._registry(cfg)
        newer_enabled = cfg["updates"].get("newer_tags", True)

        def check(ref: str) -> None:
            members = by_ref[ref]
            row = self.db.one("SELECT * FROM n_updates WHERE ref=?", (ref,)) or {}
            data: dict[str, Any] = {"ref": ref, "checked_at": now()}
            remote = None
            p = parse(ref)
            if all(effective_policy(c, policies, default)[0] == "ignore" for c in members):
                data["status"] = "ignored"
            elif p is None:
                data["status"] = "unknown"
                data["error"] = "container was created from an image ID, not a reference"
            else:
                image = self.docker.inspect_image(ref) or self.docker.inspect_image(members[0]["image_id"])
                local = repo_digests_for((image or {}).get("RepoDigests"), p)
                data["local_digests"] = sorted(local)
                try:
                    if p.digest and not p.tag:
                        data["status"] = "pinned"
                    elif not local and not p.digest:
                        # built locally / loaded from a file: nothing to compare with, and asking
                        # the registry would only produce "not found / access denied" noise
                        data["status"] = "local"
                        data["error"] = "image has no registry digest (built locally or loaded from a file)"
                    else:
                        remote = reg.remote_digest(p)
                        data["remote_digest"] = remote
                        if p.digest:
                            data["status"] = "pinned" if remote == p.digest else "pinned_outdated"
                        else:
                            data["status"] = "up_to_date" if remote in local else "update_available"
                except RegistryError as e:
                    data["status"] = "error"
                    data["error"] = str(e)
                # newer version tags (informational - tags are never changed automatically)
                newer = jload(row.get("newer"), None)
                tags_at = row.get("tags_checked_at")
                if newer_enabled and p.tag and parse_version_tag(p.tag) and data.get("status") not in ("error", "local"):
                    # results stored before 1.1.1 lack "line": re-check them now instead of in 12 h
                    if not tags_at or now() - tags_at > 12 * 3600 or (newer is not None and "line" not in newer):
                        try:
                            newer = find_newer_tag(p.tag, reg.list_tags(p))
                            tags_at = now()
                        except RegistryError as e:
                            log.debug("tag list for %s failed: %s", ref, e)
                    data["newer"] = newer
                else:
                    newer = None
                if remote:
                    same = remote == row.get("remote_digest") and row.get("remote_first_seen")
                    first_seen = row.get("remote_first_seen") if same else now()
                else:
                    # registry unreachable: keep what we knew so cooldowns don't reset
                    remote = row.get("remote_digest") if data.get("status") == "error" else None
                    first_seen = row.get("remote_first_seen") if remote else None
                data["remote_first_seen"] = first_seen
                self.db.execute(
                    """INSERT INTO n_updates(ref, data, remote_digest, remote_first_seen, checked_at, tags_checked_at, newer)
                       VALUES (?,?,?,?,?,?,?) ON CONFLICT(ref) DO UPDATE SET data=excluded.data, remote_digest=excluded.remote_digest,
                       remote_first_seen=excluded.remote_first_seen, checked_at=excluded.checked_at,
                       tags_checked_at=excluded.tags_checked_at, newer=excluded.newer""",
                    (ref, jdump(data), remote, first_seen, now(), tags_at, jdump(newer)),
                )
                if ctx and data.get("status") == "update_available":
                    ctx.log(f"update available: {ref} ({short_digest(remote)})")
                return
            self.db.execute(
                """INSERT INTO n_updates(ref, data, checked_at) VALUES (?,?,?)
                   ON CONFLICT(ref) DO UPDATE SET data=excluded.data, checked_at=excluded.checked_at""",
                (ref, jdump(data), now()),
            )

        try:
            with ThreadPoolExecutor(max_workers=4) as pool:
                for i, _ in enumerate(pool.map(check, list(by_ref))):
                    if ctx:
                        ctx.progress(f"Checked {i + 1}/{len(by_ref)} images for updates")
        finally:
            reg.close()

    def update_rows(self) -> dict[str, dict]:
        out = {}
        for r in self.db.query("SELECT * FROM n_updates"):
            d = jload(r["data"], {}) or {}
            d["blocked_digest"] = r.get("blocked_digest")
            d["remote_first_seen"] = r.get("remote_first_seen")
            out[r["ref"]] = d
        return out

    # ------------------------------------------------------------ scanning
    def scan_images(self, containers: list[dict], cfg: dict, ctx: JobContext, force: bool = False,
                    only: list[str] | None = None) -> None:
        sc = cfg["scanner"]
        if not sc.get("enabled"):
            ctx.log("vulnerability scanning is disabled in settings")
            return
        if not self.scanner.available():
            ctx.warn("Trivy is not installed in this image - vulnerability scanning skipped")
            return
        images: dict[str, list[dict]] = {}
        for c in containers:
            if not scan_enabled(c):
                continue
            if c["state"] != "running" and not sc.get("scan_stopped", True):
                continue
            images.setdefault(c["image_id"], []).append(c)
        if only is not None:
            images = {k: v for k, v in images.items() if k in only}
        rows = {r["image_id"]: r for r in self.db.query("SELECT image_id, scanned_at, status FROM n_images")}
        due = []
        for iid in images:
            r = rows.get(iid)
            if force or not r or not r["scanned_at"]:
                due.append(iid)
            elif r["status"] == "error" and now() - r["scanned_at"] > 3600:
                due.append(iid)
            elif now() - r["scanned_at"] > float(sc.get("rescan_hours", 24)) * 3600:
                due.append(iid)
        if not due:
            ctx.log("all images have recent scan results")
            return
        ctx.progress("Updating vulnerability database")
        err = self.scanner.update_db(java=sc.get("java_db", True), db_repository=sc.get("db_repository", ""))
        if err:
            if self.scanner.db_info()["present"]:
                ctx.warn(f"vulnerability DB update failed, using cached DB: {err}")
            else:
                ctx.warn(f"vulnerability DB download failed: {err}")
                return
        disc_images = (self._disc or {}).get("images", {})
        for i, iid in enumerate(due, 1):
            members = images[iid]
            img = disc_images.get(iid) or self.docker.inspect_image(iid) or {}
            tags = [t for t in img.get("RepoTags") or [] if t and t != "<none>:<none>"]
            ref_match = next((c["image_ref"] for c in members if c["image_ref"] in tags), None)
            target = ref_match or (tags[0] if tags else iid)
            ctx.progress(f"Scanning {i}/{len(due)}: {target}")
            t0 = time.time()
            try:
                res = self.scanner.scan(target, "docker", int(sc.get("timeout_minutes", 15)))
                s = summarize(res["vulns"])
                ctx.log(f"scanned {target}: {s['total']} vulnerabilities "
                        f"(C{s['counts']['CRITICAL']} H{s['counts']['HIGH']} M{s['counts']['MEDIUM']} L{s['counts']['LOW']}) "
                        f"in {time.time() - t0:.0f}s")
                self.db.execute(
                    """INSERT INTO n_images(image_id, refs, scanned_at, status, error, os, vulns, scanner_version)
                       VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(image_id) DO UPDATE SET refs=excluded.refs, scanned_at=excluded.scanned_at,
                       status=excluded.status, error=NULL, os=excluded.os, vulns=excluded.vulns, scanner_version=excluded.scanner_version""",
                    (iid, jdump(tags), now(), "ok", None, jdump(res["os"]), jdump(res["vulns"]), self.scanner.version()),
                )
            except ScanError as e:
                ctx.warn(f"scan of {target} failed: {e}")
                self.db.execute(
                    """INSERT INTO n_images(image_id, refs, scanned_at, status, error) VALUES (?,?,?,?,?)
                       ON CONFLICT(image_id) DO UPDATE SET scanned_at=excluded.scanned_at, status='error', error=excluded.error""",
                    (iid, jdump(tags), now(), "error", str(e)),
                )
            self.sink.report_changed()
        # forget images that are no longer used
        used = {c["image_id"] for c in containers}
        for r in rows:
            if r not in used:
                self.db.execute("DELETE FROM n_images WHERE image_id=?", (r,))

    def scan_candidate(self, ref: str, cfg: dict, ctx: JobContext | None) -> dict | None:
        """Scan the *new* image in the registry before updating, to show the security delta."""
        p = parse(ref)
        upd = self.update_rows().get(ref) or {}
        digest = upd.get("remote_digest")
        if not p or not digest:
            return None
        key = f"{p.name}@{digest}"
        row = self.db.one("SELECT * FROM n_candidates WHERE key=?", (key,))
        cached = jload(row["summary"]) if row and row.get("summary") else None
        if cached and cached.get("v") == SUMMARY_VERSION:
            return cached
        if not self.scanner.available():
            return None
        err = self.scanner.update_db(java=cfg["scanner"].get("java_db", True), db_repository=cfg["scanner"].get("db_repository", ""))
        if err and ctx:
            ctx.log(f"DB update: {err}")
        env = {}
        cred = self._registry(cfg).credential_for(p.registry)
        if cred:
            env = {"TRIVY_USERNAME": cred.username, "TRIVY_PASSWORD": cred.password}
        if ctx:
            ctx.progress(f"Scanning new version of {p.short_name} in the registry")
        try:
            res = self.scanner.scan(f"{p.short_name}@{digest}", "remote", int(cfg["scanner"].get("timeout_minutes", 15)), extra_env=env)
        except ScanError as e:
            self.db.execute("INSERT OR REPLACE INTO n_candidates(key, scanned_at, summary, error) VALUES (?,?,?,?)",
                            (key, now(), None, str(e)))
            if ctx:
                ctx.warn(f"candidate scan failed: {e}")
            return None
        summary = summarize(res["vulns"])
        summary["ids"] = sorted({v["id"] for v in res["vulns"]})
        summary["digest"] = digest
        self.db.execute("INSERT OR REPLACE INTO n_candidates(key, scanned_at, summary, error) VALUES (?,?,?,NULL)",
                        (key, now(), jdump(summary)))
        return summary

    # ------------------------------------------------------------ auto update planning
    def container_update_status(self, c: dict, updates: dict[str, dict]) -> str:
        u = updates.get(c["image_ref"]) or {}
        st = u.get("status") or "unchecked"
        if st == "update_available":
            return st
        if c.get("ref_image_id") and c["image_id"] and c["ref_image_id"] != c["image_id"] and st not in ("ignored",):
            return "recreate_pending"
        return st

    def plan_auto_updates(self, cfg: dict) -> list[dict]:
        try:
            disc = self.discover(max_age=60)
        except DockerUnavailable:
            return []
        updates = self.update_rows()
        policies = cfg.get("policies") or {}
        default = cfg["updates"]["default_policy"]
        min_age = float(cfg["updates"].get("min_age_hours", 0)) * 3600
        plans = []
        failures = self.db.kv_get("n_state", "auto_failures", {}) or {}
        for env in self.environments(disc["containers"]):
            if now() - failures.get(env["id"], 0) < 6 * 3600:
                continue
            eligible = []
            for c in env["containers"]:
                if c["is_self"] or c["auto_remove"]:
                    continue
                if effective_policy(c, policies, default)[0] != "auto":
                    continue
                st = self.container_update_status(c, updates)
                u = updates.get(c["image_ref"]) or {}
                if st == "update_available":
                    if u.get("blocked_digest") and u.get("blocked_digest") == u.get("remote_digest"):
                        continue
                    if min_age and (not u.get("remote_first_seen") or now() - u["remote_first_seen"] < min_age):
                        continue
                    if cfg["updates"].get("block_if_worse") and cfg["scanner"].get("scan_candidates"):
                        cand = self._candidate_summary(c["image_ref"], u)
                        cur = self._image_summary(c["image_id"])
                        if cand is None or worse(cand, cur):
                            continue
                elif st != "recreate_pending":
                    continue
                eligible.append(c)
            if not eligible:
                continue
            if env["kind"] == "compose":
                plans.append({"env": env["id"], "services": sorted({c["service"] for c in eligible if c.get("service")})})
            else:
                plans.append({"env": env["id"]})
        return plans

    def _candidate_summary(self, ref: str, u: dict) -> dict | None:
        p = parse(ref)
        if not p or not u.get("remote_digest"):
            return None
        row = self.db.one("SELECT summary FROM n_candidates WHERE key=?", (f"{p.name}@{u['remote_digest']}",))
        s = jload(row["summary"]) if row and row.get("summary") else None
        # counted per package before 1.1.1: comparing it with a per-CVE count could block an update
        # that is not worse; treat it as not scanned so the next check scans the new image again
        return s if s and s.get("v") == SUMMARY_VERSION else None

    def _image_summary(self, image_id: str) -> dict | None:
        row = self.db.one("SELECT vulns FROM n_images WHERE image_id=? AND status='ok'", (image_id,))
        return summarize(jload(row["vulns"], [])) if row else None

    def _self_update_due(self, cfg: dict) -> bool:
        if cfg["updates"].get("self_update") != "auto":
            return False
        try:
            disc = self.discover(max_age=120)
        except DockerUnavailable:
            return False
        me = next((c for c in disc["containers"] if c["is_self"]), None)
        if not me:
            return False
        updates = self.update_rows()
        u = updates.get(me["image_ref"]) or {}
        if self.container_update_status(me, updates) != "update_available":
            return False
        if u.get("blocked_digest") and u["blocked_digest"] == u.get("remote_digest"):
            return False
        min_age = float(cfg["updates"].get("min_age_hours", 0)) * 3600
        last_attempt = self.db.kv_get("n_state", "self_update_attempt", 0) or 0
        if now() - last_attempt < 6 * 3600:
            return False
        return not min_age or (u.get("remote_first_seen") and now() - u["remote_first_seen"] >= min_age)

    # ================================================================== jobs
    def _job_refresh(self, ctx: JobContext):
        cfg = self.config()
        disc = self.discover()
        ctx.log(f"found {len(disc['containers'])} containers")
        self.probe_projects(disc["containers"], ctx)
        self.check_updates(disc["containers"], cfg, ctx)
        return "success", {}, "Refresh complete"

    def _job_check(self, ctx: JobContext):
        cfg = self.config()
        started = now()
        if ctx.origin != "schedule":
            self.db.kv_set("n_state", "last_check_started", started)
        ctx.progress("Discovering containers")
        disc = self.discover()
        envs = self.environments(disc["containers"])
        ctx.log(f"found {len(disc['containers'])} containers in {len(envs)} environments")
        self.probe_projects(disc["containers"], ctx)
        ctx.progress("Checking registries for updates")
        self.check_updates(disc["containers"], cfg, ctx)
        self.sink.report_changed()
        self.scan_images(disc["containers"], cfg, ctx)
        if cfg["scanner"].get("scan_candidates"):
            for ref, u in self.update_rows().items():
                if u.get("status") == "update_available" and any(c["image_ref"] == ref for c in disc["containers"]):
                    self.scan_candidate(ref, cfg, ctx)
        result = {"containers": len(disc["containers"]), "environments": len(envs), "warnings": ctx.warnings}
        self.db.kv_set("n_state", "last_check", {"started": started, "finished": now(),
                                                 "status": "warning" if ctx.warnings else "success",
                                                 "warnings": ctx.warnings[:20]})
        return ("warning" if ctx.warnings else "success"), result, "Check complete"

    def _job_scan(self, ctx: JobContext):
        cfg = self.config()
        disc = self.discover()
        only = ctx.params.get("image_ids")
        self.scan_images(disc["containers"], cfg, ctx, force=bool(ctx.params.get("force", True)), only=only)
        return ("warning" if ctx.warnings else "success"), {"warnings": ctx.warnings}, "Scan complete"

    def _job_scan_candidate(self, ctx: JobContext):
        cfg = self.config()
        ref = ctx.params["ref"]
        summary = self.scan_candidate(ref, cfg, ctx)
        if summary is None:
            return "failed", {}, "Could not scan the new image (is an update available?)"
        cur = None
        disc = self.discover(max_age=30)
        for c in disc["containers"]:
            if c["image_ref"] == ref:
                cur = self.db.one("SELECT vulns FROM n_images WHERE image_id=?", (c["image_id"],))
                break
        delta = {}
        if cur:
            cur_ids = {v["id"] for v in jload(cur["vulns"], [])}
            new_ids = set(summary.get("ids") or [])
            delta = {"fixed": len(cur_ids - new_ids), "introduced": len(new_ids - cur_ids)}
        msg = f"New image: {summary['total']} vulnerabilities (critical {summary['counts']['CRITICAL']}, high {summary['counts']['HIGH']})"
        if delta:
            msg += f"; fixes {delta['fixed']}, introduces {delta['introduced']}"
        return "success", {"summary": {k: v for k, v in summary.items() if k != "ids"}, "delta": delta}, msg

    def _job_update(self, ctx: JobContext):
        cfg = self.config()
        env_id = ctx.params["env"]
        force = bool(ctx.params.get("force"))
        rebuild = bool(ctx.params.get("rebuild"))
        upd_cfg = cfg["updates"]
        disc = self.discover()
        env = next((e for e in self.environments(disc["containers"]) if e["id"] == env_id), None)
        if not env:
            return "failed", {}, f"{env_id} not found on this host"
        if any(c["is_self"] for c in env["containers"]):
            if ctx.origin == "auto":
                return "cancelled", {}, "Shipshape itself is updated via self-update"
            ctx.log("This environment contains Shipshape itself - handing over to self-update")
            return self._job_self_update(ctx)
        auth_for = self.auth_for(cfg)
        services = ctx.params.get("services")
        updates_before = self.update_rows()
        touched_refs = sorted({c["image_ref"] for c in env["containers"]})
        try:
            if env["kind"] == "compose":
                project = self.probe_projects(disc["containers"], ctx, only=env["name"]).get(env["name"])
                if project and project.get("reachable") and project.get("mode") in ("local", "helper"):
                    ctx.log(f"Updating compose project {env['name']} ({project['mode']} mode)")
                    res = update_compose(self.docker, self.runner, project, env["containers"], services, auth_for, ctx,
                                         int(upd_cfg["verify_timeout"]), int(upd_cfg["stable_seconds"]),
                                         bool(upd_cfg["rollback"]), rebuild)
                else:
                    why = (project or {}).get("error") or "compose files not reachable"
                    ctx.warn(f"{why} - recreating containers individually (compose labels are preserved)")
                    res = self._recreate_many([c for c in env["containers"] if not services or c.get("service") in services],
                                              auth_for, upd_cfg, ctx)
            else:
                res = self._recreate_many(env["containers"], auth_for, upd_cfg, ctx)
        except UpdateError as e:
            if e.rolled_back:
                self._block_digests(touched_refs, updates_before)
                self.db.kv_set("n_state", "auto_failures", {**(self.db.kv_get("n_state", "auto_failures", {}) or {}), env_id: now()})
            elif ctx.origin == "auto":
                self.db.kv_set("n_state", "auto_failures", {**(self.db.kv_get("n_state", "auto_failures", {}) or {}), env_id: now()})
            raise
        changed = res.get("changed") or []
        if changed and upd_cfg.get("prune"):
            self._prune(res.get("old_images") or [], ctx)
        # refresh state of the touched images and scan the new ones
        self.invalidate()
        disc = self.discover()
        self.check_updates(disc["containers"], cfg, None, refs=touched_refs)
        if changed and cfg["scanner"].get("enabled"):
            new_ids = sorted({c["image_id"] for c in disc["containers"] if c["image_ref"] in touched_refs})
            try:
                self.scan_images(disc["containers"], cfg, ctx, force=False, only=new_ids)
            except Exception as e:  # noqa: BLE001
                ctx.warn(f"post-update scan failed: {e}")
        if force:
            for ref in touched_refs:
                self.db.execute("UPDATE n_updates SET blocked_digest=NULL WHERE ref=?", (ref,))
        status = "warning" if ctx.warnings else "success"
        msg = f"Updated {', '.join(changed)}" if changed else (res.get("message") or "Nothing to update")
        return status, {"changed": changed, "warnings": ctx.warnings}, msg

    def _recreate_many(self, containers: list[dict], auth_for, upd_cfg: dict, ctx: JobContext) -> dict:
        changed, old_images = [], []
        for c in containers:
            ref = c["image_ref"]
            p = parse(ref)
            if not p:
                ctx.log(f"{c['name']}: created from an image ID - skipped")
                continue
            if p.digest:
                ctx.log(f"{c['name']}: pinned by digest - skipped")
                continue
            if c["auto_remove"]:
                ctx.warn(f"{c['name']}: started with --rm, skipped")
                continue
            ctx.progress(f"Pulling {ref}")
            new_id = pull_image(self.docker, ref, auth_for(ref), ctx)
            if new_id == c["image_id"]:
                ctx.log(f"{c['name']}: already running the newest image")
                continue
            ctx.progress(f"Recreating {c['name']}")
            recreate_container(self.docker, c["id"], ref, ctx, int(upd_cfg["verify_timeout"]),
                               int(upd_cfg["stable_seconds"]), bool(upd_cfg["rollback"]))
            changed.append(c.get("service") or c["name"])
            old_images.append(c["image_id"])
        return {"changed": changed, "old_images": old_images}

    def _block_digests(self, refs: list[str], before: dict[str, dict]) -> None:
        for ref in refs:
            d = (before.get(ref) or {}).get("remote_digest")
            if d:
                self.db.execute("UPDATE n_updates SET blocked_digest=? WHERE ref=?", (d, ref))

    def _prune(self, image_ids: list[str], ctx: JobContext) -> None:
        in_use = {c["image_id"] for c in self.discover()["containers"]}
        for iid in image_ids:
            if iid in in_use:
                continue
            try:
                self.docker.api.remove_image(iid)
                ctx.log(f"removed previous image {short_digest(iid)}")
            except Exception as e:  # noqa: BLE001 - still tagged elsewhere / in use: fine
                ctx.log(f"kept previous image {short_digest(iid)} ({str(e)[:120]})")

    # ------------------------------------------------------------ self update
    def _job_self_update(self, ctx: JobContext):
        if self.readonly:
            return "failed", {}, "read-only mode"
        cfg = self.config()
        me = self.docker.self_info(refresh=True)
        if not me:
            return "failed", {}, "Shipshape is not running inside a container on this Docker host - update it manually"
        self.db.kv_set("n_state", "self_update_attempt", now())
        ref = (me.get("Config") or {}).get("Image") or ""
        labels = (me.get("Config") or {}).get("Labels") or {}
        project_name = labels.get("com.docker.compose.project")
        service = labels.get("com.docker.compose.service")
        p = parse(ref)
        project = None
        if project_name:
            disc = self.discover()
            project = self.probe_projects(disc["containers"], ctx, only=project_name).get(project_name)
        svc_build = bool(project and ((project.get("services") or {}).get(service) or {}).get("build"))
        image = self.docker.inspect_image(me["Image"]) or {}
        from_registry = bool(p and repo_digests_for(image.get("RepoDigests"), p))
        rebuild = svc_build and not from_registry
        target_id = None
        if from_registry:
            ctx.progress(f"Pulling {ref}")
            target_id = pull_image(self.docker, ref, self.auth_for(cfg)(ref), ctx)
            if target_id == me["Image"]:
                return "success", {}, "Shipshape is already running the newest image"
        elif not rebuild:
            return "failed", {}, ("The Shipshape image was built locally and its compose files are not reachable. "
                                  "Rebuild it with `docker compose build --pull && docker compose up -d`.")
        self.db.kv_set("n_state", "pending_self_update", {
            "job_id": ctx.id, "from": me["Image"], "from_container": me["Id"], "to": target_id, "rebuild": rebuild, "at": now(),
            "origin": ctx.origin, "requested_by": ctx.requested_by,
        })
        if project and project.get("reachable") and service:
            cmd = self_update_command(project, service, rebuild)
            binds = [(d, d, True) for d in _project_dirs(project)]
            ctx.log("Starting helper container that recreates Shipshape" + (" (rebuilding with fresh base images)" if rebuild else ""))
            _, hid = self.docker.run_helper(cmd, binds=binds, detach=True, workdir=project.get("working_dir"), purpose="self-update")
        else:
            ctx.log("Starting helper container that recreates the Shipshape container")
            _, hid = self.docker.run_helper(["python", "-m", "app.cli", "recreate", me["Id"], ref], detach=True,
                                            workdir="/app", purpose="self-update")
        ctx.log(f"helper {hid[:12]} started - Shipshape restarts in a few seconds and reports the result afterwards")
        ctx.progress("Restarting")
        # keep the job 'running'; the new instance finalises it (see _finalize_self_update)
        ctx._send(status="running")
        time.sleep(120)   # we expect to be stopped by the helper long before this
        self.db.kv_del("n_state", "pending_self_update")
        return "failed", {}, "Shipshape was not restarted by the helper - check `docker logs` of the helper"

    def _finalize_self_update(self) -> None:
        pending = self.db.kv_get("n_state", "pending_self_update")
        if not pending:
            return
        me = self.docker.self_info(refresh=True)
        if not me:
            return
        self.db.kv_del("n_state", "pending_self_update")
        if pending.get("rebuild"):
            # rebuild mode force-recreates the container: a new container id proves the helper ran.
            # The image id may legitimately stay the same when no base image changed.
            ok = me["Id"] != pending.get("from_container") or me["Image"] != pending.get("from")
        else:
            ok = bool(pending.get("to")) and me["Image"] == pending["to"]
        upd = {"id": pending["job_id"], "type": "self_update", "params": {}, "origin": pending.get("origin", "user"),
               "requested_by": pending.get("requested_by"), "finished_at": now()}
        if ok:
            note = " (unchanged - base images were already current)" if me["Image"] == pending.get("from") else ""
            upd.update(status="success", log_append=f"[restart] Shipshape is now running image {short_digest(me['Image'])}{note}",
                       progress="Self-update complete", result={"image": me["Image"]})
        else:
            upd.update(status="failed", log_append="[restart] Shipshape is still running the previous image (helper failed or rolled back)",
                       progress="Self-update did not apply", result={"image": me["Image"]})
            if pending.get("to"):
                try:
                    ref = (me.get("Config") or {}).get("Image")
                    u = self.db.one("SELECT remote_digest FROM n_updates WHERE ref=?", (ref,))
                    if u and u.get("remote_digest"):
                        self.db.execute("UPDATE n_updates SET blocked_digest=? WHERE ref=?", (u["remote_digest"], ref))
                except Exception:  # noqa: BLE001
                    pass
        self.sink.job_update(upd)

    # ================================================================== report
    def build_report(self) -> dict:
        cfg = self.config()
        docker_ok, docker_error = True, None
        try:
            disc = self.discover(max_age=15)
        except DockerUnavailable as e:
            docker_ok, docker_error = False, str(e)
            disc = {"containers": [], "images": {}, "at": time.time()}
        containers = disc["containers"]
        used_refs = {c["image_ref"] for c in containers}
        updates = {r: u for r, u in self.update_rows().items() if r in used_refs}
        projects ={r["name"]: jload(r["data"], {}) for r in self.db.query("SELECT name, data FROM n_projects")}
        image_ids = {c["image_id"] for c in containers}
        images = {}
        for r in self.db.query("SELECT * FROM n_images"):
            if r["image_id"] not in image_ids:
                continue
            images[r["image_id"]] = {
                "refs": jload(r["refs"], []), "scanned_at": r["scanned_at"], "status": r["status"], "error": r["error"],
                "os": jload(r["os"], {}), "vulns": jload(r["vulns"], []), "scanner": r["scanner_version"],
            }
        candidates = {}
        for ref, u in updates.items():
            if u.get("status") == "update_available":
                cs = self._candidate_summary(ref, u)
                if cs:
                    candidates[ref] = {k: v for k, v in cs.items() if k != "ids"}
                    cur_ids = set()
                    for c in containers:
                        if c["image_ref"] == ref and c["image_id"] in images:
                            cur_ids = {v["id"] for v in images[c["image_id"]]["vulns"]}
                            break
                    if cur_ids:
                        new_ids = set(cs.get("ids") or [])
                        candidates[ref]["fixed"] = len(cur_ids - new_ids)
                        candidates[ref]["introduced"] = len(new_ids - cur_ids)
        envs = []
        for env in self.environments(containers):
            e = {k: v for k, v in env.items() if k != "containers"}
            e["containers"] = []
            for c in env["containers"]:
                cc = dict(c)
                cc["update_status"] = self.container_update_status(c, updates)
                envs_u = updates.get(c["image_ref"]) or {}
                cc["remote_digest"] = envs_u.get("remote_digest")
                cc["remote_first_seen"] = envs_u.get("remote_first_seen")
                cc["blocked"] = bool(envs_u.get("blocked_digest") and envs_u.get("blocked_digest") == envs_u.get("remote_digest"))
                e["containers"].append(cc)
            if env["kind"] == "compose":
                pinfo = projects.get(env["name"]) or {}
                e["compose"] = {k: pinfo.get(k) for k in ("working_dir", "config_files", "env_files", "mode", "reachable",
                                                          "error", "config_error", "services", "probed_at")}
                e["compose"]["files"] = pinfo.get("files") or []
            envs.append(e)
        last_check = self.db.kv_get("n_state", "last_check")
        nxt = self.db.kv_get("n_state", "next_check")
        me = next((c for c in containers if c["is_self"]), None)
        host = dict(self._host_info)
        host.update({
            "docker_ok": docker_ok,
            "docker_error": docker_error,
            "node_version": __version__,
            "mode": self.cfg.mode,
            "readonly": self.readonly,
            "helper_available": bool(self.docker.helper_image()) if docker_ok else False,
            "self_container": me["name"] if me else None,
            "trivy_version": self.scanner.version(),
            "trivy_db": self.scanner.db_info(),
        })
        current = self._current
        report = {
            "schema": 1,
            "generated_at": now(),
            "host": host,
            "last_check": last_check,
            "next_check": nxt,
            "environments": envs,
            "images": images,
            "updates": updates,
            "candidates": candidates,
            "active_jobs": self.active_jobs(),
            "current_job": {"id": current.id, "type": current.type, "progress": current._progress} if current else None,
            "auto_plan": self.plan_auto_updates(cfg) if docker_ok else [],
        }
        return report

    @staticmethod
    def report_hash(report: dict) -> str:
        stable = {k: v for k, v in report.items() if k not in ("generated_at", "current_job")}
        return stable_hash(stable)


def next_check_time(db: DB, schedule: dict, t: float, seed: str) -> float:
    """When the next scheduled check is due (inf for manual mode)."""
    last = db.kv_get("n_state", "last_check_started")
    nxt = next_run(schedule, last, t, seed=seed)
    if not last and nxt != float("inf"):
        # Without a previous run next_run() only knows "the next occurrence after now", which
        # moves forward on every tick.  Pin the first due time once (per schedule definition).
        key = stable_hash(schedule or {})
        pinned = db.kv_get("n_state", "first_check_due")
        if not isinstance(pinned, dict) or pinned.get("schedule") != key:
            pinned = {"schedule": key, "due": nxt}
            db.kv_set("n_state", "first_check_due", pinned)
        nxt = pinned["due"]
    return nxt


def _project_dirs(project: dict) -> list[str]:
    from .compose import _dirs
    return _dirs(project)
