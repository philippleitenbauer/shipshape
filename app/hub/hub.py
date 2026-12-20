"""The hub: central state for all hosts, jobs, settings and notifications."""
from __future__ import annotations

import copy
import hmac
import logging
import secrets
import threading
import time
from typing import Any

from ..config import Config
from ..core.crypto import SecretBox
from ..core.db import DB
from ..core.defaults import (DEFAULTS, SECRET_FIELDS, SECRET_PLACEHOLDER, deep_merge, get_path, set_path)
from ..core.util import jdump, jload, new_id, now, sha256_hex, stable_hash
from .enrich import Enricher
from .notify import Notifier

log = logging.getLogger("shipshape.hub")

TERMINAL = ("success", "warning", "failed", "cancelled", "lost")
LOG_LIMIT = 300_000
LOCAL_ID = "local"


class LocalSink:
    """Connects an in-process node (local docker or demo) to the hub."""

    def __init__(self, hub: "Hub", host_id: str):
        self.hub = hub
        self.host_id = host_id

    def get_config(self) -> dict:
        return self.hub.node_config(self.host_id)

    def job_update(self, update: dict) -> None:
        self.hub.apply_job_update(self.host_id, update)

    def report_changed(self) -> None:
        self.hub.mark_dirty(self.host_id)


class Hub:
    def __init__(self, cfg: Config, db: DB):
        self.cfg = cfg
        self.db = db
        self.box = SecretBox(cfg.data_dir, cfg.secret_key)
        self.nodes: dict[str, Any] = {}           # in-process nodes by host id
        self._reports: dict[str, dict] = {}
        self._dirty: dict[str, float] = {}
        self._built: dict[str, float] = {}
        self._wake: set[str] = set()
        self._lock = threading.RLock()
        self.version = 0                           # bumps on any change that affects views
        self.enricher = Enricher(self)
        self.notifier = Notifier(self)
        self._stop = threading.Event()
        self._settings_cache: dict | None = None

    # ================================================================ lifecycle
    def start(self) -> None:
        # jobs that were running in this process when it stopped can never finish
        self.db.execute(
            "UPDATE jobs SET status='lost', progress='interrupted by restart', finished_at=?, updated_at=? "
            "WHERE host_id IN (SELECT id FROM hosts WHERE kind IN ('local','demo')) "
            "AND status IN ('queued','dispatched','running') AND type != 'self_update'",
            (now(), now()),
        )
        for row in self.db.query("SELECT id, report FROM hosts WHERE report IS NOT NULL"):
            rep = jload(row["report"])
            if rep:
                self._reports[row["id"]] = rep
        for host_id, node in self.nodes.items():
            node.start()
        threading.Thread(target=self._housekeeping, name="hub-housekeeping", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        for node in self.nodes.values():
            node.stop()

    def attach_node(self, host_id: str, name: str, kind: str, node_factory) -> Any:
        self.ensure_host(host_id, name, kind)
        node = node_factory(LocalSink(self, host_id))
        self.nodes[host_id] = node
        return node

    def bump(self) -> None:
        with self._lock:
            self.version += 1

    # ================================================================ settings
    def settings(self) -> dict:
        """Effective settings with secrets decrypted (internal use only)."""
        with self._lock:
            if self._settings_cache is None:
                stored = self.db.kv_get("settings", "config", {}) or {}
                merged = deep_merge(DEFAULTS, stored)
                for path in SECRET_FIELDS:
                    v = get_path(merged, path)
                    if v:
                        set_path(merged, path, self.box.decrypt(v))
                for r in merged.get("registries") or []:
                    if r.get("password"):
                        r["password"] = self.box.decrypt(r["password"])
                self._settings_cache = merged
            return copy.deepcopy(self._settings_cache)

    def settings_public(self) -> dict:
        s = self.settings()
        for path in SECRET_FIELDS:
            if get_path(s, path):
                set_path(s, path, SECRET_PLACEHOLDER)
        for r in s.get("registries") or []:
            if r.get("password"):
                r["password"] = SECRET_PLACEHOLDER
        return s

    def update_settings(self, incoming: dict) -> dict:
        current = self.settings()
        merged = deep_merge(current, _sanitize_settings(incoming))
        # secret fields: placeholder means "keep"
        for path in SECRET_FIELDS:
            if get_path(merged, path) == SECRET_PLACEHOLDER:
                set_path(merged, path, get_path(current, path) or "")
        if "registries" in incoming:
            old = {(r.get("registry"), r.get("username")): r.get("password") for r in current.get("registries") or []}
            regs = []
            for r in incoming.get("registries") or []:
                if not isinstance(r, dict) or not (r.get("registry") or "").strip():
                    continue
                pw = r.get("password") or ""
                if pw == SECRET_PLACEHOLDER:
                    pw = old.get((r.get("registry"), r.get("username")), "")
                regs.append({"registry": r["registry"].strip(), "username": (r.get("username") or "").strip(), "password": pw})
            merged["registries"] = regs
        stored = copy.deepcopy(merged)
        for path in SECRET_FIELDS:
            v = get_path(stored, path)
            if v:
                set_path(stored, path, self.box.encrypt(v))
        for r in stored.get("registries") or []:
            if r.get("password"):
                r["password"] = self.box.encrypt(r["password"])
        self.db.kv_set("settings", "config", stored)
        with self._lock:
            self._settings_cache = None
        self.bump()
        for hid in list(self.nodes):
            self.mark_dirty(hid)
        with self._lock:
            self._wake.update(h["id"] for h in self.list_hosts() if h["kind"] == "agent")
        return self.settings_public()

    def node_config(self, host_id: str) -> dict:
        s = self.settings()
        policies = {r["target"]: r["policy"] for r in self.db.query("SELECT target, policy FROM policies WHERE host_id=?", (host_id,))}
        return {
            "schedule": s["schedule"],
            "updates": s["updates"],
            "scanner": s["scanner"],
            "registries": s.get("registries") or [],
            "policies": policies,
        }

    # ================================================================ hosts
    def ensure_host(self, host_id: str, name: str, kind: str) -> None:
        row = self.db.one("SELECT id, name FROM hosts WHERE id=?", (host_id,))
        if not row:
            self.db.execute("INSERT INTO hosts(id, name, kind, created_at, last_seen) VALUES (?,?,?,?,?)",
                            (host_id, name, kind, now(), now()))
        elif name and kind != "agent" and row["name"] != name:
            self.db.execute("UPDATE hosts SET name=? WHERE id=?", (name, host_id))

    def list_hosts(self) -> list[dict]:
        rows = self.db.query("SELECT id, name, kind, created_at, last_seen, last_ip, agent_version, info, report_at, enabled "
                             "FROM hosts ORDER BY kind='agent', name")
        offline_after = float(self.settings()["hosts"].get("offline_minutes", 15)) * 60
        out = []
        for r in rows:
            r["info"] = jload(r["info"], {}) or {}
            if r["kind"] in ("local", "demo"):
                r["online"] = r["id"] in self.nodes
            else:
                r["online"] = bool(r["last_seen"] and now() - r["last_seen"] < max(offline_after, 120))
            out.append(r)
        return out

    def host(self, host_id: str) -> dict | None:
        return next((h for h in self.list_hosts() if h["id"] == host_id), None)

    def create_agent_host(self, name: str) -> tuple[dict, str]:
        host_id = "h" + secrets.token_hex(5)
        secret = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO hosts(id, name, kind, token_hash, created_at) VALUES (?,?,?,?,?)",
                        (host_id, name.strip()[:80] or host_id, "agent", sha256_hex(secret), now()))
        self.bump()
        return self.host(host_id), f"{host_id}.{secret}"

    def rotate_token(self, host_id: str) -> str | None:
        row = self.db.one("SELECT kind FROM hosts WHERE id=?", (host_id,))
        if not row or row["kind"] != "agent":
            return None
        secret = secrets.token_urlsafe(32)
        self.db.execute("UPDATE hosts SET token_hash=? WHERE id=?", (sha256_hex(secret), host_id))
        return f"{host_id}.{secret}"

    def rename_host(self, host_id: str, name: str) -> None:
        self.db.execute("UPDATE hosts SET name=? WHERE id=?", (name.strip()[:80], host_id))
        self.bump()

    def delete_host(self, host_id: str) -> bool:
        row = self.db.one("SELECT kind FROM hosts WHERE id=?", (host_id,))
        if not row or row["kind"] != "agent":
            return False
        with self.db.tx() as c:
            c.execute("DELETE FROM hosts WHERE id=?", (host_id,))
            c.execute("DELETE FROM policies WHERE host_id=?", (host_id,))
            c.execute("UPDATE jobs SET status='cancelled', finished_at=?, updated_at=? WHERE host_id=? AND status IN ('queued','dispatched')",
                      (now(), now(), host_id))
        with self._lock:
            self._reports.pop(host_id, None)
        self.bump()
        return True

    def verify_agent_token(self, token: str) -> dict | None:
        if not token or "." not in token:
            return None
        host_id, secret = token.split(".", 1)
        row = self.db.one("SELECT id, token_hash, enabled, kind FROM hosts WHERE id=?", (host_id,))
        if not row or row["kind"] != "agent" or not row["token_hash"]:
            return None
        if not hmac.compare_digest(row["token_hash"], sha256_hex(secret)):
            return None
        if not row["enabled"]:
            return None
        return row

    def agent_seen(self, host_id: str, ip: str, version: str | None, info: dict | None) -> None:
        row = self.db.one("SELECT offline_notified, name FROM hosts WHERE id=?", (host_id,))
        self.db.execute("UPDATE hosts SET last_seen=?, last_ip=?, agent_version=?, info=COALESCE(?, info), offline_notified=0 WHERE id=?",
                        (now(), ip, version, jdump(info) if info else None, host_id))
        if row and row["offline_notified"]:
            self.notifier.host_back_online(row["name"])
            self.bump()

    # ================================================================ reports
    def mark_dirty(self, host_id: str) -> None:
        with self._lock:
            self._dirty.setdefault(host_id, time.time())

    def report(self, host_id: str) -> dict | None:
        with self._lock:
            return self._reports.get(host_id)

    def reports(self) -> dict[str, dict]:
        with self._lock:
            return dict(self._reports)

    def report_hash(self, host_id: str) -> str | None:
        row = self.db.one("SELECT report_hash FROM hosts WHERE id=?", (host_id,))
        return row["report_hash"] if row else None

    def ingest_report(self, host_id: str, report: dict, rhash: str | None = None) -> None:
        if not isinstance(report, dict) or report.get("schema") != 1:
            raise ValueError("unsupported report format")
        rhash = rhash or stable_hash({k: v for k, v in report.items() if k not in ("generated_at", "current_job")})
        with self._lock:
            prev = self._reports.get(host_id)
            self._reports[host_id] = report
        self.db.execute("UPDATE hosts SET report=?, report_hash=?, report_at=?, info=? WHERE id=?",
                        (jdump(report), rhash, now(), jdump(report.get("host") or {}), host_id))
        self.bump()
        try:
            self.notifier.on_report(host_id, report, prev)
        except Exception as e:  # noqa: BLE001
            log.warning("notification processing failed: %s", e)

    def _refresh_inprocess_reports(self) -> None:
        t = time.time()
        for host_id, node in list(self.nodes.items()):
            with self._lock:
                dirty_since = self._dirty.get(host_id)
            last = self._built.get(host_id, 0)
            due_dirty = dirty_since is not None and t - dirty_since >= 1.5 and t - last >= 2
            due_periodic = t - last >= 30
            if not (due_dirty or due_periodic):
                continue
            with self._lock:
                self._dirty.pop(host_id, None)
            self._built[host_id] = t
            try:
                rep = node.build_report()
                h = node.report_hash(rep)
                if h != self.report_hash(host_id) or host_id not in self._reports:
                    self.ingest_report(host_id, rep, h)
                else:
                    with self._lock:
                        self._reports[host_id] = rep   # keep current_job fresh
                self.db.execute("UPDATE hosts SET last_seen=? WHERE id=?", (now(), host_id))
            except Exception as e:  # noqa: BLE001
                log.warning("building report for %s failed: %s", host_id, e)

    # ================================================================ jobs
    def create_job(self, host_id: str, jtype: str, params: dict | None, origin: str = "user", user: str | None = None) -> dict:
        host = self.db.one("SELECT id, kind FROM hosts WHERE id=?", (host_id,))
        if not host:
            raise ValueError("unknown host")
        job_id = new_id()
        t = now()
        self.db.execute(
            "INSERT INTO jobs(id, host_id, type, params, origin, requested_by, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (job_id, host_id, jtype, jdump(params or {}), origin, user, "queued", t, t),
        )
        cmd = {"id": job_id, "type": jtype, "params": params or {}, "origin": origin, "requested_by": user}
        node = self.nodes.get(host_id)
        if node is not None:
            ok, msg = node.submit(cmd)
            if not ok:
                self._finish_job(job_id, "failed", msg)
        else:
            with self._lock:
                self._wake.add(host_id)
        self.bump()
        return self.job(job_id)

    def _finish_job(self, job_id: str, status: str, message: str) -> None:
        self.db.execute("UPDATE jobs SET status=?, progress=?, log=log || ?, finished_at=?, updated_at=? WHERE id=?",
                        (status, message, f"{message}\n", now(), now(), job_id))

    def take_commands(self, host_id: str) -> list[dict]:
        with self._lock:
            self._wake.discard(host_id)
        rows = self.db.query("SELECT id, type, params, origin, requested_by FROM jobs WHERE host_id=? AND status='queued' ORDER BY created_at",
                             (host_id,))
        cmds = []
        for r in rows:
            n = self.db.execute("UPDATE jobs SET status='dispatched', dispatched_at=?, updated_at=? WHERE id=? AND status='queued'",
                                (now(), now(), r["id"]))
            if n:
                cmds.append({"id": r["id"], "type": r["type"], "params": jload(r["params"], {}),
                             "origin": r["origin"], "requested_by": r["requested_by"]})
        return cmds

    def has_wake(self, host_id: str) -> bool:
        with self._lock:
            return host_id in self._wake

    def apply_job_update(self, host_id: str, upd: dict) -> None:
        job_id = upd.get("id")
        if not job_id or not isinstance(job_id, str) or len(job_id) > 64:
            return
        row = self.db.one("SELECT host_id, status, notified FROM jobs WHERE id=?", (job_id,))
        t = now()
        status = upd.get("status") or "running"
        if status not in ("queued", "dispatched", "running") + TERMINAL:
            status = "running"
        if row is None:
            jtype = upd.get("type") if isinstance(upd.get("type"), str) else "unknown"
            self.db.execute(
                "INSERT INTO jobs(id, host_id, type, params, origin, requested_by, status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (job_id, host_id, jtype[:32], jdump(upd.get("params") or {}), str(upd.get("origin") or "system")[:16],
                 upd.get("requested_by"), "queued", t, t),
            )
            row = {"host_id": host_id, "status": "queued", "notified": 0}
        if row["host_id"] != host_id:
            log.warning("host %s tried to update job of host %s", host_id, row["host_id"])
            return
        if row["status"] in TERMINAL and status not in TERMINAL:
            return  # never resurrect finished jobs
        sets = ["status=?", "updated_at=?"]
        vals: list[Any] = [status, t]
        if upd.get("progress") is not None:
            sets.append("progress=?")
            vals.append(str(upd["progress"])[:500])
        if upd.get("log_append"):
            sets.append("log = substr(log || ?, -?)")
            vals += [str(upd["log_append"]) + "\n", LOG_LIMIT]
        if "result" in upd and upd["result"] is not None:
            sets.append("result=?")
            vals.append(jdump(upd["result"]))
        if status == "running":
            sets.append("started_at=COALESCE(started_at, ?)")
            vals.append(upd.get("started_at") or t)
        if status in TERMINAL:
            sets.append("finished_at=COALESCE(finished_at, ?)")
            vals.append(upd.get("finished_at") or t)
        vals.append(job_id)
        self.db.execute(f"UPDATE jobs SET {', '.join(sets)} WHERE id=?", tuple(vals))
        self.bump()
        if status in TERMINAL and not row.get("notified"):
            self.db.execute("UPDATE jobs SET notified=1 WHERE id=?", (job_id,))
            try:
                self.notifier.on_job(self.job(job_id))
            except Exception as e:  # noqa: BLE001
                log.warning("job notification failed: %s", e)

    def reconcile_agent_jobs(self, host_id: str, active: list[str]) -> None:
        """Jobs the hub thinks are running on an agent that no longer knows them were lost (agent restart)."""
        rows = self.db.query("SELECT id, type, dispatched_at FROM jobs WHERE host_id=? AND status IN ('dispatched','running')", (host_id,))
        for r in rows:
            if r["id"] in active or r["type"] == "self_update":
                continue
            if r["dispatched_at"] and now() - r["dispatched_at"] > 90:
                self._finish_job(r["id"], "lost", "the agent no longer runs this job (restarted?)")

    def job(self, job_id: str, with_log: bool = True) -> dict | None:
        cols = "*" if with_log else "id, host_id, type, params, origin, requested_by, status, progress, result, created_at, started_at, finished_at, updated_at"
        r = self.db.one(f"SELECT {cols} FROM jobs WHERE id=?", (job_id,))
        return _job_out(r) if r else None

    def jobs(self, limit: int = 100, host_id: str | None = None, active_only: bool = False) -> list[dict]:
        where, params = [], []
        if host_id:
            where.append("host_id=?")
            params.append(host_id)
        if active_only:
            where.append("status IN ('queued','dispatched','running')")
        sql = ("SELECT id, host_id, type, params, origin, requested_by, status, progress, result, created_at, started_at, "
               "finished_at, updated_at FROM jobs")
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        return [_job_out(r) for r in self.db.query(sql, tuple(params))]

    def cancel_job(self, job_id: str) -> bool:
        n = self.db.execute("UPDATE jobs SET status='cancelled', finished_at=?, updated_at=?, progress='cancelled by user' "
                            "WHERE id=? AND status='queued'", (now(), now(), job_id))
        self.bump()
        return bool(n)

    # ================================================================ policies / ignores
    def set_policy(self, host_id: str, target: str, policy: str | None) -> None:
        if policy in (None, "", "inherit"):
            self.db.execute("DELETE FROM policies WHERE host_id=? AND target=?", (host_id, target))
        else:
            self.db.execute("INSERT INTO policies(host_id, target, policy, updated_at) VALUES (?,?,?,?) "
                            "ON CONFLICT(host_id, target) DO UPDATE SET policy=excluded.policy, updated_at=excluded.updated_at",
                            (host_id, target, policy, now()))
        self.bump()
        if host_id in self.nodes:
            self.mark_dirty(host_id)
        else:
            with self._lock:
                self._wake.add(host_id)

    def policies(self) -> dict[str, dict[str, str]]:
        out: dict[str, dict[str, str]] = {}
        for r in self.db.query("SELECT host_id, target, policy FROM policies"):
            out.setdefault(r["host_id"], {})[r["target"]] = r["policy"]
        return out

    def ignores(self) -> list[dict]:
        return self.db.query("SELECT * FROM vuln_ignores WHERE expires_at IS NULL OR expires_at > ? ORDER BY created_at DESC", (now(),))

    def add_ignore(self, vuln_id: str, scope: str, reason: str, days: int | None, user: str | None) -> None:
        expires = now() + days * 86400 if days else None
        self.db.execute("INSERT INTO vuln_ignores(vuln_id, scope, reason, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)",
                        (vuln_id.strip()[:64], (scope or "*").strip()[:200], (reason or "").strip()[:500], user, now(), expires))
        self.bump()

    def delete_ignore(self, ignore_id: int) -> None:
        self.db.execute("DELETE FROM vuln_ignores WHERE id=?", (ignore_id,))
        self.bump()

    # ================================================================ housekeeping
    def _housekeeping(self) -> None:
        last_minute = 0.0
        last_enrich = 0.0
        while not self._stop.is_set():
            try:
                self._refresh_inprocess_reports()
                t = time.time()
                if t - last_minute >= 60:
                    last_minute = t
                    self._minute_tasks()
                if t - last_enrich >= 600 or (t - last_enrich >= 30 and self.enricher.eol_missing()):
                    last_enrich = t
                    threading.Thread(target=self._enrich_safe, daemon=True).start()
            except Exception as e:  # noqa: BLE001
                log.warning("housekeeping failed: %s", e)
            self._stop.wait(1)

    def _enrich_safe(self) -> None:
        try:
            if self.enricher.refresh():
                self.bump()
                # new KEV / lifecycle data can turn existing findings into alerts; notification
                # keys are de-duplicated, so this only sends what has not been sent before
                for host_id, report in self.reports().items():
                    try:
                        self.notifier.on_report(host_id, report, report)
                    except Exception as e:  # noqa: BLE001
                        log.warning("notification processing failed: %s", e)
        except Exception as e:  # noqa: BLE001
            log.info("enrichment refresh failed: %s", e)

    def _minute_tasks(self) -> None:
        t = now()
        s = self.settings()
        offline_after = float(s["hosts"].get("offline_minutes", 15)) * 60
        for r in self.db.query("SELECT id, name, last_seen, offline_notified FROM hosts WHERE kind='agent' AND enabled=1"):
            if r["last_seen"] and t - r["last_seen"] > offline_after and not r["offline_notified"]:
                self.db.execute("UPDATE hosts SET offline_notified=1 WHERE id=?", (r["id"],))
                self.notifier.host_offline(r["name"], r["last_seen"])
                self.bump()
        # expire stale queue entries / lost jobs
        self.db.execute("UPDATE jobs SET status='cancelled', progress='expired (host did not pick it up within 24h)', finished_at=?, updated_at=? "
                        "WHERE status='queued' AND created_at < ?", (t, t, t - 86400))
        self.db.execute("UPDATE jobs SET status='lost', progress='no progress for 3 hours', finished_at=?, updated_at=? "
                        "WHERE status IN ('dispatched','running') AND updated_at < ?", (t, t, t - 3 * 3600))
        self.db.execute("DELETE FROM jobs WHERE created_at < ? AND status IN ('success','cancelled') AND type IN ('check','refresh','scan')",
                        (t - 30 * 86400,))
        self.db.execute("DELETE FROM jobs WHERE created_at < ?", (t - 365 * 86400,))
        self.db.execute("DELETE FROM sessions WHERE expires_at < ?", (t,))
        self.db.execute("DELETE FROM notified WHERE first_at < ?", (t - 180 * 86400,))


def _job_out(r: dict) -> dict:
    r = dict(r)
    r["params"] = jload(r.get("params"), {}) or {}
    r["result"] = jload(r.get("result"), None)
    r.pop("notified", None)
    return r


def _sanitize_settings(incoming: dict) -> dict:
    """Keep only known top-level sections and coerce obvious types."""
    if not isinstance(incoming, dict):
        return {}
    out = {k: v for k, v in incoming.items() if k in DEFAULTS and k != "registries"}
    sch = out.get("schedule")
    if isinstance(sch, dict):
        if sch.get("mode") not in (None, "interval", "daily", "manual"):
            sch["mode"] = "interval"
        if "interval_minutes" in sch:
            try:
                sch["interval_minutes"] = max(5, min(int(sch["interval_minutes"]), 7 * 24 * 60))
            except (TypeError, ValueError):
                sch["interval_minutes"] = 360
    upd = out.get("updates")
    if isinstance(upd, dict):
        if upd.get("default_policy") not in (None, "auto", "notify", "ignore"):
            upd["default_policy"] = "notify"
        if upd.get("self_update") not in (None, "off", "notify", "auto"):
            upd["self_update"] = "notify"
        for k, lo, hi in (("min_age_hours", 0, 24 * 30), ("verify_timeout", 15, 1800), ("stable_seconds", 3, 600)):
            if k in upd:
                try:
                    upd[k] = max(lo, min(float(upd[k]) if k == "min_age_hours" else int(upd[k]), hi))
                except (TypeError, ValueError):
                    upd.pop(k)
    sc = out.get("scanner")
    if isinstance(sc, dict):
        for k, lo, hi in (("rescan_hours", 1, 24 * 30), ("timeout_minutes", 1, 120)):
            if k in sc:
                try:
                    sc[k] = max(lo, min(int(sc[k]), hi))
                except (TypeError, ValueError):
                    sc.pop(k)
    return out
