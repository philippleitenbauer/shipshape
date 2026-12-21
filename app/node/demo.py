"""Demo node: realistic synthetic data so the portal can be explored without Docker (DEMO=true)."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import random
import threading
import time

from .. import __version__
from ..core.eol import detect_software
from ..core.util import new_id, now, stable_hash

PKGS = [("openssl", "3.0.11-1"), ("libc6", "2.36-9"), ("zlib1g", "1.2.13"), ("curl", "7.88.1-10"), ("libxml2", "2.9.14"),
        ("busybox", "1.36.1-r2"), ("libexpat1", "2.5.0"), ("golang.org/x/net", "v0.17.0"), ("github.com/docker/docker", "v24.0.7"),
        ("urllib3", "1.26.18"), ("requests", "2.31.0"), ("pillow", "10.0.1"), ("node-tar", "6.1.11"), ("express", "4.18.2"),
        ("log4j-core", "2.14.1"), ("libssh", "0.10.4"), ("sqlite3", "3.40.1"), ("perl-base", "5.36.0"), ("ncurses", "6.4"), ("systemd", "252.17")]
TITLES = ["Heap buffer overflow in parser", "Denial of service via crafted request", "Remote code execution through deserialization",
          "Improper certificate validation", "Path traversal allows file read", "Integer overflow leads to memory corruption",
          "HTTP request smuggling", "Use-after-free in connection handling", "Information disclosure via timing side channel",
          "Privilege escalation through race condition"]
KEV_DEMO = ["CVE-2021-44228", "CVE-2023-44487", "CVE-2024-3094", "CVE-2023-4911"]


def _rng(seed: str) -> random.Random:
    return random.Random(int(hashlib.sha256(seed.encode()).hexdigest()[:12], 16))


def _vulns(seed: str, n: int, crit_bias: float = 0.1) -> list[dict]:
    r = _rng(seed)
    out = []
    for i in range(n):
        roll = r.random()
        if roll < crit_bias:
            sev, score = "CRITICAL", round(r.uniform(9.0, 10.0), 1)
        elif roll < crit_bias + 0.25:
            sev, score = "HIGH", round(r.uniform(7.0, 8.9), 1)
        elif roll < crit_bias + 0.65:
            sev, score = "MEDIUM", round(r.uniform(4.0, 6.9), 1)
        else:
            sev, score = "LOW", round(r.uniform(0.5, 3.9), 1)
        pkg, ver = r.choice(PKGS)
        year = r.choice([2022, 2023, 2024, 2025, 2026])
        cve = f"CVE-{year}-{r.randint(1000, 52000)}"
        if sev == "CRITICAL" and r.random() < 0.35:
            cve = r.choice(KEV_DEMO)
        fix = f"{ver.rsplit('.', 1)[0]}.{r.randint(20, 99)}" if r.random() < 0.6 else ""
        out.append({
            "id": cve, "pkg": pkg, "ver": ver, "fix": fix, "sev": sev, "cvss": score if r.random() > 0.05 else None,
            "vec": f"CVSS:3.1/AV:N/AC:{r.choice('LH')}/PR:N/UI:{r.choice('NR')}/S:U/C:H/I:H/A:H", "src": r.choice(["nvd", "ghsa", "redhat"]),
            "cv": "3.1", "title": f"{pkg}: {r.choice(TITLES)}", "url": f"https://avd.aquasec.com/nvd/{cve.lower()}",
            "pub": f"{year}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}", "status": "fixed" if fix else "affected",
            "type": "debian", "target": "image",
        })
    return out


def _cid(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _iid(seed: str) -> str:
    return "sha256:" + hashlib.sha256(("img" + seed).encode()).hexdigest()


class DemoNode:
    def __init__(self, sink, profile: str):
        self.sink = sink
        self.profile = profile
        self._lock = threading.Lock()
        self._pending: dict[str, dict] = {}
        self._current = None
        self.state = self._build_state(profile)
        self._last_check = {"started": now() - 3600 * 2, "finished": now() - 3600 * 2 + 240, "status": "success", "warnings": []}
        self._next_check = now() + 4 * 3600

    # ------------------------------------------------------------ fake world
    def _build_state(self, profile: str) -> dict:
        if profile == "nas":
            spec = [
                ("compose", "immich", [("immich-server", "ghcr.io/immich-app/immich-server:v1.119.0", 28, 0.12, "update_available", True),
                                       ("immich-machine-learning", "ghcr.io/immich-app/immich-machine-learning:v1.119.0", 44, 0.08, "update_available", False),
                                       ("redis", "redis:7.2-alpine", 3, 0.0, "up_to_date", False),
                                       ("database", "tensorchord/pgvecto-rs:pg14-v0.2.0", 61, 0.1, "up_to_date", False)]),
                ("compose", "media", [("sonarr", "lscr.io/linuxserver/sonarr:latest", 9, 0.0, "update_available", True),
                                      ("radarr", "lscr.io/linuxserver/radarr:latest", 9, 0.0, "up_to_date", True),
                                      ("prowlarr", "lscr.io/linuxserver/prowlarr:latest", 7, 0.0, "up_to_date", False),
                                      ("qbittorrent", "lscr.io/linuxserver/qbittorrent:4.6.2", 18, 0.05, "up_to_date", True)]),
                ("compose", "homeassistant", [("homeassistant", "ghcr.io/home-assistant/home-assistant:2024.10.1", 35, 0.06, "update_available", True)]),
                ("compose", "shipshape", [("shipshape", "shipshape:latest", 2, 0.0, "up_to_date", True)]),
                ("standalone", "portainer", [(None, "portainer/portainer-ce:2.19.4", 22, 0.18, "update_available", True)]),
                ("standalone", "watchtower-old", [(None, "containrrr/watchtower:1.5.3", 31, 0.2, "up_to_date", False)]),
            ]
        else:
            spec = [
                ("compose", "nextcloud", [("app", "nextcloud:29-apache", 120, 0.07, "update_available", True),
                                          ("db", "mariadb:10.11", 16, 0.0, "up_to_date", False),
                                          ("redis", "redis:7-alpine", 2, 0.0, "up_to_date", False)]),
                ("compose", "paperless", [("webserver", "ghcr.io/paperless-ngx/paperless-ngx:2.11", 48, 0.04, "up_to_date", True),
                                          ("broker", "redis:7", 12, 0.0, "update_available", False),
                                          ("gotenberg", "docker.io/gotenberg/gotenberg:8.7", 70, 0.05, "up_to_date", False)]),
                ("standalone", "pihole", [(None, "pihole/pihole:2024.07.0", 26, 0.08, "update_available", True)]),
                ("standalone", "shipshape-agent", [(None, "shipshape:latest", 2, 0.0, "up_to_date", False)]),
            ]
        envs, images, updates = [], {}, {}
        r = _rng(profile)
        for kind, name, members in spec:
            env = {"id": f"{'project' if kind == 'compose' else 'container'}:{name}", "kind": kind, "name": name, "containers": []}
            for svc, ref, nv, crit, ustat, exposed in members:
                cname = f"{name}-{svc}-1" if svc else name
                iid = _iid(profile + ref)
                is_self = ref == "shipshape:latest"
                c = {
                    "id": _cid(profile + cname), "name": cname, "image_ref": ref, "image_id": iid,
                    "image_created": now() - r.randint(5, 500) * 86400, "image_size": r.randint(40, 900) * 1024 * 1024,
                    "image_platform": "linux/amd64", "state": "running" if cname != "watchtower-old" else "exited",
                    "health": r.choice([None, "healthy"]), "exit_code": 0, "started_at": now() - r.randint(1, 40) * 86400,
                    "created": now() - r.randint(40, 90) * 86400, "restart_count": 0, "restart_policy": "unless-stopped",
                    "project": name if kind == "compose" else None, "service": svc,
                    "compose_working_dir": f"/volume1/docker/{name}" if kind == "compose" else None,
                    "compose_config_files": [f"/volume1/docker/{name}/compose.yaml"] if kind == "compose" else [],
                    "compose_env_files": [], "labels": {"shipshape.self": "true"} if is_self else {},
                    "ports": [{"ip": "0.0.0.0", "host_port": str(r.randint(3000, 9999)), "container_port": "80", "proto": "tcp"}] if exposed else [],
                    "network_mode": "bridge", "networks": [f"{name}_default"], "auto_remove": False, "is_self": is_self,
                    "is_helper": False, "ref_image_id": iid, "update_status": ustat,
                    "remote_digest": "sha256:" + hashlib.sha256((ref + "new").encode()).hexdigest() if ustat == "update_available" else None,
                    "remote_first_seen": now() - r.randint(1, 72) * 3600 if ustat == "update_available" else None,
                    "blocked": False,
                }
                audit = []
                if svc in ("database", "db") or name == "portainer":
                    audit.append({"rule": "docker_socket" if name == "portainer" else "sensitive_port",
                                  "severity": "high" if name == "portainer" else "medium",
                                  "title": "Docker socket mounted" if name == "portainer" else "Sensitive service published on all interfaces",
                                  "detail": "/var/run/docker.sock -> /var/run/docker.sock" if name == "portainer" else "5432 (PostgreSQL)",
                                  "fix": "Use a socket proxy with a minimal allow-list." if name == "portainer" else "Bind to 127.0.0.1."})
                if is_self:
                    audit.append({"rule": "docker_socket", "severity": "info", "title": "Docker socket mounted (required by Shipshape)",
                                  "detail": "", "fix": ""})
                if svc == "homeassistant":
                    audit.append({"rule": "host_network", "severity": "medium", "title": "Uses the host network",
                                  "detail": "All ports the process opens are exposed on the host.", "fix": "Use a bridge network."})
                    audit.append({"rule": "privileged", "severity": "high", "title": "Runs in privileged mode",
                                  "detail": "Full access to host devices.", "fix": "Pass through only required devices."})
                    c["network_mode"] = "host"
                if ref.endswith(":latest"):
                    audit.append({"rule": "latest_tag", "severity": "low", "title": "Uses the 'latest' (or no) tag", "detail": ref, "fix": ""})
                audit.append({"rule": "root_user", "severity": "low", "title": "Process runs as root inside the container", "detail": "", "fix": ""})
                audit.append({"rule": "no_limits", "severity": "info", "title": "No CPU/memory limits", "detail": "", "fix": ""})
                c["audit"] = audit
                c["software"] = detect_software(ref, {"Config": {"Env": DEMO_ENV.get(ref, [])}})
                env["containers"].append(c)
                eosl = name == "watchtower-old"
                images[iid] = {"refs": [ref], "scanned_at": now() - r.randint(1, 20) * 3600, "status": "ok", "error": None,
                               "os": {"family": "alpine" if "alpine" in ref else "debian", "name": "3.12.0" if eosl else "12.7", "eosl": eosl},
                               "vulns": _vulns(profile + ref, nv, crit), "scanner": "0.73.0"}
                newer = None
                if ref.endswith(("v1.119.0",)):
                    newer = {"tag": "v1.123.0", "kind": "minor", "line": None}
                elif "2024.10.1" in ref:
                    newer = {"tag": "2026.12.1", "kind": "major", "line": {"tag": "2024.12.5", "kind": "minor"}}
                elif "29-apache" in ref:
                    newer = {"tag": "31-apache", "kind": "major", "line": None}
                elif ref.endswith("gotenberg:8.7"):
                    # a fixed version tag that is never rebuilt, while Gotenberg 9 is a breaking major
                    newer = {"tag": "9.16", "kind": "major", "line": {"tag": "8.40", "kind": "minor"}}
                    c["image_created"] = now() - 920 * 86400
                updates[ref] = {"ref": ref, "status": ustat, "checked_at": now() - 1800,
                                "local_digests": ["sha256:" + hashlib.sha256(ref.encode()).hexdigest()],
                                "remote_digest": c["remote_digest"] or "sha256:" + hashlib.sha256(ref.encode()).hexdigest(),
                                "remote_first_seen": c["remote_first_seen"], "newer": newer, "blocked_digest": None}
            if kind == "compose":
                env["compose"] = {
                    "working_dir": f"/volume1/docker/{name}", "config_files": [f"/volume1/docker/{name}/compose.yaml"], "env_files": [],
                    "mode": "helper", "reachable": True, "error": None, "config_error": None, "probed_at": now() - 1800,
                    "services": {m[0]: {"image": m[1], "build": False} for m in members},
                    "files": [{"path": f"/volume1/docker/{name}/compose.yaml", "content": self._compose_text(name, members)}],
                }
            envs.append(env)
        return {"environments": envs, "images": images, "updates": updates}

    @staticmethod
    def _compose_text(name: str, members) -> str:
        lines = ["services:"]
        for svc, ref, *_ in members:
            lines += [f"  {svc}:", f"    image: {ref}", "    restart: unless-stopped", "    environment:",
                      "      TZ: Europe/Berlin", "      DB_PASSWORD: \u2022\u2022\u2022\u2022\u2022\u2022"]
        return "\n".join(lines)

    # ------------------------------------------------------------ node interface
    def start(self) -> None:
        self.sink.report_changed()

    def stop(self) -> None:
        pass

    def active_jobs(self) -> list[str]:
        return list(self._pending)

    def submit(self, cmd: dict) -> tuple[bool, str]:
        cmd = {**cmd, "id": cmd.get("id") or new_id()}
        self._pending[cmd["id"]] = cmd
        self.sink.job_update({"id": cmd["id"], "type": cmd["type"], "params": cmd.get("params") or {},
                              "origin": cmd.get("origin", "user"), "requested_by": cmd.get("requested_by"), "status": "queued"})
        threading.Thread(target=self._run, args=(cmd,), daemon=True).start()
        return True, "queued"

    def _send(self, cmd: dict, **kw) -> None:
        self.sink.job_update({"id": cmd["id"], "type": cmd["type"], "params": cmd.get("params") or {},
                              "origin": cmd.get("origin", "user"), "requested_by": cmd.get("requested_by"), **kw})

    def _run(self, cmd: dict) -> None:
        with self._lock:   # one job at a time, like the real node
            self._current = cmd
            try:
                t = cmd["type"]
                stamp = lambda: time.strftime("%H:%M:%S")  # noqa: E731
                self._send(cmd, status="running", started_at=now(), progress="starting", log_append=f"[{stamp()}] demo job started")
                if t == "update":
                    env_id = cmd["params"]["env"]
                    env = next((e for e in self.state["environments"] if e["id"] == env_id), None)
                    if not env:
                        self._send(cmd, status="failed", progress="not found", finished_at=now())
                        return
                    changed = []
                    for c in env["containers"]:
                        if c["update_status"] not in ("update_available", "recreate_pending"):
                            continue
                        if cmd["params"].get("services") and c.get("service") not in cmd["params"]["services"]:
                            continue
                        for step in (f"Pulling {c['image_ref']}", "  Status: Downloaded newer image", f"Recreating {c['name']}",
                                     f"  {c['name']} verified: healthy"):
                            time.sleep(0.8)
                            self._send(cmd, status="running", progress=step.strip(), log_append=f"[{stamp()}] {step}")
                        c["update_status"] = "up_to_date"
                        c["image_id"] = _iid(c["image_id"] + "new")
                        c["ref_image_id"] = c["image_id"]
                        img_vulns = _vulns(c["image_id"], max(1, len(self.state["images"].get(_iid(self.profile + c["image_ref"]), {}).get("vulns", [])) // 3), 0.02)
                        self.state["images"][c["image_id"]] = {"refs": [c["image_ref"]], "scanned_at": now(), "status": "ok", "error": None,
                                                               "os": {"family": "debian", "name": "12.8", "eosl": False}, "vulns": img_vulns, "scanner": "0.73.0"}
                        self.state["updates"][c["image_ref"]]["status"] = "up_to_date"
                        changed.append(c.get("service") or c["name"])
                    msg = f"Updated {', '.join(changed)}" if changed else "Nothing to update"
                    self._send(cmd, status="success", progress=msg, log_append=f"[{stamp()}] {msg}", result={"changed": changed}, finished_at=now())
                elif t == "self_update":
                    time.sleep(2)
                    self._send(cmd, status="success", progress="Shipshape is already running the newest image",
                               log_append=f"[{stamp()}] already up to date", finished_at=now())
                else:
                    steps = ["Discovering containers", "Reading compose projects", "Checking registries for updates",
                             "Updating vulnerability database", "Scanning images"]
                    for s in steps:
                        time.sleep(0.9)
                        self._send(cmd, status="running", progress=s, log_append=f"[{stamp()}] {s}")
                    if t == "check":
                        self._last_check = {"started": now() - 5, "finished": now(), "status": "success", "warnings": []}
                    self._send(cmd, status="success", progress="Check complete", log_append=f"[{stamp()}] done", finished_at=now(),
                               result={"warnings": []})
            finally:
                self._current = None
                self._pending.pop(cmd["id"], None)
                self.sink.report_changed()

    def build_report(self) -> dict:
        st = copy.deepcopy(self.state)
        cur = self._current
        return {
            "schema": 1,
            "generated_at": now(),
            "host": {"hostname": "ds920" if self.profile == "nas" else "ts464", "os": "Synology DSM 7.2" if self.profile == "nas" else "QNAP QTS 5.2",
                     "arch": "x86_64", "cpus": 4, "memory": 8 * 1024 ** 3, "docker_version": "24.0.2" if self.profile == "nas" else "27.1.1",
                     "api_version": "1.43", "docker_ok": True, "docker_error": None, "node_version": __version__, "mode": "demo",
                     "readonly": False, "helper_available": True,
                     "self_container": "shipshape-shipshape-1" if self.profile == "nas" else "shipshape-agent",
                     "trivy_version": "0.73.0", "trivy_db": {"updated_at": now() - 5 * 3600, "present": True}},
            "last_check": self._last_check,
            "next_check": self._next_check,
            "environments": st["environments"],
            "images": st["images"],
            "updates": st["updates"],
            "candidates": {"portainer/portainer-ce:2.19.4": {"total": 6, "counts": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 3, "LOW": 2, "UNKNOWN": 0},
                                                              "max_cvss": 7.5, "fixed": 18, "introduced": 2}} if self.profile == "nas" else {},
            "active_jobs": list(self._pending),
            "current_job": {"id": cur["id"], "type": cur["type"], "progress": ""} if cur else None,
            "auto_plan": [],
        }

    @staticmethod
    def report_hash(report: dict) -> str:
        return stable_hash({k: v for k, v in report.items() if k not in ("generated_at", "current_job")})


# version variables the real images carry (what detect_software reads)
DEMO_ENV = {
    "ghcr.io/immich-app/immich-server:v1.119.0": ["NODE_VERSION=20.18.0"],
    "ghcr.io/immich-app/immich-machine-learning:v1.119.0": ["PYTHON_VERSION=3.11.10"],
    "tensorchord/pgvecto-rs:pg14-v0.2.0": ["PG_MAJOR=14", "PG_VERSION=14.13-1.pgdg120+1"],
    "redis:7.2-alpine": ["REDIS_VERSION=7.2.5"],
    "nextcloud:29-apache": ["PHP_VERSION=8.2.24", "NEXTCLOUD_VERSION=29.0.8"],
    "mariadb:10.11": ["MARIADB_VERSION=1:10.11.9+maria~ubu2204"],
    "redis:7-alpine": ["REDIS_VERSION=7.4.1"],
    "redis:7": ["REDIS_VERSION=7.4.1"],
    "ghcr.io/paperless-ngx/paperless-ngx:2.11": ["PYTHON_VERSION=3.11.9"],
}


def seed_enrichment(db) -> None:
    path = os.path.join(os.path.dirname(__file__), "demo_eol.json")
    try:
        with open(path, encoding="utf-8") as f:
            products = json.load(f)["products"]
        db.kv_set("meta", "eol_data", {p: {"fetched_at": now(), "cycles": c} for p, c in products.items()})
    except (OSError, ValueError, KeyError):
        pass
    rows = [("CVE-2021-44228", 1, "2021-12-10", 1, 0.97, 0.99), ("CVE-2023-44487", 1, "2023-10-10", 0, 0.82, 0.98),
            ("CVE-2024-3094", 1, "2024-04-01", 0, 0.41, 0.97), ("CVE-2023-4911", 1, "2023-11-21", 0, 0.12, 0.95)]
    for r in rows:
        db.execute("INSERT OR REPLACE INTO enrich(vuln_id, kev, kev_added, kev_ransomware, epss, epss_percentile, updated_at) VALUES (?,?,?,?,?,?,?)",
                   (*r, now()))
