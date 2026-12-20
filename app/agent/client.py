"""Agent mode: a node that connects *out* to a central Shipshape server.

* No inbound ports needed - works behind NAT / NAS firewalls.
* Long-polling over HTTPS; commands are a typed allow-list executed by the local node.
* The server certificate is verified by the system CA store, or pinned by its SHA-256
  fingerprint (SERVER_FINGERPRINT) for the hub's self-signed certificate.
* Keeps working when the server is unreachable: the local schedule and auto-update
  policies continue with the last configuration received.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import logging
import os
import socket
import ssl
import threading
import time
from urllib.parse import urlparse

import httpx

from .. import __version__
from ..config import Config
from ..core.db import DB
from ..core.util import jdump, jload
from ..node.engine import Node

log = logging.getLogger("shipshape.agent")


def _norm_fp(fp: str) -> str:
    return fp.replace(":", "").replace(" ", "").lower()


def pinned_ssl_context(url: str, fingerprint: str) -> ssl.SSLContext:
    """Fetch the server certificate, check its fingerprint, and trust exactly that certificate."""
    u = urlparse(url)
    host, port = u.hostname, u.port or 443
    probe = ssl.create_default_context()
    probe.check_hostname = False
    probe.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=15) as sock:
        with probe.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    actual = hashlib.sha256(der).hexdigest()
    if actual != _norm_fp(fingerprint):
        raise ssl.SSLError(f"server certificate fingerprint mismatch (got {actual}) - refusing to connect")
    ctx = ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(der))
    ctx.check_hostname = False          # identity is established by the pinned certificate itself
    if hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


class AgentSink:
    def __init__(self, agent: "Agent"):
        self.agent = agent

    def get_config(self) -> dict:
        return self.agent.config

    def job_update(self, update: dict) -> None:
        self.agent.queue_job_update(update)

    def report_changed(self) -> None:
        self.agent.report_dirty.set()


class Agent:
    def __init__(self, cfg: Config, db: DB):
        if not cfg.server_url or not cfg.agent_token:
            raise SystemExit("MODE=agent requires SERVER_URL and AGENT_TOKEN")
        if cfg.server_url.startswith("http://") and not cfg.allow_insecure_http:
            raise SystemExit("SERVER_URL uses plain http - use https (set ALLOW_INSECURE_HTTP=true only on a trusted LAN)")
        self.cfg = cfg
        self.db = db
        self.config_path = os.path.join(cfg.data_dir, "agent-config.json")
        self.config: dict = jload(_read(self.config_path), {}) or {}
        self.node = Node(cfg, db, AgentSink(self))
        self.report_dirty = threading.Event()
        self._updates: list[dict] = []
        self._upd_lock = threading.Lock()
        self._upd_event = threading.Event()
        self._client: httpx.Client | None = None
        self._last_hash: str | None = None
        self._server_hash_mismatch = True
        self._stop = threading.Event()

    # ------------------------------------------------------------ http
    def _make_client(self) -> httpx.Client:
        verify: ssl.SSLContext | bool = True
        if self.cfg.server_url.startswith("https://") and self.cfg.server_fingerprint:
            verify = pinned_ssl_context(self.cfg.server_url, self.cfg.server_fingerprint)
        return httpx.Client(
            base_url=self.cfg.server_url,
            verify=verify,
            timeout=httpx.Timeout(20.0, read=75.0),
            headers={"Authorization": f"Bearer {self.cfg.agent_token}", "User-Agent": f"shipshape-agent/{__version__}"},
        )

    @property
    def client(self) -> httpx.Client:
        if self._client is None:
            self._client = self._make_client()
        return self._client

    def _reset_client(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:  # noqa: BLE001
                pass
        self._client = None

    # ------------------------------------------------------------ job updates
    def queue_job_update(self, update: dict) -> None:
        with self._upd_lock:
            self._updates.append(update)
            if len(self._updates) > 5000:   # server unreachable for a long time: drop oldest progress noise
                self._updates = [u for u in self._updates if u.get("status") not in ("running",)][-5000:]
        self._upd_event.set()

    def _flush_updates(self) -> None:
        with self._upd_lock:
            batch, self._updates = self._updates[:200], self._updates[200:]
        if not batch:
            return
        try:
            r = self.client.post("/api/agent/v1/jobs", json={"updates": batch})
            r.raise_for_status()
        except Exception:
            with self._upd_lock:
                self._updates = batch + self._updates
            raise

    def _upload_report(self) -> None:
        report = self.node.build_report()
        h = self.node.report_hash(report)
        if h == self._last_hash and not self._server_hash_mismatch:
            return
        body = gzip.compress(jdump(report).encode(), compresslevel=6)
        r = self.client.put("/api/agent/v1/report", content=body,
                            headers={"Content-Encoding": "gzip", "Content-Type": "application/json", "X-Report-Hash": h})
        r.raise_for_status()
        self._last_hash = h
        self._server_hash_mismatch = False
        log.debug("report uploaded (%d bytes compressed)", len(body))

    # ------------------------------------------------------------ loops
    def _sender_loop(self) -> None:
        """Pushes job updates (fast) and reports (debounced) independently of the poll loop."""
        last_report = 0.0
        backoff = 2.0
        while not self._stop.is_set():
            self._upd_event.wait(timeout=2)
            self._upd_event.clear()
            try:
                self._flush_updates()
                due = self.report_dirty.is_set() and time.time() - last_report > 3
                if due or time.time() - last_report > 120 or self._server_hash_mismatch:
                    self.report_dirty.clear()
                    last_report = time.time()
                    self._upload_report()
                backoff = 2.0
            except Exception as e:  # noqa: BLE001
                log.debug("sender: %s", e)
                time.sleep(backoff)
                backoff = min(backoff * 2, 60)

    def _poll_loop(self) -> None:
        backoff = 2.0
        while not self._stop.is_set():
            self._heartbeat()
            try:
                info = {"hostname": socket.gethostname(), "readonly": self.cfg.agent_readonly,
                        "node_version": __version__}
                r = self.client.post("/api/agent/v1/poll", json={
                    "version": __version__, "info": info, "active_jobs": self.node.active_jobs(),
                    "report_hash": self._last_hash, "wait": 25,
                })
                if r.status_code == 401:
                    log.error("server rejected the agent token - check AGENT_TOKEN (retrying in 5 min)")
                    time.sleep(300)
                    continue
                if r.status_code == 204:
                    continue
                r.raise_for_status()
                data = r.json()
                self._apply_config(data.get("config"))
                if data.get("want_report"):
                    self._server_hash_mismatch = True
                    self._upd_event.set()
                for cmd in data.get("commands") or []:
                    ok, msg = self.node.submit(cmd)
                    if not ok:
                        self.queue_job_update({"id": cmd.get("id"), "type": cmd.get("type"), "status": "failed",
                                               "log_append": f"rejected by agent: {msg}", "progress": msg,
                                               "finished_at": time.time()})
                if backoff > 2:
                    log.info("connected to server %s", self.cfg.server_url)
                backoff = 2.0
            except ssl.SSLError as e:
                log.error("TLS error talking to server: %s", e)
                self._reset_client()
                time.sleep(min(backoff, 300))
                backoff = min(backoff * 2, 300)
            except (httpx.HTTPError, OSError, ValueError) as e:
                if backoff >= 8:
                    log.warning("server unreachable (%s) - retrying in %.0fs; local schedule keeps running", e, backoff)
                self._reset_client() if isinstance(e, (httpx.ConnectError, OSError)) else None
                time.sleep(backoff)
                backoff = min(backoff * 2, 120)

    def _heartbeat(self) -> None:
        """Touch a file each loop turn: the container HEALTHCHECK (python -m app.healthcheck) reads its age."""
        try:
            with open(os.path.join(self.cfg.data_dir, ".heartbeat"), "w", encoding="utf-8") as f:
                f.write(str(int(time.time())))
        except OSError:
            pass

    def _apply_config(self, config: dict | None) -> None:
        if not isinstance(config, dict) or config == self.config:
            return
        self.config = config
        try:
            tmp = self.config_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(config, f)
            os.replace(tmp, self.config_path)
        except OSError as e:
            log.warning("could not persist agent config: %s", e)
        self.report_dirty.set()

    def run(self) -> None:
        log.info("Shipshape agent %s connecting to %s%s", __version__, self.cfg.server_url,
                 " (read-only)" if self.cfg.agent_readonly else "")
        self.node.start()
        threading.Thread(target=self._sender_loop, name="agent-sender", daemon=True).start()
        self._poll_loop()


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None
