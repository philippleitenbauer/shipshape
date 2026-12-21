"""HTTP API (portal + agents) and static file serving."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import zlib
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from starlette.middleware.base import BaseHTTPMiddleware

from .. import DEFAULT_IMAGE, __version__
from ..config import Config
from ..core.policy import POLICIES
from ..core.util import jload, now
from ..node.engine import JOB_TYPES
from .auth import Auth, password_problem
from .hub import Hub
from . import summary
from .views import Views

log = logging.getLogger("shipshape.api")
WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web")
MAX_REPORT_BYTES = 16 * 1024 * 1024   # compressed body; inflated reports may be 4x

CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
       "font-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")


class SecurityHeaders(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response


def create_app(cfg: Config, hub: Hub, auth: Auth, tls_info: dict | None = None) -> FastAPI:
    app = FastAPI(title="Shipshape", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SecurityHeaders)
    views = Views(hub)
    hub.views = views  # type: ignore[attr-defined]
    auth_off = cfg.auth == "off"

    # ------------------------------------------------------------ helpers
    def client_ip(request: Request) -> str:
        if cfg.trust_proxy:
            fwd = request.headers.get("x-forwarded-for")
            if fwd:
                return fwd.split(",")[0].strip()
        return request.client.host if request.client else "?"

    def is_https(request: Request) -> bool:
        if request.url.scheme == "https":
            return True
        return cfg.trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https"

    def current_user(request: Request) -> dict | None:
        if auth_off:
            return {"id": 0, "username": "admin (auth disabled)"}
        return auth.session_user(request.cookies.get(Auth.COOKIE))

    def require_user(request: Request) -> dict:
        user = current_user(request)
        if not user:
            raise HTTPException(401, "authentication required")
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            # CSRF: SameSite=Strict cookie + custom header + same-origin check
            if request.headers.get("x-requested-with") != "shipshape":
                raise HTTPException(403, "missing CSRF header")
            origin = request.headers.get("origin")
            if origin:
                host = request.headers.get("x-forwarded-host") if cfg.trust_proxy and request.headers.get("x-forwarded-host") else request.headers.get("host")
                if origin.split("://", 1)[-1].rstrip("/") != (host or ""):
                    raise HTTPException(403, "cross-origin request rejected")
        return user

    async def body(request: Request) -> dict:
        try:
            data = await request.json()
        except (ValueError, json.JSONDecodeError):
            raise HTTPException(400, "invalid JSON body")
        if not isinstance(data, dict):
            raise HTTPException(400, "JSON object expected")
        return data

    def set_cookie(response: Response, request: Request, token: str) -> None:
        secure = cfg.cookie_secure == "true" or (cfg.cookie_secure == "auto" and is_https(request))
        response.set_cookie(Auth.COOKIE, token, max_age=cfg.session_days * 86400, httponly=True, samesite="strict",
                            secure=secure, path="/")

    # ------------------------------------------------------------ static
    @app.get("/", include_in_schema=False)
    async def index():
        return FileResponse(os.path.join(WEB_DIR, "index.html"), headers={"Cache-Control": "no-cache"})

    @app.get("/static/{path:path}", include_in_schema=False)
    async def static(path: str):
        full = os.path.normpath(os.path.join(WEB_DIR, path))
        if not full.startswith(os.path.normpath(WEB_DIR) + os.sep) or not os.path.isfile(full):
            raise HTTPException(404)
        return FileResponse(full, headers={"Cache-Control": "no-cache"})

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        return {"ok": True, "version": __version__}

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request):
        if not cfg.metrics_token:
            raise HTTPException(404)
        tok = request.headers.get("authorization", "").removeprefix("Bearer ").strip() or request.query_params.get("token", "")
        import hmac
        if not hmac.compare_digest(tok, cfg.metrics_token):
            raise HTTPException(401)
        v = await asyncio.to_thread(views.build)
        lines = []

        def g(name: str, help_: str, samples: list[tuple[dict, float]]) -> None:
            lines.append(f"# HELP shipshape_{name} {help_}")
            lines.append(f"# TYPE shipshape_{name} gauge")
            for labels, val in samples:
                lab = ",".join(f'{k}="{str(x).replace(chr(34), "")}"' for k, x in labels.items())
                lines.append(f"shipshape_{name}{{{lab}}} {val}")

        g("host_online", "Host reachable", [({"host": h["name"]}, 1 if h["online"] else 0) for h in v["hosts"]])
        g("updates_available", "Containers with updates", [({"host": h["name"]}, h["updates"]) for h in v["hosts"]])
        samples = []
        for e in v["environments"]:
            for c in e["containers"]:
                for sev, n in c["vulns"]["counts"].items():
                    samples.append(({"host": e["host_name"], "container": c["name"], "severity": sev}, n))
        g("container_vulnerabilities", "Vulnerabilities per container and severity", samples)
        g("container_max_cvss", "Highest CVSS per container",
          [({"host": e["host_name"], "container": c["name"]}, c["vulns"]["max_cvss"]) for e in v["environments"] for c in e["containers"]])
        return PlainTextResponse("\n".join(lines) + "\n")

    # ------------------------------------------------------------ auth
    @app.get("/api/session")
    async def session(request: Request):
        user = current_user(request)
        return {
            "authenticated": bool(user),
            "user": user["username"] if user else None,
            "setup_required": (not auth_off) and not auth.has_users(),
            "auth_disabled": auth_off,
            "mode": cfg.mode,
            "version": __version__,
            "demo": cfg.demo,
        }

    def require_xhr(request: Request) -> None:
        if request.headers.get("x-requested-with") != "shipshape":
            raise HTTPException(403, "missing CSRF header")

    @app.post("/api/auth/setup")
    async def setup(request: Request):
        require_xhr(request)
        if auth.has_users():
            raise HTTPException(409, "already set up")
        ip = client_ip(request)
        if auth.login_throttle.blocked(ip):
            raise HTTPException(429, "too many attempts, try again later")
        data = await body(request)
        token = (data.get("token") or "").strip()
        if not auth.check_setup_token(token):
            auth.login_throttle.fail(ip)
            raise HTTPException(403, "invalid setup token (see the container log or setup-token.txt in the data volume)")
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        # validate before consuming the token so the user can simply retry
        if not username or len(username) > 64:
            raise HTTPException(400, "username required")
        problem = password_problem(password)
        if problem:
            raise HTTPException(400, problem)
        if not auth.consume_setup_token(token, cfg.data_dir):
            raise HTTPException(409, "setup already completed")
        auth.create_user(username, password)
        user = auth.check_login(username, password)
        resp = JSONResponse({"ok": True})
        set_cookie(resp, request, auth.create_session(user["id"], ip, request.headers.get("user-agent", "")))
        return resp

    @app.post("/api/auth/login")
    async def login(request: Request):
        require_xhr(request)
        ip = client_ip(request)
        if auth.login_throttle.blocked(ip):
            raise HTTPException(429, "too many failed logins - try again in 15 minutes")
        data = await body(request)
        user = await asyncio.to_thread(auth.check_login, data.get("username") or "", data.get("password") or "")
        if not user:
            auth.login_throttle.fail(ip)
            log.warning("failed login for %r from %s", (data.get("username") or "")[:64], ip)
            raise HTTPException(401, "invalid username or password")
        auth.login_throttle.reset(ip)
        resp = JSONResponse({"ok": True})
        set_cookie(resp, request, auth.create_session(user["id"], ip, request.headers.get("user-agent", "")))
        return resp

    @app.post("/api/auth/logout")
    async def logout(request: Request):
        auth.end_session(request.cookies.get(Auth.COOKIE))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(Auth.COOKIE, path="/")
        return resp

    @app.post("/api/auth/password")
    async def change_password(request: Request):
        user = require_user(request)
        if auth_off:
            raise HTTPException(400, "authentication is disabled")
        data = await body(request)
        row = hub.db.one("SELECT username FROM users WHERE id=?", (user["id"],))
        if not row or not await asyncio.to_thread(auth.check_login, row["username"], data.get("current") or ""):
            raise HTTPException(403, "current password is wrong")
        problem = password_problem(data.get("new") or "")
        if problem:
            raise HTTPException(400, problem)
        await asyncio.to_thread(auth.set_password, user["id"], data["new"])
        resp = JSONResponse({"ok": True})
        ip = client_ip(request)
        set_cookie(resp, request, auth.create_session(user["id"], ip, request.headers.get("user-agent", "")))
        return resp

    # ------------------------------------------------------------ overview & data
    @app.get("/api/overview")
    async def overview(request: Request):
        require_user(request)
        v = await asyncio.to_thread(views.build)
        jobs = hub.jobs(limit=12)
        active = hub.jobs(limit=50, active_only=True)
        self_env = next((e for e in v["environments"] if e["is_self"]), None)
        self_info = None
        if self_env:
            me = next(c for c in self_env["containers"] if c["is_self"])
            self_info = {"host_id": self_env["host_id"], "update": me["update"], "vulns": me["vulns"], "image_ref": me["image_ref"]}
        return {"version": v["version"], "kpi": v["kpi"], "hosts": v["hosts"], "attention": v["attention"],
                "next_check": v["next_check"], "last_check": v["last_check"], "recent_jobs": jobs, "active_jobs": active,
                "self": self_info, "mode": cfg.mode}

    @app.get("/api/environments")
    async def environments(request: Request):
        require_user(request)
        v = await asyncio.to_thread(views.build)
        return {"version": v["version"], "environments": v["environments"], "hosts": v["hosts"]}

    @app.get("/api/environment")
    async def environment(request: Request, host: str, env: str):
        require_user(request)
        rep = hub.report(host) or {}
        raw = next((e for e in rep.get("environments") or [] if e["id"] == env), None)
        if not raw:
            raise HTTPException(404, "environment not found")
        v = await asyncio.to_thread(views.build)
        view = next((e for e in v["environments"] if e["host_id"] == host and e["id"] == env), None)
        jobs = [j for j in hub.jobs(limit=300, host_id=host) if (j.get("params") or {}).get("env") == env][:15]
        return {"environment": view, "compose_files": (raw.get("compose") or {}).get("files") or [], "jobs": jobs}

    @app.get("/api/image-vulns")
    async def image_vulns(request: Request, host: str, image: str):
        require_user(request)
        return await asyncio.to_thread(views.image_vulns, host, image)

    @app.get("/api/vulns")
    async def all_vulns(request: Request, host: str | None = None):
        require_user(request)
        return {"vulns": await asyncio.to_thread(views.all_vulns, host)}

    @app.get("/api/summary")
    async def text_summary(request: Request, host: str | None = None, env: str | None = None,
                           min_severity: str = "HIGH", max_cves: int = summary.DEFAULT_MAX_CVES,
                           max_chars: int = summary.DEFAULT_MAX_CHARS, prompt: bool = False, download: bool = False):
        """Markdown report for pasting into an AI assistant, a ticket or a chat."""
        require_user(request)
        if env and not host:
            raise HTTPException(400, "env needs host")
        data = await asyncio.to_thread(summary.collect, views, host or None, env or None)
        if (host and not data["hosts"]) or (env and not data["environments"]):
            raise HTTPException(404, "host or environment not found")
        text = summary.render(data, min_severity, max_cves, max_chars, prompt)
        if download:
            name = "shipshape-report-" + time.strftime("%Y%m%d-%H%M", time.gmtime()) + ".md"
            return Response(text, media_type="text/markdown; charset=utf-8",
                            headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})
        return JSONResponse({"text": text, "chars": len(text)}, headers={"Cache-Control": "no-store"})

    @app.get("/api/ignores")
    async def ignores(request: Request):
        require_user(request)
        return {"ignores": hub.ignores()}

    @app.post("/api/ignores")
    async def add_ignore(request: Request):
        user = require_user(request)
        data = await body(request)
        vid = (data.get("vuln_id") or "").strip()
        if not vid or len(vid) > 64:
            raise HTTPException(400, "vuln_id required")
        days = data.get("days")
        try:
            days = int(days) if days not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            raise HTTPException(400, "days must be a number")
        hub.add_ignore(vid, data.get("scope") or "*", data.get("reason") or "", days, user["username"])
        return {"ok": True}

    @app.delete("/api/ignores/{ignore_id}")
    async def del_ignore(request: Request, ignore_id: int):
        require_user(request)
        hub.delete_ignore(ignore_id)
        return {"ok": True}

    @app.put("/api/policy")
    async def set_policy(request: Request):
        require_user(request)
        data = await body(request)
        host, target, policy = data.get("host"), data.get("target") or "", data.get("policy")
        if not hub.db.one("SELECT id FROM hosts WHERE id=?", (host,)):
            raise HTTPException(404, "unknown host")
        if not target.startswith(("project:", "container:")) or len(target) > 300:
            raise HTTPException(400, "invalid target")
        if policy not in (None, "", "inherit") + POLICIES:
            raise HTTPException(400, "invalid policy")
        hub.set_policy(host, target, policy)
        return {"ok": True}

    # ------------------------------------------------------------ jobs
    def _validate_job(jtype: str, params: Any) -> dict:
        if jtype not in JOB_TYPES:
            raise HTTPException(400, f"unknown job type {jtype!r}")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise HTTPException(400, "params must be an object")
        if jtype == "update" and not str(params.get("env") or "").startswith(("project:", "container:")):
            raise HTTPException(400, "update requires params.env")
        if jtype == "scan_candidate" and not isinstance(params.get("ref"), str):
            raise HTTPException(400, "scan_candidate requires params.ref")
        allowed = {"env", "services", "force", "rebuild", "ref", "image_ids"}
        return {k: v for k, v in params.items() if k in allowed}

    @app.post("/api/jobs")
    async def create_job(request: Request):
        user = require_user(request)
        data = await body(request)
        jtype = data.get("type") or ""
        params = _validate_job(jtype, data.get("params"))
        host = data.get("host")
        targets = [h["id"] for h in hub.list_hosts() if h["enabled"]] if host == "all" and jtype in ("check", "refresh", "scan") else [host]
        jobs = []
        for h in targets:
            try:
                jobs.append(await asyncio.to_thread(hub.create_job, h, jtype, params, "user", user["username"]))
            except ValueError as e:
                raise HTTPException(404, str(e))
        return {"jobs": jobs}

    @app.get("/api/jobs")
    async def list_jobs(request: Request, limit: int = 100, host: str | None = None, active: bool = False):
        require_user(request)
        return {"jobs": hub.jobs(limit=limit, host_id=host, active_only=active), "version": hub.version}

    @app.get("/api/jobs/{job_id}")
    async def get_job(request: Request, job_id: str):
        require_user(request)
        j = hub.job(job_id)
        if not j:
            raise HTTPException(404)
        return j

    @app.post("/api/jobs/{job_id}/cancel")
    async def cancel_job(request: Request, job_id: str):
        require_user(request)
        if not hub.cancel_job(job_id):
            raise HTTPException(409, "only queued jobs can be cancelled")
        return {"ok": True}

    # ------------------------------------------------------------ settings
    @app.get("/api/settings")
    async def get_settings(request: Request):
        require_user(request)
        return hub.settings_public()

    @app.put("/api/settings")
    async def put_settings(request: Request):
        require_user(request)
        data = await body(request)
        return await asyncio.to_thread(hub.update_settings, data)

    @app.post("/api/settings/test")
    async def test_notification(request: Request):
        require_user(request)
        data = await body(request)
        try:
            await asyncio.to_thread(hub.notifier.send_test, data.get("channel") or "")
        except Exception as e:  # noqa: BLE001
            raise HTTPException(400, f"{e.__class__.__name__}: {e}")
        return {"ok": True}

    @app.get("/api/sessions")
    async def sessions(request: Request):
        user = require_user(request)
        return {"sessions": auth.sessions(user["id"]) if not auth_off else []}

    # ------------------------------------------------------------ hosts
    @app.get("/api/server-info")
    async def server_info(request: Request):
        require_user(request)
        return {
            "mode": cfg.mode,
            "version": __version__,
            "agents_enabled": cfg.agents_enabled,
            "tls": tls_info or None,
            "port": cfg.port,
        }

    def _agent_image() -> str:
        """The image the server itself runs, if it came from a registry; else the published one."""
        for rep in hub.reports().values():
            for env in rep.get("environments") or []:
                for c in env.get("containers") or []:
                    ref = c.get("image_ref") or ""
                    if c.get("is_self") and "/" in ref and "@" not in ref:
                        return ref
        return DEFAULT_IMAGE

    def _agent_snippet(request: Request, token: str, name: str) -> dict:
        host = (request.headers.get("host") or "shipshape-server").split(":")[0]
        if tls_info:
            url = f"https://{host}:{tls_info['port']}"
        else:
            url = f"{'https' if is_https(request) else 'http'}://{request.headers.get('host') or host}"
        lines = [
            "services:",
            "  shipshape-agent:",
            f"    image: {_agent_image()}",
            "    container_name: shipshape-agent",
            "    restart: unless-stopped",
            "    environment:",
            "      MODE: agent",
            f"      SERVER_URL: {url}",
            f"      AGENT_TOKEN: {token}",
        ]
        if tls_info and tls_info.get("fingerprint") and tls_info.get("self_signed"):
            lines.append(f"      SERVER_FINGERPRINT: \"{tls_info['fingerprint']}\"")
        if url.startswith("http://"):
            lines.append("      ALLOW_INSECURE_HTTP: \"true\"   # only on a trusted LAN - prefer https")
        lines += [
            f"      TZ: {os.environ.get('TZ') or 'UTC'}",
            "    labels:",
            "      shipshape.self: \"true\"",
            "    security_opt:",
            "      - no-new-privileges:true",
            "    volumes:",
            "      - /var/run/docker.sock:/var/run/docker.sock",
            "      - shipshape-agent-data:/data",
            "volumes:",
            "  shipshape-agent-data:",
        ]
        return {"server_url": url, "compose": "\n".join(lines)}

    @app.get("/api/hosts")
    async def hosts(request: Request):
        require_user(request)
        return {"hosts": hub.list_hosts(), "agents_enabled": cfg.agents_enabled}

    @app.post("/api/hosts")
    async def add_host(request: Request):
        require_user(request)
        if not cfg.agents_enabled:
            raise HTTPException(400, "agents are only available in MODE=server")
        data = await body(request)
        name = (data.get("name") or "").strip()
        if not name:
            raise HTTPException(400, "name required")
        host, token = hub.create_agent_host(name)
        return {"host": host, "token": token, **_agent_snippet(request, token, name)}

    @app.patch("/api/hosts/{host_id}")
    async def rename_host(request: Request, host_id: str):
        require_user(request)
        data = await body(request)
        if not (data.get("name") or "").strip():
            raise HTTPException(400, "name required")
        hub.rename_host(host_id, data["name"])
        return {"ok": True}

    @app.delete("/api/hosts/{host_id}")
    async def delete_host(request: Request, host_id: str):
        require_user(request)
        if not hub.delete_host(host_id):
            raise HTTPException(400, "only agent hosts can be removed")
        return {"ok": True}

    @app.post("/api/hosts/{host_id}/token")
    async def rotate(request: Request, host_id: str):
        require_user(request)
        token = hub.rotate_token(host_id)
        if not token:
            raise HTTPException(400, "not an agent host")
        host = hub.host(host_id)
        return {"token": token, **_agent_snippet(request, token, host["name"] if host else host_id)}

    # ------------------------------------------------------------ agent API
    if cfg.agents_enabled:
        def agent_auth(request: Request) -> dict:
            ip = client_ip(request)
            if auth.agent_throttle.blocked(ip):
                raise HTTPException(429, "too many failed agent authentications")
            token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            host = hub.verify_agent_token(token)
            if not host:
                auth.agent_throttle.fail(ip)
                raise HTTPException(401, "invalid agent token")
            return host

        @app.post("/api/agent/v1/poll")
        async def agent_poll(request: Request):
            host = agent_auth(request)
            data = await body(request)
            hid = host["id"]
            info = data.get("info") if isinstance(data.get("info"), dict) else None
            await asyncio.to_thread(hub.agent_seen, hid, client_ip(request), str(data.get("version") or "")[:32], info)
            active = [j for j in data.get("active_jobs") or [] if isinstance(j, str)]
            await asyncio.to_thread(hub.reconcile_agent_jobs, hid, active)
            wait = min(max(int(data.get("wait") or 25), 0), 50)
            deadline = asyncio.get_event_loop().time() + wait
            cmds = await asyncio.to_thread(hub.take_commands, hid)
            while not cmds and asyncio.get_event_loop().time() < deadline:
                if await request.is_disconnected():
                    return Response(status_code=204)
                await asyncio.sleep(1)
                if hub.has_wake(hid):
                    cmds = await asyncio.to_thread(hub.take_commands, hid)
                    if not cmds:
                        break   # config change only
            config = hub.node_config(hid)
            have = hub.report_hash(hid)
            return {
                "commands": cmds,
                "config": config,
                "want_report": have is None or data.get("report_hash") != have,
                "server_time": now(),
                "server_version": __version__,
            }

        @app.put("/api/agent/v1/report")
        async def agent_report(request: Request):
            host = agent_auth(request)
            raw = await request.body()
            if len(raw) > MAX_REPORT_BYTES:
                raise HTTPException(413, "report too large")
            if request.headers.get("content-encoding", "").lower() == "gzip":
                # bounded: never inflate more than the limit (no gzip bombs)
                limit = 4 * MAX_REPORT_BYTES
                try:
                    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    raw = d.decompress(raw, limit + 1)
                except zlib.error:
                    raise HTTPException(400, "invalid gzip body")
                if len(raw) > limit or d.unconsumed_tail:
                    raise HTTPException(413, "report too large")
            report = jload(raw)
            if not isinstance(report, dict):
                raise HTTPException(400, "invalid report")
            try:
                await asyncio.to_thread(hub.ingest_report, host["id"], report, request.headers.get("x-report-hash"))
            except ValueError as e:
                raise HTTPException(400, str(e))
            return {"ok": True}

        @app.post("/api/agent/v1/jobs")
        async def agent_jobs(request: Request):
            host = agent_auth(request)
            data = await body(request)
            updates = data.get("updates") or []
            if not isinstance(updates, list) or len(updates) > 500:
                raise HTTPException(400, "invalid updates")
            for upd in updates:
                if isinstance(upd, dict):
                    await asyncio.to_thread(hub.apply_job_update, host["id"], upd)
            return {"ok": True}

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code)

    return app
