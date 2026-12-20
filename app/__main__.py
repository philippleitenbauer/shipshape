"""Entry point:  python -m app

MODE=standalone  hub + local node (default, single Docker host / NAS)
MODE=server      hub for many hosts (+ local node when the docker socket is present)
MODE=agent       node that reports to a server
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys

from . import __version__, config
from .core.db import DB
from .core.util import setup_logging

log = logging.getLogger("shipshape")


def _docker_present() -> bool:
    if os.environ.get("DOCKER_HOST"):
        return True
    return any(os.path.exists(p) for p in ("/var/run/docker.sock", "/run/docker.sock"))


def main() -> int:
    cfg = config.load()
    setup_logging(cfg.log_level)
    os.makedirs(cfg.data_dir, exist_ok=True)
    db = DB(cfg.db_path)
    log.info("Shipshape %s starting in %s mode (data: %s)", __version__, cfg.mode, cfg.data_dir)

    if cfg.mode == "agent":
        from .agent.client import Agent
        Agent(cfg, db).run()
        return 0

    from .hub.api import create_app
    from .hub.auth import Auth, password_problem
    from .hub.hub import LOCAL_ID, Hub

    hub = Hub(cfg, db)
    auth = Auth(db, cfg.session_days)

    if cfg.auth == "off":
        log.warning("AUTH=off - the portal is NOT password protected. Only use this behind an authenticating reverse proxy.")
    elif not auth.has_users():
        if cfg.admin_password:
            problem = password_problem(cfg.admin_password)
            if problem:
                log.error("ADMIN_PASSWORD rejected: %s", problem)
                return 1
            auth.create_user(cfg.admin_username, cfg.admin_password)
            log.info("created admin user %r from ADMIN_PASSWORD (you can remove the variable now)", cfg.admin_username)
        else:
            token = auth.setup_token(cfg.data_dir)
            banner = "=" * 70
            log.warning("\n%s\n  First start: open the portal and create the admin account.\n"
                        "  Setup token: %s\n  (also stored in %s/setup-token.txt)\n%s",
                        banner, token, cfg.data_dir, banner)

    # ---------------------------------------------------------------- nodes
    if cfg.demo:
        from .node.demo import DemoNode, seed_enrichment
        seed_enrichment(db)
        hub.attach_node(LOCAL_ID, "Synology DS920+ (demo)", "demo", lambda sink: DemoNode(sink, "nas"))
        if cfg.mode == "server":
            hub.attach_node("demo-qnap", "QNAP TS-464 (demo)", "demo", lambda sink: DemoNode(sink, "qnap"))
    else:
        want_local = cfg.local_node == "true" or (cfg.local_node == "auto" and (cfg.mode == "standalone" or _docker_present()))
        if want_local:
            from .node.engine import Node
            import socket
            name = cfg.local_name or socket.gethostname() or "local"
            hub.attach_node(LOCAL_ID, name, "local", lambda sink: Node(cfg, db, sink))
        else:
            log.info("no local docker socket - running as a pure central server")
    hub.start()

    # ---------------------------------------------------------------- TLS
    tls_info = None
    cert = key = None
    tls_mode = cfg.effective_tls_mode
    if tls_mode in ("selfsigned", "custom"):
        from .hub.tls import ensure_self_signed, fingerprint
        if tls_mode == "custom":
            cert, key = cfg.tls_cert, cfg.tls_key
            if not (os.path.exists(cert) and os.path.exists(key)):
                log.error("TLS_CERT / TLS_KEY not found")
                return 1
        else:
            cert, key = ensure_self_signed(cfg.data_dir)
        tls_info = {"port": cfg.tls_port, "fingerprint": fingerprint(cert), "self_signed": tls_mode == "selfsigned"}
        log.info("HTTPS on port %d, certificate fingerprint (SHA-256): %s", cfg.tls_port, tls_info["fingerprint"])

    app = create_app(cfg, hub, auth, tls_info)

    import uvicorn

    async def serve() -> None:
        common = dict(log_level="warning", proxy_headers=cfg.trust_proxy, forwarded_allow_ips="*" if cfg.trust_proxy else None,
                      server_header=False, timeout_keep_alive=75)
        servers = [uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, **common))]
        if cert and key:
            servers.append(uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.tls_port, ssl_certfile=cert,
                                                         ssl_keyfile=key, **common)))
        log.info("portal listening on http://%s:%d", cfg.host, cfg.port)
        await asyncio.gather(*(s.serve() for s in servers))

    try:
        asyncio.run(serve())
    finally:
        hub.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
