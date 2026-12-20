"""Process configuration from environment variables.

Everything that can be changed at runtime lives in the settings table and is edited
in the portal; only bootstrap values (mode, paths, ports, credentials for first start)
come from the environment.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on", "y")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


@dataclass
class Config:
    mode: str = "standalone"            # standalone | server | agent
    data_dir: str = "/data"
    host: str = "0.0.0.0"
    port: int = 18930
    tls_port: int = 18931
    tls_mode: str = "auto"              # auto | off | selfsigned | custom
    tls_cert: str = ""
    tls_key: str = ""
    local_node: str = "auto"            # auto | true | false   (server mode: also manage the local docker)
    local_name: str = ""                # display name of the local host
    demo: bool = False
    secret_key: str = ""
    admin_username: str = "admin"
    admin_password: str = ""
    auth: str = "on"                    # on | off
    session_days: int = 7
    trust_proxy: bool = False
    cookie_secure: str = "auto"         # auto | true | false
    metrics_token: str = ""
    log_level: str = "INFO"
    # agent
    server_url: str = ""
    agent_token: str = ""
    server_fingerprint: str = ""
    allow_insecure_http: bool = False
    agent_readonly: bool = False
    # tooling
    trivy_bin: str = "trivy"
    docker_bin: str = "docker"
    extra: dict = field(default_factory=dict)

    @property
    def db_path(self) -> str:
        return os.path.join(self.data_dir, "shipshape.db")

    @property
    def hub_enabled(self) -> bool:
        return self.mode in ("standalone", "server")

    @property
    def agents_enabled(self) -> bool:
        return self.mode == "server"

    @property
    def effective_tls_mode(self) -> str:
        if self.tls_mode != "auto":
            return self.tls_mode
        if self.tls_cert and self.tls_key:
            return "custom"
        return "selfsigned" if self.mode == "server" else "off"


def load() -> Config:
    mode = os.environ.get("MODE", "standalone").strip().lower()
    if mode not in ("standalone", "server", "agent"):
        raise SystemExit(f"Invalid MODE={mode!r}; expected standalone, server or agent")
    return Config(
        mode=mode,
        data_dir=os.environ.get("DATA_DIR", "/data"),
        host=os.environ.get("HOST", "0.0.0.0"),
        port=_int("PORT", 18930),
        tls_port=_int("TLS_PORT", 18931),
        tls_mode=os.environ.get("TLS_MODE", "auto").strip().lower(),
        tls_cert=os.environ.get("TLS_CERT", ""),
        tls_key=os.environ.get("TLS_KEY", ""),
        local_node=os.environ.get("LOCAL_NODE", "auto").strip().lower(),
        local_name=os.environ.get("HOST_NAME", os.environ.get("LOCAL_NAME", "")).strip(),
        demo=_bool("DEMO"),
        secret_key=os.environ.get("SECRET_KEY", ""),
        admin_username=os.environ.get("ADMIN_USERNAME", "admin").strip() or "admin",
        admin_password=os.environ.get("ADMIN_PASSWORD", ""),
        auth=os.environ.get("AUTH", "on").strip().lower(),
        session_days=_int("SESSION_DAYS", 7),
        trust_proxy=_bool("TRUST_PROXY"),
        cookie_secure=os.environ.get("COOKIE_SECURE", "auto").strip().lower(),
        metrics_token=os.environ.get("METRICS_TOKEN", ""),
        log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        server_url=os.environ.get("SERVER_URL", "").strip().rstrip("/"),
        agent_token=os.environ.get("AGENT_TOKEN", "").strip(),
        server_fingerprint=os.environ.get("SERVER_FINGERPRINT", "").strip(),
        allow_insecure_http=_bool("ALLOW_INSECURE_HTTP"),
        agent_readonly=_bool("AGENT_READONLY"),
        trivy_bin=os.environ.get("TRIVY_BIN", "trivy"),
        docker_bin=os.environ.get("DOCKER_BIN", "docker"),
    )
