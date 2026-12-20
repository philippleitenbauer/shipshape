"""End-of-life detection for runtimes and common server software.

The base OS end-of-life comes from Trivy.  This module covers what runs *on* the OS:
Node.js, Python, PHP, Java, PostgreSQL, MySQL, Redis, nginx, Nextcloud and others.
An unmaintained runtime gets no security fixes, and its CVEs often are not even filed
against old release lines any more, so a vulnerability count alone understates the risk.

Detection (on every host, no network):
  1. version variables the official images set and derived images inherit
     (NODE_VERSION=14.21.3, PG_MAJOR=11, PHP_VERSION=7.4.33 ...)
  2. the tag of well-known images (node:14-alpine, postgres:11, bitnami/redis:6.2)
Matching (on the hub): release cycles and EOL dates from endoflife.date.
"""
from __future__ import annotations

import re
from datetime import date, datetime, timezone

from .refs import parse

EOL_SOON_DAYS = 180

# product (endoflife.date slug) -> label, version variables, image repositories
PRODUCTS: dict[str, dict] = {
    "nodejs": {"label": "Node.js", "env": ["NODE_VERSION"], "images": ["node", "bitnami/node", "cimg/node", "circleci/node"]},
    "python": {"label": "Python", "env": ["PYTHON_VERSION"], "images": ["python", "bitnami/python", "cimg/python"]},
    "php": {"label": "PHP", "env": ["PHP_VERSION"], "images": ["php", "bitnami/php-fpm", "cimg/php"]},
    "ruby": {"label": "Ruby", "env": ["RUBY_VERSION"], "images": ["ruby", "bitnami/ruby", "cimg/ruby"]},
    "go": {"label": "Go", "env": ["GOLANG_VERSION"], "images": ["golang", "cimg/go"]},
    "eclipse-temurin": {"label": "Java (Temurin)", "env": ["JAVA_VERSION"], "images": ["eclipse-temurin"]},
    "openjdk-builds-from-oracle": {"label": "Java (OpenJDK)", "env": [], "images": ["openjdk"]},
    "dotnet": {"label": ".NET", "env": ["DOTNET_VERSION", "ASPNET_VERSION"],
               "images": ["mcr.microsoft.com/dotnet/aspnet", "mcr.microsoft.com/dotnet/runtime", "mcr.microsoft.com/dotnet/sdk"]},
    "perl": {"label": "Perl", "env": [], "images": ["perl"]},
    "postgresql": {"label": "PostgreSQL", "env": ["PG_VERSION", "PG_MAJOR"],
                   "images": ["postgres", "bitnami/postgresql", "postgis/postgis", "tensorchord/pgvecto-rs"]},
    "mysql": {"label": "MySQL", "env": ["MYSQL_VERSION", "MYSQL_MAJOR"], "images": ["mysql", "bitnami/mysql"]},
    "mariadb": {"label": "MariaDB", "env": ["MARIADB_VERSION"], "images": ["mariadb", "bitnami/mariadb", "linuxserver/mariadb"]},
    "mongodb": {"label": "MongoDB", "env": ["MONGO_VERSION"], "images": ["mongo", "bitnami/mongodb"]},
    "redis": {"label": "Redis", "env": ["REDIS_VERSION"], "images": ["redis", "bitnami/redis"]},
    "valkey": {"label": "Valkey", "env": ["VALKEY_VERSION"], "images": ["valkey/valkey", "bitnami/valkey"]},
    "memcached": {"label": "Memcached", "env": ["MEMCACHED_VERSION"], "images": ["memcached", "bitnami/memcached"]},
    "elasticsearch": {"label": "Elasticsearch", "env": [],
                      "images": ["elasticsearch", "docker.elastic.co/elasticsearch/elasticsearch", "bitnami/elasticsearch"]},
    "kibana": {"label": "Kibana", "env": [], "images": ["kibana", "docker.elastic.co/kibana/kibana", "bitnami/kibana"]},
    "rabbitmq": {"label": "RabbitMQ", "env": ["RABBITMQ_VERSION"], "images": ["rabbitmq", "bitnami/rabbitmq"]},
    "nginx": {"label": "nginx", "env": ["NGINX_VERSION"], "images": ["nginx", "nginxinc/nginx-unprivileged", "bitnami/nginx"]},
    "apache-http-server": {"label": "Apache httpd", "env": ["HTTPD_VERSION"], "images": ["httpd", "bitnami/apache"]},
    "tomcat": {"label": "Tomcat", "env": ["TOMCAT_VERSION"], "images": ["tomcat", "bitnami/tomcat"]},
    "traefik": {"label": "Traefik", "env": [], "images": ["traefik"]},
    "grafana": {"label": "Grafana", "env": [], "images": ["grafana/grafana", "grafana/grafana-oss", "grafana/grafana-enterprise"]},
    "nextcloud": {"label": "Nextcloud", "env": ["NEXTCLOUD_VERSION"], "images": ["nextcloud", "linuxserver/nextcloud"]},
}

_IMAGE_INDEX: dict[str, str] = {img: prod for prod, info in PRODUCTS.items() for img in info["images"]}
_VERSION_RE = re.compile(r"(\d+(?:\.\d+){0,3})")
_TAG_RE = re.compile(r"^v?(\d+(?:\.\d+){0,3})(?:$|[-_+.])")


def label(product: str) -> str:
    return (PRODUCTS.get(product) or {}).get("label", product)


def _version_from(value: str | None) -> str | None:
    """'jdk-17.0.9+9' -> '17.0.9', '16.1-1.pgdg120+1' -> '16.1', 'jdk8u392-b08' -> '8', '1:11.4.2+maria' -> '11.4.2'."""
    if not value:
        return None
    value = re.sub(r"^\d+:", "", value.strip())   # Debian epoch: MARIADB_VERSION=1:11.4.2+maria~ubu2404
    m = _VERSION_RE.search(value)
    return m.group(1) if m else None


def _image_key(ref: str) -> str | None:
    p = parse(ref)
    if not p:
        return None
    return p.short_name   # 'node', 'bitnami/redis', 'ghcr.io/x/y', 'mcr.microsoft.com/dotnet/aspnet'


def detect_software(image_ref: str, image: dict | None) -> list[dict]:
    """Software versions an image carries: [{product, version, source}], one entry per product."""
    found: dict[str, dict] = {}
    env: dict[str, str] = {}
    for item in ((image or {}).get("Config") or {}).get("Env") or []:
        k, sep, v = item.partition("=")
        if sep:
            env[k] = v
    for product, info in PRODUCTS.items():
        for var in info["env"]:
            ver = _version_from(env.get(var))
            if ver:
                found[product] = {"product": product, "version": ver, "source": f"image variable {var}"}
                break
    key = _image_key(image_ref)
    # a Java variable inside the openjdk image belongs to OpenJDK, not Temurin
    if key == "openjdk" and "eclipse-temurin" in found:
        found["openjdk-builds-from-oracle"] = {**found.pop("eclipse-temurin"), "product": "openjdk-builds-from-oracle"}
    # the tag of a well-known image is a fallback: variables carry the full version
    product = _IMAGE_INDEX.get(key or "")
    if product and product not in found:
        p = parse(image_ref)
        m = _TAG_RE.match(p.tag or "") if p else None
        if m:
            found[product] = {"product": product, "version": m.group(1), "source": f"image tag {p.tag}"}
    return sorted(found.values(), key=lambda s: s["product"])


# ---------------------------------------------------------------- matching (hub)
def _as_date(value) -> date | None:
    if isinstance(value, str):
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return None
    return None


def match_cycle(cycles: list[dict], version: str) -> tuple[dict | None, bool]:
    """Find the release cycle for a version.  Returns (cycle, exact).

    Tries '14.21.3', '14.21', '14' against the cycle names.  A major-only version such as
    '8' for MySQL (cycles 8.0, 8.4) maps to the newest matching cycle, flagged inexact.
    """
    parts = version.split(".")
    names = {str(c.get("cycle")): c for c in cycles}
    for n in range(len(parts), 0, -1):
        cand = ".".join(parts[:n])
        if cand in names:
            return names[cand], True
    prefix = version + "."
    for c in cycles:   # endoflife.date lists the newest cycle first
        if str(c.get("cycle", "")).startswith(prefix):
            return c, False
    return None, False


def _is_eol(cycle: dict, today: date) -> tuple[bool, date | None]:
    v = cycle.get("eol")
    if v is True:
        return True, None
    d = _as_date(v)
    return (d is not None and d <= today), d


def recommended_cycle(cycles: list[dict], today: date) -> dict | None:
    """Newest supported release line; LTS lines first where the product has them."""
    alive = [c for c in cycles if not _is_eol(c, today)[0]]
    lts = [c for c in alive if c.get("lts")]
    return (lts or alive or [None])[0]


def evaluate(software: dict, cycles: list[dict] | None, today: date | None = None) -> dict:
    """Lifecycle status of one detected product: eol | eol_soon | supported | unknown."""
    today = today or datetime.now(timezone.utc).date()
    out = {**software, "label": label(software["product"]), "status": "unknown"}
    if not cycles:
        out["note"] = "no lifecycle data yet"
        return out
    cycle, exact = match_cycle(cycles, software["version"])
    rec = recommended_cycle(cycles, today)
    if rec:
        out["recommended"] = str(rec.get("cycle"))
        out["recommended_latest"] = rec.get("latest")
    if not cycle:
        out["note"] = f"release {software['version']} not listed"
        return out
    eol, eol_date = _is_eol(cycle, today)
    support = _as_date(cycle.get("support"))
    out.update({
        "cycle": str(cycle.get("cycle")),
        "exact": exact,
        "eol_date": eol_date.isoformat() if eol_date else None,
        "support_end": support.isoformat() if support else None,
        "latest": cycle.get("latest"),
        "lts": bool(cycle.get("lts")),
    })
    if eol:
        out["status"] = "eol"
    elif eol_date and (eol_date - today).days <= EOL_SOON_DAYS:
        out["status"] = "eol_soon"
        out["days_left"] = (eol_date - today).days
    else:
        out["status"] = "supported"
    return out


def describe(e: dict) -> str:
    """One line for reasons and notifications."""
    name = f"{e['label']} {e.get('cycle') or e['version']}"
    rec = f" - upgrade to {e['label']} {e['recommended']}" if e.get("recommended") else ""
    if e["status"] == "eol":
        since = f" since {e['eol_date']}" if e.get("eol_date") else ""
        return f"{name} is end-of-life{since} (no more security fixes){rec}"
    if e["status"] == "eol_soon":
        return f"{name} reaches end-of-life on {e['eol_date']} ({e.get('days_left')} days){rec}"
    return name
