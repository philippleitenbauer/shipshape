"""Node-side logic that does not need a Docker daemon."""
import httpx
import pytest

from app.core.refs import parse
from app.node import compose
from app.node.audit import audit_container
from app.node.registry import RegistryClient, RegistryError
from app.node.scanner import parse_report
from app.node.updater import build_create_payload

CID = "f" * 64
ANON = "a1" * 32


def _inspect(**over):
    base = {
        "Id": CID,
        "Name": "/web",
        "Config": {
            "Hostname": CID[:12],
            "Image": "nginx:1.27",
            "Env": ["PATH=/usr/sbin:/usr/bin", "NGINX_VERSION=1.27.0", "MY_SETTING=1"],
            "Labels": {"maintainer": "NGINX", "com.example": "mine"},
            "Cmd": ["nginx", "-g", "daemon off;"],
            "ExposedPorts": {"80/tcp": {}},
            "Volumes": {"/cache": {}},
            "User": "",
        },
        "HostConfig": {
            "NetworkMode": "shop_default",
            "Binds": ["/srv/web:/usr/share/nginx/html:ro"],
            "PortBindings": {"80/tcp": [{"HostIp": "", "HostPort": "8081"}]},
            "RestartPolicy": {"Name": "unless-stopped"},
        },
        "Mounts": [
            {"Type": "bind", "Source": "/srv/web", "Destination": "/usr/share/nginx/html", "RW": False},
            {"Type": "volume", "Name": ANON, "Destination": "/cache", "RW": True},
        ],
        "NetworkSettings": {"Networks": {
            "shop_default": {"Aliases": ["web", CID[:12]], "IPAMConfig": None},
            "proxy": {"Aliases": ["web.proxy"], "IPAMConfig": {"IPv4Address": "172.30.0.10"}},
        }},
    }
    for k, v in over.items():
        base[k] = v
    return base


OLD_IMAGE = {"Config": {
    "Env": ["PATH=/usr/sbin:/usr/bin", "NGINX_VERSION=1.27.0"],
    "Labels": {"maintainer": "NGINX"},
    "Cmd": ["nginx", "-g", "daemon off;"],
    "ExposedPorts": {"80/tcp": {}},
    "Volumes": {"/cache": {}},
}}


# ---------------------------------------------------------------- recreate payload
def test_create_payload_drops_old_image_defaults():
    payload, extra = build_create_payload(_inspect(), OLD_IMAGE, "nginx:1.27")
    assert payload["Image"] == "nginx:1.27"
    assert payload["Env"] == ["MY_SETTING=1"]                 # image env must not be frozen
    assert payload["Labels"] == {"com.example": "mine"}
    assert "Cmd" not in payload
    assert payload.get("ExposedPorts") is None
    assert "Hostname" not in payload                           # auto-assigned hostname dropped


def test_create_payload_keeps_anonymous_volumes_and_networks():
    payload, extra = build_create_payload(_inspect(), OLD_IMAGE, "nginx:1.27")
    mounts = payload["HostConfig"]["Mounts"]
    assert {"Type": "volume", "Source": ANON, "Target": "/cache", "ReadOnly": False} in mounts
    assert payload["HostConfig"]["Binds"] == ["/srv/web:/usr/share/nginx/html:ro"]
    eps = payload["NetworkingConfig"]["EndpointsConfig"]
    assert list(eps) == ["shop_default"]
    assert eps["shop_default"]["Aliases"] == ["web"]           # short-id alias removed
    assert extra == [("proxy", {"IPAMConfig": {"IPv4Address": "172.30.0.10"}, "Aliases": ["web.proxy"]})]


def test_create_payload_container_network_mode():
    insp = _inspect()
    insp["HostConfig"]["NetworkMode"] = "container:" + "e" * 64
    payload, extra = build_create_payload(insp, OLD_IMAGE, "nginx:1.27")
    assert "NetworkingConfig" not in payload or not payload["NetworkingConfig"]
    assert "PortBindings" not in payload["HostConfig"]
    assert extra == []


# ---------------------------------------------------------------- audit
def _rules(findings):
    return {f["rule"]: f["severity"] for f in findings}


def test_audit_flags_dangerous_settings():
    insp = _inspect()
    insp["HostConfig"].update(Privileged=True, NetworkMode="host", CapAdd=["SYS_ADMIN"])
    insp["Mounts"].append({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True})
    insp["Config"]["Env"].append("DB_PASSWORD=hunter2")
    rules = _rules(audit_container(insp, OLD_IMAGE))
    assert rules["privileged"] == "high"
    assert rules["docker_socket"] == "high"
    assert "host_network" in rules
    assert "capability" in rules
    assert "env_secrets" in rules


def test_audit_socket_is_info_for_self():
    insp = _inspect()
    insp["Mounts"].append({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True})
    assert _rules(audit_container(insp, OLD_IMAGE, is_self=True))["docker_socket"] == "info"


def test_audit_never_leaks_secret_values():
    insp = _inspect()
    insp["Config"]["Env"].append("API_TOKEN=supersecretvalue")
    text = repr(audit_container(insp, OLD_IMAGE))
    assert "supersecretvalue" not in text


# ---------------------------------------------------------------- registry
def _registry(handler, creds=None):
    return RegistryClient(creds, transport=httpx.MockTransport(handler))


def test_registry_bearer_flow_and_token_cache():
    calls = []

    def handler(req: httpx.Request):
        calls.append((req.method, req.url.host, req.url.path))
        if req.url.host == "auth.docker.io":
            assert req.url.params["scope"] == "repository:library/nginx:pull"
            return httpx.Response(200, json={"token": "tok", "expires_in": 300})
        if req.headers.get("authorization") != "Bearer tok":
            return httpx.Response(401, headers={"WWW-Authenticate": 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io"'})
        return httpx.Response(200, headers={"Docker-Content-Digest": "sha256:abc"})

    rc = _registry(handler)
    ref = parse("nginx:1.27")
    assert rc.remote_digest(ref) == "sha256:abc"
    assert rc.remote_digest(ref) == "sha256:abc"
    assert sum(1 for c in calls if c[1] == "auth.docker.io") == 1    # token reused
    assert calls[0] == ("HEAD", "registry-1.docker.io", "/v2/library/nginx/manifests/1.27")


def test_registry_get_fallback_when_head_has_no_digest():
    def handler(req):
        if req.method == "HEAD":
            return httpx.Response(200)
        return httpx.Response(200, content=b'{"schemaVersion":2}')

    import hashlib
    d = _registry(handler).remote_digest(parse("ghcr.io/a/b:1"))
    assert d == "sha256:" + hashlib.sha256(b'{"schemaVersion":2}').hexdigest()


@pytest.mark.parametrize("status,needle", [(404, "not found"), (429, "rate limit"), (403, "access denied")])
def test_registry_errors(status, needle):
    rc = _registry(lambda req: httpx.Response(status))
    with pytest.raises(RegistryError) as e:
        rc.remote_digest(parse("ghcr.io/a/b:1"))
    assert needle in str(e.value)


def test_registry_basic_auth_uses_credentials():
    seen = {}

    def handler(req):
        if "authorization" not in req.headers:
            return httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="lan"'})
        seen["auth"] = req.headers["authorization"]
        return httpx.Response(200, headers={"Docker-Content-Digest": "sha256:def"})

    rc = _registry(handler, [{"registry": "https://registry.lan:5000/", "username": "u", "password": "p"}])
    assert rc.remote_digest(parse("registry.lan:5000/app:2")) == "sha256:def"
    assert seen["auth"].startswith("Basic ")


def test_registry_tag_pagination():
    def handler(req):
        if req.url.params.get("last") == "b":
            return httpx.Response(200, json={"tags": ["c"]})
        return httpx.Response(200, json={"tags": ["a", "b"]},
                              headers={"Link": '</v2/x/y/tags/list?last=b&n=1000>; rel="next"'})

    assert _registry(handler).list_tags(parse("ghcr.io/x/y:1")) == ["a", "b", "c"]


# ---------------------------------------------------------------- trivy report
def test_parse_trivy_report_dedupes_and_picks_cvss():
    vuln = {"VulnerabilityID": "CVE-2024-1", "PkgName": "openssl", "InstalledVersion": "3.0.1", "FixedVersion": "3.0.2",
            "Severity": "HIGH", "Title": "bad", "CVSS": {"nvd": {"V3Score": 7.5, "V3Vector": "CVSS:3.1/AV:N"}}}
    data = {
        "Metadata": {"OS": {"Family": "debian", "Name": "10.13", "EOSL": True}},
        "Results": [
            {"Target": "img (debian 10.13)", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": [vuln, dict(vuln)]},
            {"Target": "app/package.json", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
                {"VulnerabilityID": "GHSA-x", "PkgName": "lodash", "InstalledVersion": "4.0.0", "Severity": "CRITICAL"}]},
        ],
    }
    r = parse_report(data)
    assert r["os"] == {"family": "debian", "name": "10.13", "eosl": True}
    assert len(r["vulns"]) == 2
    top = r["vulns"][0]
    assert (top["id"], top["cvss"], top["src"], top["cv"], top["fix"]) == ("CVE-2024-1", 7.5, "nvd", "3.1", "3.0.2")
    assert r["vulns"][1]["cvss"] is None and r["vulns"][1]["sev"] == "CRITICAL"


# ---------------------------------------------------------------- compose
def test_compose_project_and_args():
    containers = [
        {"compose_working_dir": "/volume1/docker/immich", "compose_config_files": ["/volume1/docker/immich/docker-compose.yml"],
         "compose_env_files": ["/volume1/docker/immich/.env"]},
        {"compose_working_dir": "/volume1/docker/immich", "compose_config_files": ["/volume1/docker/immich/docker-compose.yml",
                                                                                  "/volume1/docker/immich/override.yml"]},
    ]
    p = compose.project_from_containers("immich", containers)
    assert p["config_files"] == ["/volume1/docker/immich/docker-compose.yml", "/volume1/docker/immich/override.yml"]
    assert compose.base_args(p) == [
        "compose", "-p", "immich", "--project-directory", "/volume1/docker/immich",
        "-f", "/volume1/docker/immich/docker-compose.yml", "-f", "/volume1/docker/immich/override.yml",
        "--env-file", "/volume1/docker/immich/.env",
    ]
    assert compose._dirs(p) == ["/volume1/docker/immich"]
