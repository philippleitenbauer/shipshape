"""HTTP API against an in-process hub with the demo node (no Docker needed)."""
import gzip
import json
import time

import pytest
from fastapi.testclient import TestClient

PASSWORD = "test-password-123"
XHR = {"X-Requested-With": "shipshape"}


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    mp = pytest.MonkeyPatch()
    data = tmp_path_factory.mktemp("data")
    for k, v in {"MODE": "server", "DEMO": "true", "DATA_DIR": str(data), "TLS_MODE": "off",
                 "LOCAL_NODE": "false", "SECRET_KEY": ""}.items():
        mp.setenv(k, v)
    from app import config
    from app.core.db import DB
    from app.hub.api import create_app
    from app.hub.auth import Auth
    from app.hub.hub import LOCAL_ID, Hub
    from app.node.demo import DemoNode, seed_enrichment

    cfg = config.load()
    db = DB(cfg.db_path)
    hub = Hub(cfg, db)
    auth = Auth(db, cfg.session_days)
    auth.create_user("admin", PASSWORD)
    seed_enrichment(db)
    hub.attach_node(LOCAL_ID, "Demo NAS", "demo", lambda sink: DemoNode(sink, "nas"))
    hub.start()
    app = create_app(cfg, hub, auth, None)
    with TestClient(app) as anon, TestClient(app) as client:
        r = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD}, headers=XHR)
        assert r.status_code == 200, r.text
        # wait for the first demo report
        for _ in range(50):
            if client.get("/api/overview").json()["kpi"]["containers"]:
                break
            time.sleep(0.1)
        yield {"client": client, "anon": anon, "hub": hub, "local": LOCAL_ID, "mp": mp}
    hub.stop()
    mp.undo()


def test_health_and_security_headers(env):
    r = env["anon"].get("/healthz")
    assert r.status_code == 200 and r.json()["ok"]
    r = env["anon"].get("/")
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"


def test_requires_login(env):
    assert env["anon"].get("/api/overview").status_code == 401
    assert env["anon"].post("/api/jobs", json={"type": "check", "host": "all"}, headers=XHR).status_code == 401


def test_login_rejects_bad_password_and_missing_csrf(env):
    anon = env["anon"]
    assert anon.post("/api/auth/login", json={"username": "admin", "password": "wrong-password"}, headers=XHR).status_code == 401
    assert anon.post("/api/auth/login", json={"username": "admin", "password": PASSWORD}).status_code == 403


def test_csrf_protection(env):
    c = env["client"]
    assert c.post("/api/jobs", json={"type": "check", "host": "all"}).status_code == 403
    r = c.post("/api/jobs", json={"type": "check", "host": "all"}, headers={**XHR, "Origin": "https://evil.example"})
    assert r.status_code == 403


def test_overview_has_demo_data(env):
    ov = env["client"].get("/api/overview").json()
    assert ov["kpi"]["containers"] > 0
    assert any(h["id"] == env["local"] for h in ov["hosts"])


def test_job_validation(env):
    c = env["client"]
    assert c.post("/api/jobs", json={"type": "rm -rf", "host": env["local"]}, headers=XHR).status_code == 400
    assert c.post("/api/jobs", json={"type": "update", "host": env["local"], "params": {}}, headers=XHR).status_code == 400
    assert c.post("/api/jobs", json={"type": "check", "host": "nope"}, headers=XHR).status_code == 404


def test_demo_update_job_runs_to_completion(env):
    c = env["client"]
    envs = c.get("/api/environments").json()
    target = next(e for e in envs["environments"] if e["update_count"] and not e["is_self"])
    r = c.post("/api/jobs", json={"type": "update", "host": target["host_id"], "params": {"env": target["id"]}}, headers=XHR)
    assert r.status_code == 200, r.text
    job_id = r.json()["jobs"][0]["id"]
    status = None
    for _ in range(150):
        status = c.get(f"/api/jobs/{job_id}").json()["status"]
        if status in ("success", "failed", "cancelled"):
            break
        time.sleep(0.2)
    assert status == "success"


def test_settings_secrets_are_masked_and_kept(env):
    c = env["client"]
    r = c.put("/api/settings", json={"notifications": {"telegram": {"enabled": False, "bot_token": "123:secret", "chat_id": "42"}}}, headers=XHR)
    assert r.status_code == 200, r.text
    pub = c.get("/api/settings").json()
    assert pub["notifications"]["telegram"]["bot_token"] == "__unchanged__"
    assert "123:secret" not in json.dumps(pub)
    # saving the form again with the placeholder must not wipe the secret
    c.put("/api/settings", json={"notifications": {"telegram": {"bot_token": "__unchanged__", "chat_id": "43"}}}, headers=XHR)
    stored = env["hub"].settings()["notifications"]["telegram"]
    assert stored["bot_token"] == "123:secret" and stored["chat_id"] == "43"
    # and it is encrypted at rest
    raw = env["hub"].db.scalar("SELECT value FROM settings WHERE key='notifications'") or ""
    assert "123:secret" not in str(raw)


def test_agent_token_lifecycle(env):
    c, anon = env["client"], env["anon"]
    r = c.post("/api/hosts", json={"name": "test-nas"}, headers=XHR)
    assert r.status_code == 200, r.text
    token, host_id = r.json()["token"], r.json()["host"]["id"]
    assert "AGENT_TOKEN" in r.json()["compose"]

    poll = {"version": "1.0.0", "info": {"hostname": "x"}, "active_jobs": [], "wait": 0}
    assert anon.post("/api/agent/v1/poll", json=poll, headers={"Authorization": "Bearer " + host_id + ".wrong"}).status_code == 401
    r = anon.post("/api/agent/v1/poll", json=poll, headers={"Authorization": "Bearer " + token})
    assert r.status_code == 200 and r.json()["want_report"] is True

    # a queued command reaches the agent
    c.post("/api/jobs", json={"type": "check", "host": host_id}, headers=XHR)
    cmds = anon.post("/api/agent/v1/poll", json=poll, headers={"Authorization": "Bearer " + token}).json()["commands"]
    assert [x["type"] for x in cmds] == ["check"]

    # gzip bombs are refused, not inflated (limit lowered for the test)
    import app.hub.api as api_mod
    env["mp"].setattr(api_mod, "MAX_REPORT_BYTES", 256 * 1024)
    bomb = gzip.compress(b"{" + b" " * (8 * 1024 * 1024) + b"}")
    r = anon.put("/api/agent/v1/report", content=bomb,
                 headers={"Authorization": "Bearer " + token, "Content-Encoding": "gzip", "Content-Type": "application/json"})
    assert r.status_code == 413

    # rotating the token invalidates the old one
    new = c.post(f"/api/hosts/{host_id}/token", headers=XHR).json()["token"]
    assert anon.post("/api/agent/v1/poll", json=poll, headers={"Authorization": "Bearer " + token}).status_code == 401
    assert anon.post("/api/agent/v1/poll", json=poll, headers={"Authorization": "Bearer " + new}).status_code == 200


def test_first_run_setup_flow(tmp_path, monkeypatch):
    for k, v in {"MODE": "standalone", "DEMO": "true", "DATA_DIR": str(tmp_path), "TLS_MODE": "off", "ADMIN_PASSWORD": ""}.items():
        monkeypatch.setenv(k, v)
    from app import config
    from app.core.db import DB
    from app.hub.api import create_app
    from app.hub.auth import Auth
    from app.hub.hub import Hub

    cfg = config.load()
    db = DB(cfg.db_path)
    hub, auth = Hub(cfg, db), Auth(db, cfg.session_days)
    token = auth.setup_token(cfg.data_dir)
    token_file = tmp_path / "setup-token.txt"
    assert token_file.read_text().strip() == token

    with TestClient(create_app(cfg, hub, auth, None)) as c:
        assert c.get("/api/session").json()["setup_required"] is True
        good = {"token": token, "username": "admin", "password": PASSWORD}
        assert c.post("/api/auth/setup", json=good).status_code == 403                       # no CSRF header
        assert c.post("/api/auth/setup", json={**good, "token": "wrong"}, headers=XHR).status_code == 403
        # a rejected password must not burn the token
        assert c.post("/api/auth/setup", json={**good, "password": "short"}, headers=XHR).status_code == 400
        assert token_file.exists()
        assert c.post("/api/auth/setup", json=good, headers=XHR).status_code == 200
        assert c.get("/api/overview").status_code == 200                                     # logged in
        assert not token_file.exists()
        assert c.post("/api/auth/setup", json=good, headers=XHR).status_code == 409           # one time only


def test_end_of_life_software_in_views_and_notifications(env):
    c, hub = env["client"], env["hub"]
    ov = c.get("/api/overview").json()
    assert ov["kpi"]["eol"] >= 2                                # demo: Node.js 20 and PostgreSQL 14
    envs = c.get("/api/environments").json()["environments"]
    immich = next(e for e in envs if e["name"] == "immich")
    server = next(x for x in immich["containers"] if x["service"] == "immich-server")
    node = next(s for s in server["software"] if s["product"] == "nodejs")
    assert node["status"] == "eol" and node["source"] == "image variable NODE_VERSION"
    assert server["eol"] and server["priority"] in ("high", "critical")
    assert any("Node.js 20 is end-of-life" in r for r in immich["reasons"])

    sent = []
    env["mp"].setattr(type(hub.notifier), "emit", lambda self, m: sent.append(m))
    hub.db.execute("DELETE FROM notified WHERE key LIKE 'l|%'")
    report = hub.report(env["local"])
    hub.notifier.on_report(env["local"], report, report)
    msgs = [m for m in sent if m.event == "eol"]
    assert len(msgs) == 1
    assert "Node.js 20 is end-of-life" in msgs[0].text()
    sent.clear()
    hub.notifier.on_report(env["local"], report, report)       # same state -> no repeat
    assert not [m for m in sent if m.event == "eol"]


def _wait_scanned(env):
    for _ in range(100):
        envs = env["client"].get("/api/environments").json()["environments"]
        if envs and all(c["scan"].get("scanned_at") for e in envs for c in e["containers"]):
            return envs
        time.sleep(0.1)
    return envs


def test_text_summary(env):
    c = env["client"]
    envs = _wait_scanned(env)
    assert env["anon"].get("/api/summary").status_code == 401
    r = c.get("/api/summary", params={"prompt": "true"})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    text = r.json()["text"]
    assert text.startswith("You are helping me maintain self-hosted Docker hosts")
    assert "# Shipshape report" in text and "scope: all hosts" in text
    assert "Node.js 20" in text and "end-of-life" in text           # demo immich-server runs Node 20
    assert "CVSS" in text and "## Legend" in text
    # nothing from labels or compose file contents leaves the portal
    for e in envs:
        for ct in e["containers"]:
            for k, v in (ct.get("labels") or {}).items():
                if len(str(v)) > 12 and not str(v).startswith(("/", "com.docker")):
                    assert str(v) not in text, k
    assert "services:" not in text
    # no prompt unless asked for
    assert c.get("/api/summary").json()["text"].startswith("# Shipshape report")


def test_text_summary_scope_ignores_and_limits(env):
    c, hub = env["client"], env["hub"]
    envs = _wait_scanned(env)
    target = next(e for e in envs if e["vulns"]["counts"]["CRITICAL"] or e["vulns"]["counts"]["HIGH"])
    one = c.get("/api/summary", params={"host": target["host_id"], "env": target["id"]}).json()["text"]
    assert f"environment {target['name']} on host" in one
    others = [e["name"] for e in envs if e["id"] != target["id"]]
    assert not any(f"### {n} ·" in one for n in others)
    assert c.get("/api/summary", params={"env": target["id"]}).status_code == 400
    assert c.get("/api/summary", params={"host": target["host_id"], "env": "nope"}).status_code == 404

    # an accepted risk disappears from the CVE lists and is counted as left out
    cve = next(l.split(" · ")[0].strip("- ").strip() for l in one.splitlines() if l.startswith("    - CVE-"))
    hub.add_ignore(cve, "*", "test", None, "admin")
    try:
        after = c.get("/api/summary", params={"host": target["host_id"], "env": target["id"]}).json()["text"]
        assert f"- {cve} ·" not in after and "marked as accepted risk are left out" in after
    finally:
        for ig in hub.ignores():
            if ig["vuln_id"] == cve:
                hub.delete_ignore(ig["id"])

    small = c.get("/api/summary", params={"max_chars": 2500, "min_severity": "LOW"}).json()["text"]
    assert len(small) <= 2500 + 400 and "left out to keep this text short" in small
    dl = c.get("/api/summary", params={"download": "true"})
    assert dl.headers["content-type"].startswith("text/markdown")
    assert dl.headers["content-disposition"].startswith('attachment; filename="shipshape-report-')



def test_summary_groups_cves_and_marks_distro_status_and_gosu():
    from app.hub.summary import _cve_line, group_vulns
    base = {"sev": "CRITICAL", "cvss": 9.8, "src": "nvd", "title": "ffmpeg: heap overflow", "type": "debian",
            "target": "img (debian 13.8)", "status": "fixed"}
    vs = [dict(base, id="CVE-2026-135736", pkg=p, ver="7:7.1.5-0+deb13u1", fix="7:7.1.6-0+deb13u1")
          for p in ("libavcodec61", "libavformat61", "libavutil59", "libswresample5")]
    vs.append({"id": "CVE-2023-45853", "pkg": "zlib1g", "ver": "1:1.2.13.dfsg-1", "fix": "", "sev": "CRITICAL",
               "cvss": 9.8, "type": "debian", "target": "img (debian 12.5)", "status": "will_not_fix"})
    vs.append({"id": "CVE-2025-68121", "pkg": "stdlib", "ver": "v1.24.6", "fix": "1.24.13", "sev": "CRITICAL",
               "cvss": 10.0, "type": "gobinary", "target": "usr/local/bin/gosu", "status": "fixed"})
    entries = group_vulns(vs)
    assert [e["id"] for e in entries] == ["CVE-2025-68121", "CVE-2023-45853", "CVE-2026-135736"]
    ff = _cve_line(entries[2])
    assert ff.count("CVE-2026-135736") == 1
    assert "libavcodec61, libavformat61, libavutil59, libswresample5 7:7.1.5-0+deb13u1 → fixed in 7:7.1.6-0+deb13u1" in ff
    assert "distro: will not fix" in _cve_line(entries[1])
    gosu = _cve_line(entries[0])
    assert "in `usr/local/bin/gosu`" in gosu and "govulncheck" in gosu


def test_summary_frozen_tag_and_same_line(env):
    # paperless (with a frozen gotenberg:8.7) lives on the demo's QNAP profile
    from app.node.demo import DemoNode
    env["hub"].attach_node("demo-qnap", "QNAP (demo)", "demo", lambda sink: DemoNode(sink, "qnap"))
    for _ in range(100):
        r = env["client"].get("/api/summary", params={"host": "demo-qnap", "min_severity": "LOW", "max_cves": 100})
        if r.status_code == 200 and "paperless-gotenberg-1" in r.json()["text"]:
            break
        time.sleep(0.1)
    text = r.json()["text"]
    got = next(l for l in text.splitlines() if "**paperless-gotenberg-1**" in l)
    i = text.splitlines().index(got)
    upd = text.splitlines()[i + 1]
    assert "no new image for tag 8.7 (image built 920 days ago)" in upd
    assert "8.40 (newest with the same major version" in upd and "9.16 (new major version" in upd
    assert "tag 8.7 is behind 8.40, the newest 8.x tag" in text
    # one line per CVE inside each image's list
    for block in text.split("\n- **")[1:]:
        ids = [l.split(" · ")[0].strip("- ").strip() for l in block.splitlines() if l.startswith("    - CVE-")]
        assert len(ids) == len(set(ids))
    envs = env["client"].get("/api/environments").json()["environments"]
    g = next(c for e in envs for c in e["containers"] if c["name"] == "paperless-gotenberg-1")
    assert g["update"]["frozen"]["line"] == "8.40" and g["update"]["line"]["tag"] == "8.40"
