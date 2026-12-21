"""Pure-logic tests: image refs, CVSS selection, policies, scheduling, masking, splitting."""
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest

from app.core import policy, refs, vulns
from app.core.util import MASK, mask_config_text
from app.hub.notify import _split


# ---------------------------------------------------------------- refs
@pytest.mark.parametrize("ref,registry,repo,tag,digest", [
    ("nginx", "docker.io", "library/nginx", None, None),
    ("nginx:1.27-alpine", "docker.io", "library/nginx", "1.27-alpine", None),
    ("linuxserver/sonarr:latest", "docker.io", "linuxserver/sonarr", "latest", None),
    ("ghcr.io/immich-app/immich-server:v1.120.0", "ghcr.io", "immich-app/immich-server", "v1.120.0", None),
    ("registry.lan:5000/team/app:2", "registry.lan:5000", "team/app", "2", None),
    ("localhost/app", "localhost", "app", None, None),
    ("index.docker.io/library/redis:7", "docker.io", "library/redis", "7", None),
    ("redis@sha256:" + "a" * 64, "docker.io", "library/redis", None, "sha256:" + "a" * 64),
    ("redis:7@sha256:" + "b" * 64, "docker.io", "library/redis", "7", "sha256:" + "b" * 64),
])
def test_parse_refs(ref, registry, repo, tag, digest):
    p = refs.parse(ref)
    assert p is not None
    assert (p.registry, p.repository, p.tag, p.digest) == (registry, repo, tag, digest)


def test_parse_ref_helpers():
    p = refs.parse("nginx")
    assert p.short_name == "nginx"
    assert p.api_host == "registry-1.docker.io"
    assert p.effective_tag == "latest"
    assert refs.parse("ghcr.io/a/b:1").api_host == "ghcr.io"
    assert refs.is_image_id("sha256:" + "c" * 64)
    assert refs.parse("sha256:" + "c" * 64) is None


def test_repo_digests_for_matches_only_same_repo():
    p = refs.parse("nginx:1.27")
    found = refs.repo_digests_for(["nginx@sha256:aaa", "docker.io/library/nginx@sha256:bbb", "other/nginx@sha256:ccc"], p)
    assert found == {"sha256:aaa", "sha256:bbb"}


@pytest.mark.parametrize("current,tags,expected", [
    ("1.25.3", ["1.25.2", "1.25.4", "1.26.0", "2.0.0", "latest"],
     {"tag": "2.0.0", "kind": "major", "line": {"tag": "1.26.0", "kind": "minor"}}),
    ("1.25.3-alpine", ["1.25.4", "1.26.1-alpine", "1.26.1-bookworm"], {"tag": "1.26.1-alpine", "kind": "minor", "line": None}),
    ("v1.120.0", ["v1.120.1", "1.200.0", "v1.121.0-rc1"], {"tag": "v1.120.1", "kind": "patch", "line": None}),
    ("1.25", ["1.25.9", "1.26"], {"tag": "1.26", "kind": "minor", "line": None}),   # same component count
    ("2.1.0", ["2.0.9", "2.1.0"], None),
    ("latest", ["1.0.0"], None),
    ("20240101", ["20250101"], None),                                          # dates are not semver
    ("4.0.1-ls12", ["4.0.2-ls15", "4.0.3"], {"tag": "4.0.2-ls15", "kind": "patch", "line": None}),
    # the paperless case: a frozen 8.7 tag, Gotenberg 9 is a breaking major
    ("8.7", ["8.7", "8.38", "8.40", "9.0", "9.16", "8"], {"tag": "9.16", "kind": "major", "line": {"tag": "8.40", "kind": "minor"}}),
    ("7", ["7", "8", "7.4"], {"tag": "8", "kind": "major", "line": None}),   # floating major tag: no line
])
def test_find_newer_tag(current, tags, expected):
    assert refs.find_newer_tag(current, tags) == expected


def test_same_line_newer():
    assert refs.same_line_newer({"tag": "9.16", "kind": "major", "line": {"tag": "8.40", "kind": "minor"}}) == {"tag": "8.40", "kind": "minor"}
    assert refs.same_line_newer({"tag": "1.26", "kind": "minor"}) == {"tag": "1.26", "kind": "minor"}
    assert refs.same_line_newer({"tag": "8", "kind": "major", "line": None}) is None
    assert refs.same_line_newer(None) is None


# ---------------------------------------------------------------- CVSS
def test_pick_cvss_prefers_nvd_v3():
    m = {"redhat": {"V3Score": 5.5, "V3Vector": "CVSS:3.1/AV:L"}, "nvd": {"V3Score": 7.8, "V3Vector": "CVSS:3.1/AV:N", "V2Score": 4.0}}
    assert vulns.pick_cvss(m) == (7.8, "CVSS:3.1/AV:N", "nvd", "3.1")


def test_pick_cvss_falls_back_to_vendor_v4_and_v2():
    assert vulns.pick_cvss({"ghsa": {"V40Score": 8.7, "V40Vector": "CVSS:4.0/AV:N"}})[0:3] == (8.7, "CVSS:4.0/AV:N", "ghsa")
    assert vulns.pick_cvss({"nvd": {"V2Score": 5.0, "V2Vector": "AV:N"}})[3] == "2"
    assert vulns.pick_cvss({}) == (None, None, None, None)
    assert vulns.pick_cvss({"nvd": {"V3Score": 0}}) == (None, None, None, None)


def test_effective_score_and_summary():
    vs = [
        {"id": "CVE-1", "sev": "CRITICAL", "cvss": 9.8, "fix": "1.2"},
        {"id": "CVE-2", "sev": "HIGH", "cvss": None, "fix": ""},
        {"id": "CVE-3", "sev": "LOW", "cvss": 2.0, "fix": "3"},
    ]
    assert vulns.effective_score(vs[1]) > vulns.effective_score(vs[2])
    s = vulns.summarize(vs)
    assert s["counts"]["CRITICAL"] == 1 and s["counts"]["HIGH"] == 1 and s["counts"]["LOW"] == 1
    assert s["max_cvss"] == 9.8
    assert s["fixable"] == 2


# ---------------------------------------------------------------- policy
def test_effective_policy_precedence():
    c = {"name": "web", "project": "shop", "labels": {"shipshape.policy": "auto"}}
    assert policy.effective_policy(c, {}, "notify") == ("auto", "label")
    assert policy.effective_policy(c, {"container:web": "ignore"}, "notify") == ("ignore", "container")
    assert policy.effective_policy({"name": "db", "project": "shop", "labels": {}}, {"project:shop": "auto"}, "notify") == ("auto", "project")
    assert policy.effective_policy({"name": "x", "labels": {"shipshape.policy": "bogus"}}, {}, "weird") == ("notify", "default")


def test_scan_label():
    assert policy.scan_enabled({"labels": {}})
    assert not policy.scan_enabled({"labels": {"shipshape.scan": "false"}})


def test_next_run_interval_and_manual():
    t = 1_000_000.0
    first = policy.next_run({"mode": "interval", "interval_minutes": 60}, None, t, seed="a")
    assert t < first <= t + 120
    nxt = policy.next_run({"mode": "interval", "interval_minutes": 60}, t, t + 10, seed="a")
    assert t + 3600 <= nxt <= t + 3600 + 180
    # minimum interval is enforced
    assert policy.next_run({"mode": "interval", "interval_minutes": 1}, t, t, seed="a") >= t + 300
    assert policy.next_run({"mode": "manual"}, t, t) == float("inf")


def test_next_run_daily_catch_up(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    tz = ZoneInfo("UTC")
    now_ts = datetime(2026, 3, 4, 12, 0, tzinfo=tz).timestamp()          # Wednesday noon
    sched = {"mode": "daily", "time": "03:00", "days": list(range(7))}
    # ran yesterday at 03:00 -> today's 03:00 was missed -> run now
    yesterday = datetime(2026, 3, 3, 3, 0, tzinfo=tz).timestamp()
    assert policy.next_run(sched, yesterday, now_ts, seed="s") == now_ts
    # ran today -> tomorrow 03:00 (+ jitter up to 120 s)
    today = datetime(2026, 3, 4, 3, 1, tzinfo=tz).timestamp()
    nxt = policy.next_run(sched, today, now_ts, seed="s")
    tomorrow = datetime(2026, 3, 5, 3, 0, tzinfo=tz).timestamp()
    assert tomorrow <= nxt <= tomorrow + 120
    # weekdays only: Saturday -> Monday
    sat = datetime(2026, 3, 7, 12, 0, tzinfo=tz).timestamp()
    nxt = policy.next_run({"mode": "daily", "time": "03:00", "days": [0, 1, 2, 3, 4]}, sat - 3600 * 9, sat, seed="s")
    assert datetime.fromtimestamp(nxt, tz).weekday() == 0


def test_in_window_wraps_midnight(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    tz = ZoneInfo("UTC")
    w = {"enabled": True, "start": "22:00", "end": "04:00"}
    assert policy.in_window(w, datetime(2026, 1, 1, 23, 30, tzinfo=tz).timestamp())
    assert policy.in_window(w, datetime(2026, 1, 1, 3, 59, tzinfo=tz).timestamp())
    assert not policy.in_window(w, datetime(2026, 1, 1, 12, 0, tzinfo=tz).timestamp())
    assert policy.in_window({"enabled": False}, 0)


# ---------------------------------------------------------------- masking / splitting
def test_mask_config_text():
    text = "\n".join([
        "services:",
        "  db:",
        "    environment:",
        "      POSTGRES_PASSWORD: hunter2",
        "      - API_KEY=abc123",
        "      DB_PASS: ${DB_PASS}",
        "      USER: postgres",
        'MYSQL_ROOT_PASSWORD="quoted"',
    ])
    out = mask_config_text(text)
    assert "hunter2" not in out and "abc123" not in out and "quoted" not in out
    assert "${DB_PASS}" in out and "USER: postgres" in out
    assert out.count(MASK) == 3
    assert len(out.splitlines()) == len(text.splitlines())


def test_split_respects_limit_and_never_emits_empty_parts():
    text = "\n".join(["x" * 10] * 50)
    parts = _split(text, 35)
    assert all(0 < len(p) <= 35 for p in parts)
    assert "\n".join(parts).replace("\n", "") == text.replace("\n", "")
    # a line exactly at the limit used to produce an empty first part
    parts = _split("y" * 20 + "\n" + "z" * 5, 20)
    assert parts == ["y" * 20, "z" * 5]
    parts = _split("a" * 45, 20)
    assert parts == ["a" * 20, "a" * 20, "a" * 5]


def test_summarize_counts_each_cve_once():
    # one ffmpeg CVE reported for four packages, the same CVE once more with a fix
    vs = [{"id": "CVE-1", "pkg": p, "sev": "CRITICAL", "cvss": 9.8, "fix": ""} for p in ("libavcodec61", "libavformat61", "libavutil59", "libswresample5")]
    vs += [{"id": "CVE-2", "pkg": "a", "sev": "MEDIUM", "cvss": 5.0, "fix": ""},
           {"id": "CVE-2", "pkg": "b", "sev": "HIGH", "cvss": 7.5, "fix": "1.2", "kev": True}]
    s = vulns.summarize(vs)
    assert s["total"] == 2 and s["counts"]["CRITICAL"] == 1 and s["counts"]["HIGH"] == 1 and s["counts"]["MEDIUM"] == 0
    assert s["fixable"] == 1 and s["fixable_high"] == 1 and s["kev"] == 1 and s["max_cvss"] == 9.8
