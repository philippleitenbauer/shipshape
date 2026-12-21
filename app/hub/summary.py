"""Plain-text (Markdown) summary of everything Shipshape found, for pasting into an AI assistant,
a ticket or a chat.

The text is meant to leave the portal, so it carries only what is needed to judge and fix the
issues: host, environment, container and image names, versions, CVE ids and scores, end-of-life
data and configuration findings.  Never labels (Traefik basic-auth labels hold password hashes),
environment values, compose file contents, settings, tokens or fingerprints.
"""
from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Any

from .. import __version__
from ..core.eol import describe as eol_describe
from ..core.refs import parse
from ..core.vulns import SEV_RANK, effective_score, priority_rank

if TYPE_CHECKING:
    from .views import Views

MIN_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
DEFAULT_MAX_CVES = 10           # per image
MAX_CVES_LIMIT = 100
DEFAULT_MAX_CHARS = 60_000      # roughly 15k tokens: fits comfortably in an assistant's context
MAX_CHARS_LIMIT = 400_000

UPDATE_TEXT = {
    "update_available": "newer image available",
    "recreate_pending": "new image already pulled, container not yet recreated",
    "up_to_date": "up to date",
    "pinned": "pinned to a digest",
    "pinned_outdated": "pinned to a digest, a newer image exists",
    "local": "locally built image (not checked against a registry)",
    "ignored": "update checks disabled (policy ignore)",
    "error": "update check failed",
    "unknown": "unknown",
    "unchecked": "not checked yet",
}

PROMPT = (
    "You are helping me maintain self-hosted Docker hosts. Below is a report from Shipshape, a tool "
    "that checks my containers for image updates, known vulnerabilities (CVEs with CVSS scores), "
    "end-of-life software and risky container settings. Please:\n"
    "1. List the issues that matter most first, and explain each risk in plain words.\n"
    "2. Propose concrete fixes: image tags or versions to move to, compose or docker run changes.\n"
    "3. Call out upgrades that need migration steps (major versions, databases) and what to back up first.\n"
    "4. Point out anything that looks like a false positive or can safely wait."
)

_WS = re.compile(r"\s+")


def _s(v: Any, limit: int = 200) -> str:
    """One line of untrusted text: no line breaks or backticks that could break the Markdown."""
    t = _WS.sub(" ", str(v if v is not None else "")).replace("`", "'").strip()
    return t if len(t) <= limit else t[: limit - 1] + "…"


def _ts(t: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "never"


def _counts(c: dict, keys=("CRITICAL", "HIGH", "MEDIUM", "LOW")) -> str:
    parts = [f"{c.get(k, 0)} {k.lower()}" for k in keys if c.get(k)]
    return ", ".join(parts) or "none"


OS_TYPES = {"debian", "ubuntu", "alpine", "redhat", "centos", "rocky", "alma", "amazon", "oracle", "photon", "suse",
            "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "wolfi", "chainguard", "azurelinux",
            "cbl-mariner", "bottlerocket", "fedora", "minimos", "echo", "os-pkgs"}
DISTRO_STATUS = {
    "will_not_fix": "distro: will not fix",
    "fix_deferred": "distro: fix deferred (rated minor)",
    "end_of_life": "distro: release no longer supported",
    "under_investigation": "distro: under investigation",
}
GOSU_NOTE = ("gosu only drops privileges when the container starts; its maintainers state that Go CVEs in "
             "code gosu never calls do not apply - check with govulncheck before acting")


def group_vulns(vulns: list[dict]) -> list[dict]:
    """Trivy reports one finding per package: fold them into one entry per CVE id."""
    out: dict[str, dict] = {}
    for v in vulns:
        e = out.get(v["id"])
        if e is None:
            e = out[v["id"]] = {"id": v["id"], "sev": (v.get("sev") or "UNKNOWN").upper(), "cvss": v.get("cvss"),
                                "src": v.get("src"), "kev": bool(v.get("kev")), "kev_ransomware": bool(v.get("kev_ransomware")),
                                "epss": v.get("epss"), "title": v.get("title"), "pkgs": []}
        else:
            sev = (v.get("sev") or "UNKNOWN").upper()
            if SEV_RANK.get(sev, 0) > SEV_RANK.get(e["sev"], 0):
                e["sev"] = sev
            if isinstance(v.get("cvss"), (int, float)) and v["cvss"] > (e["cvss"] or 0):
                e["cvss"], e["src"] = v["cvss"], v.get("src")
            e["kev"] = e["kev"] or bool(v.get("kev"))
            e["kev_ransomware"] = e["kev_ransomware"] or bool(v.get("kev_ransomware"))
            if isinstance(v.get("epss"), (int, float)) and v["epss"] > (e["epss"] or 0):
                e["epss"] = v["epss"]
        e["pkgs"].append({"pkg": v.get("pkg") or "?", "ver": v.get("ver") or "", "fix": v.get("fix") or "",
                          "status": v.get("status") or "", "type": (v.get("type") or "").lower(),
                          "target": v.get("target") or ""})
    entries = list(out.values())
    entries.sort(key=lambda e: (-(1 if e["kev"] else 0), -effective_score(e), -SEV_RANK.get(e["sev"], 0), e["id"]))
    return entries


def _cve_line(e: dict) -> str:
    bits = [e["id"], e["sev"]]
    if isinstance(e.get("cvss"), (int, float)):
        bits.append(f"CVSS {e['cvss']:.1f}" + (f" ({e['src']})" if e.get("src") else ""))
    if e.get("kev"):
        bits.append("CISA KEV (known exploited" + (", used in ransomware)" if e.get("kev_ransomware") else ")"))
    if isinstance(e.get("epss"), (int, float)) and e["epss"] >= 0.01:
        bits.append(f"EPSS {e['epss'] * 100:.0f}%")
    # packages that share installed and fixed version go together: "libavcodec61, libavformat61 7.1.5 → fixed in 7.1.6"
    groups: dict[tuple[str, str], list[str]] = {}
    for p in e["pkgs"]:
        groups.setdefault((p["ver"], p["fix"]), []).append(p["pkg"])
    parts = []
    for (ver, fix), names in list(groups.items())[:4]:
        names = sorted(dict.fromkeys(names))
        shown = ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
        pkg = _s(f"{shown} {ver}", 160)
        parts.append(f"{pkg} → fixed in {_s(fix, 60)}" if fix else f"{pkg}, no fix yet")
    if len(groups) > 4:
        parts.append(f"{len(groups) - 4} more package version(s)")
    bits.append("; ".join(parts))
    statuses = {p["status"] for p in e["pkgs"] if p["type"] in OS_TYPES}
    if len(statuses) == 1 and next(iter(statuses)) in DISTRO_STATUS:
        bits.append(DISTRO_STATUS[next(iter(statuses))])
    places = sorted({p["target"] for p in e["pkgs"] if p["type"] and p["type"] not in OS_TYPES and p["target"]})
    if places:
        bits.append("in " + ", ".join(f"`{_s(t, 90)}`" for t in places[:3]) + (" …" if len(places) > 3 else ""))
    line = " · ".join(bits)
    if e.get("title"):
        line += f" - {_s(e['title'], 140)}"
    if any(t.rstrip("/").endswith("/gosu") or t == "gosu" for t in places):
        line += f" ({GOSU_NOTE})"
    return line


def collect(views: "Views", host: str | None = None, env: str | None = None) -> dict:
    """Gather the data for one summary: the portal's view plus the active CVEs of each image."""
    view = views.build()
    ctx = views._ctx()
    envs = [e for e in view["environments"]
            if (not host or e["host_id"] == host) and (not env or e["id"] == env)]
    hosts = [h for h in view["hosts"] if not host or h["id"] == host]
    wanted = {(e["host_id"], c["image_id"]) for e in envs for c in e["containers"]}
    image_vulns: dict[tuple[str, str], list[dict]] = {}
    ignored = 0
    for hid, rep in views.hub.reports().items():
        images = rep.get("images") or {}
        refs: dict[str, str] = {}
        for raw_env in rep.get("environments") or []:
            for c in raw_env.get("containers") or []:
                refs.setdefault(c["image_id"], c["image_ref"])
        for iid in {i for h_, i in wanted if h_ == hid}:
            img = images.get(iid) or {}
            p = parse(refs.get(iid, ""))
            repo = p.short_name if p else None
            active = []
            for v in img.get("vulns") or []:
                ev = views.enrich_vuln(v, ctx, repo)
                if ev.get("ignored"):
                    ignored += 1
                else:
                    active.append(ev)
            image_vulns[(hid, iid)] = group_vulns(active)
    return {"view": view, "hosts": hosts, "environments": envs, "image_vulns": image_vulns,
            "ignored": ignored, "scope": {"host": host, "env": env}}


def render(data: dict, min_severity: str = "HIGH", max_cves: int = DEFAULT_MAX_CVES,
           max_chars: int = DEFAULT_MAX_CHARS, prompt: bool = False, generated_at: float | None = None) -> str:
    min_severity = min_severity.upper() if min_severity and min_severity.upper() in MIN_SEVERITIES else "HIGH"
    min_rank = SEV_RANK[min_severity]
    max_cves = max(0, min(int(max_cves), MAX_CVES_LIMIT))
    max_chars = max(2_000, min(int(max_chars), MAX_CHARS_LIMIT))
    envs = data["environments"]
    hosts = data["hosts"]
    image_vulns = data["image_vulns"]
    scope = data["scope"]

    head: list[str] = []
    if prompt:
        head += [PROMPT, "", "---", ""]
    head.append("# Shipshape report")
    if scope.get("env") and envs:
        where = f"environment {_s(envs[0]['name'])} on host {_s(envs[0]['host_name'])}"
    elif scope.get("host") and hosts:
        where = f"host {_s(hosts[0]['name'])}"
    else:
        where = "all hosts"
    head.append(f"Generated {_ts(generated_at or time.time())} by Shipshape {__version__} · scope: {where}")
    head.append("")

    # ---------------------------------------------------------------- overview
    containers = [c for e in envs for c in e["containers"]]
    seen_imgs: set[tuple[str, str]] = set()
    sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    kev = 0
    for e in envs:
        for c in e["containers"]:
            k = (e["host_id"], c["image_id"])
            if k in seen_imgs:
                continue
            seen_imgs.add(k)
            for s in sev:
                sev[s] += c["vulns"]["counts"].get(s, 0)
            kev += c["vulns"]["kev"]
    eol_n = sum(1 for c in containers if c["scan"].get("eosl") or any(x["status"] == "eol" for x in c["eol"]))
    soon_n = sum(1 for c in containers if any(x["status"] == "eol_soon" for x in c["eol"]))
    upd_n = sum(1 for c in containers if c["update"]["actionable"])
    audit_hi = sum(e["audit"]["high"] for e in envs)
    audit_med = sum(e["audit"]["medium"] for e in envs)
    unscanned = sum(1 for c in containers if not c["scan"].get("scanned_at"))
    head += [
        "## Overview",
        f"- Hosts: {len(hosts)} ({sum(1 for h in hosts if h['online'])} online) · environments: {len(envs)} · "
        f"containers: {len(containers)} ({sum(1 for c in containers if c['state'] == 'running')} running)",
        f"- Image updates available: {upd_n} container(s)",
        f"- CVEs across {len(seen_imgs)} image(s), each counted once per image: {_counts(sev)}"
        + (f" · {kev} in the CISA KEV catalog (actively exploited)" if kev else ""),
        f"- End-of-life software: {eol_n} container(s) · reaching end-of-life soon: {soon_n}",
        f"- Configuration findings: {audit_hi} high, {audit_med} medium",
    ]
    limits = []
    if unscanned:
        limits.append(f"{unscanned} container(s) have no vulnerability scan yet")
    for h in hosts:
        if not h["online"]:
            limits.append(f"host {_s(h['name'])} is offline (data from {_ts(h.get('report_at'))})")
        elif not h.get("docker_ok", True):
            limits.append(f"host {_s(h['name'])} has no Docker access: {_s(h.get('docker_error') or 'unknown error')}")
    if data.get("ignored"):
        limits.append(f"{data['ignored']} vulnerability finding(s) marked as accepted risk are left out")
    if limits:
        head.append("- Gaps: " + "; ".join(limits))
    head += ["", "## Hosts"]
    for h in hosts:
        last = (h.get("last_check") or {}).get("finished")
        bits = [h["kind"], "online" if h["online"] else "offline"]
        if h.get("docker_version"):
            bits.append(f"Docker {_s(h['docker_version'], 30)}")
        if h.get("os"):
            bits.append(_s(h["os"], 60) + (f" ({_s(h['arch'], 20)})" if h.get("arch") else ""))
        bits.append(f"last check {_ts(last)}")
        head.append(f"- {_s(h['name'])}: " + ", ".join(bits))
    if not hosts:
        head.append("- none")
    head.append("")

    legend = [
        "## Legend",
        "Priority combines CVE severity, known exploitation, end-of-life status, exposure and settings. "
        "CVSS is the base score from NVD where available, else the vendor's or GitHub's. The severity word is "
        "the scanner's preferred source's rating and can differ from the CVSS band (HIGH next to CVSS 9.8). CISA KEV means the "
        "CVE is known to be exploited in the wild. EPSS is the probability of exploitation in the next 30 days. "
        f"CVE lists show {min_severity.lower()} and above (plus every KEV entry), the {max_cves} most important "
        "per image, KEV first, then by score; each CVE appears once with all its affected packages. "
        "'distro: will not fix' or 'fix deferred' is the Linux distribution's own rating that the issue is minor "
        "or does not affect its build. 'in <path>' names the binary or library file a non-OS finding is in; for a "
        "compiled Go or Rust binary that means the library version is built in, not that the program uses the "
        "vulnerable function, and the fix is a newer build of that binary (usually a newer image).",
    ]

    # ---------------------------------------------------------------- environments
    issues = [e for e in envs if e["priority"] != "none"]
    clean = [e for e in envs if e["priority"] == "none"]
    blocks: list[str] = []
    printed_imgs: dict[tuple[str, str], str] = {}
    for e in issues:
        blocks.append(_env_block(e, image_vulns, printed_imgs, min_rank, max_cves))

    tail: list[str] = []
    if clean:
        tail += ["## No open issues",
                 ", ".join(f"{_s(e['name'])} ({_s(e['host_name'])})" for e in clean), ""]
    tail += legend

    out = "\n".join(head) + "\n"
    out += f"## Environments with issues ({len(issues)})\n\n" if issues else "## Environments with issues\nNone.\n\n"
    budget = max_chars - len(out) - len("\n".join(tail)) - 200
    omitted = []
    for e, b in zip(issues, blocks):
        if len(b) + 1 <= budget:
            out += b + "\n"
            budget -= len(b) + 1
        else:
            omitted.append(e)
    if omitted:
        out += (f"_{len(omitted)} lower-priority environment(s) left out to keep this text short: "
                + ", ".join(f"{_s(e['name'])} ({e['priority']})" for e in omitted[:30])
                + (" …" if len(omitted) > 30 else "")
                + ". Narrow the scope to one host or environment for the full list._\n\n")
    out += "\n".join(tail) + "\n"
    return out


def _env_block(e: dict, image_vulns: dict, printed: dict, min_rank: int, max_cves: int) -> str:
    lines = [f"### {_s(e['name'])} · {e['kind']} on {_s(e['host_name'])} · priority {e['priority'].upper()}"]
    cp = e.get("compose") or {}
    if cp.get("working_dir"):
        lines.append(f"Compose project directory: `{_s(cp['working_dir'], 200)}`")
    if e.get("reasons"):
        lines.append("Why: " + "; ".join(_s(r, 220) for r in e["reasons"][:8]))
    for c in sorted(e["containers"], key=lambda c: (-priority_rank(c["priority"]), c["name"])):
        lines.append("")
        head = f"- **{_s(c['name'])}** · image `{_s(c['image_ref'])}` · {c['state']}"
        if c.get("health"):
            head += f" ({_s(c['health'], 20)})"
        head += f" · update policy {c['policy']}"
        if c.get("is_self"):
            head += " · this is Shipshape itself"
        lines.append(head)
        u = c["update"]
        upd = UPDATE_TEXT.get(u["status"], u["status"])
        if u.get("frozen"):
            fz = u["frozen"]
            upd = f"no new image for tag {_s(fz['tag'], 40)}"
            if fz.get("age_days") is not None:
                upd += f" (image built {fz['age_days']} days ago)"
            upd += " - a fixed version tag is usually not rebuilt, so this does not mean current"
        if u["status"] == "error" and u.get("error"):
            upd += f": {_s(u['error'], 160)}"
        upd += _newer_text(u.get("newer"))
        cand = u.get("candidate")
        if cand and cand.get("counts"):
            upd += f" · the new image has {_counts(cand['counts'], ('CRITICAL', 'HIGH'))} vulnerabilities"
            if cand.get("fixed") is not None:
                upd += f" ({cand['fixed']} fixed, {cand.get('introduced', 0)} new)"
        if u.get("blocked"):
            upd += f" · auto-update blocked: {_s(u['blocked'], 120)}"
        lines.append(f"  - Update: {upd}")
        os_ = c["scan"].get("os") or {}
        if os_.get("family"):
            lines.append(f"  - Base OS: {_s(os_['family'], 30)} {_s(os_.get('name'), 30)}"
                         + (" - END-OF-LIFE, no more security fixes" if os_.get("eosl") else ""))
        sw = c.get("software") or []
        if sw:
            lines.append("  - Software: " + "; ".join(_s(eol_describe(x) if x["status"] in ("eol", "eol_soon")
                                                       else f"{x['label']} {x.get('version')} ({x['status']})", 200)
                                                    for x in sw))
        lines += _vuln_lines(c, e["host_id"], image_vulns, printed, min_rank, max_cves)
        for f in c.get("audit") or []:
            if f.get("severity") in ("high", "medium"):
                t = f"  - Config [{f['severity']}]: {_s(f.get('title'), 140).rstrip('.')}"
                if f.get("detail"):
                    t += f" ({_s(f['detail'], 160).rstrip('.')})"
                if f.get("fix"):
                    t += f". Fix: {_s(f['fix'], 200)}"
                lines.append(t)
        low = sum(1 for f in c.get("audit") or [] if f.get("severity") == "low")
        if low:
            lines.append(f"  - Config: {low} low-severity finding(s)")
    return "\n".join(lines) + "\n"


def _vuln_lines(c: dict, host_id: str, image_vulns: dict, printed: dict, min_rank: int, max_cves: int) -> list[str]:
    s = c["vulns"]
    if not c["scan"].get("scanned_at"):
        err = c["scan"].get("error")
        return [f"  - Vulnerabilities: not scanned yet" + (f" ({_s(err, 160)})" if err else "")]
    if not s["total"]:
        return ["  - Vulnerabilities: none known"]
    key = (host_id, c["image_id"])
    first = f"  - Vulnerabilities: {_counts(s['counts'])} · highest CVSS {s['max_cvss']} · {s['fixable']} with a fix"
    if s.get("kev"):
        first += f" · {s['kev']} known exploited"
    if key in printed:
        return [first + f" (same image as {printed[key]}, listed there)"]
    printed[key] = _s(c["name"])
    vulns = [e for e in image_vulns.get(key, []) if e["kev"] or SEV_RANK.get(e["sev"], 0) >= min_rank]
    out = [first]
    for v in vulns[:max_cves]:
        out.append(f"    - {_cve_line(v)}")
    if len(vulns) > max_cves:
        out.append(f"    - … and {len(vulns) - max_cves} more CVE(s) at this severity")
    return out


def _newer_text(newer: dict | None) -> str:
    if not newer or not newer.get("tag"):
        return ""
    tag = _s(newer["tag"], 60)
    line = newer.get("line")
    if line and line.get("tag"):
        return (f" · newer tags: {_s(line['tag'], 60)} (newest with the same major version, usually a safe move)"
                f" and {tag} (new major version: read the project's upgrade notes and check what the app supports first)")
    if newer.get("kind") == "major":
        return (f" · newer tag: {tag} (new major version: read the project's upgrade notes and check what "
                "the app supports first)")
    return f" · newer tag: {tag} ({newer.get('kind') or 'newer'})"
