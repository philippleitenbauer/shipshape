"""Vulnerability helpers: severity ordering, CVSS selection, summaries, priority."""
from __future__ import annotations

from typing import Iterable

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEV_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # UNKNOWN=0 .. CRITICAL=4

# Preferred CVSS sources: NVD first, then distribution vendors, then GitHub advisories.
CVSS_SOURCE_ORDER = ("nvd", "redhat", "ubuntu", "debian", "alpine", "amazon", "oracle", "suse", "photon", "ghsa", "bitnami")
SEVERITY_FALLBACK_SCORE = {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 4.0, "LOW": 1.0, "UNKNOWN": 0.0}


def sev_rank(sev: str | None) -> int:
    return SEV_RANK.get((sev or "UNKNOWN").upper(), 0)


def pick_cvss(cvss_map: dict | None) -> tuple[float | None, str | None, str | None, str | None]:
    """Choose one CVSS score from Trivy's per-source map.

    Returns (score, vector, source, version).  Prefers CVSS v3.x, then v4.0, then v2,
    using a deterministic source order so numbers are stable between scans.
    """
    if not cvss_map:
        return None, None, None, None
    ordered = [s for s in CVSS_SOURCE_ORDER if s in cvss_map] + sorted(s for s in cvss_map if s not in CVSS_SOURCE_ORDER)
    for key, vec_key, ver in (("V3Score", "V3Vector", "3"), ("V40Score", "V40Vector", "4.0"), ("V2Score", "V2Vector", "2")):
        for src in ordered:
            entry = cvss_map.get(src) or {}
            score = entry.get(key)
            if isinstance(score, (int, float)) and score > 0:
                vector = entry.get(vec_key)
                if ver == "3" and isinstance(vector, str) and vector.startswith("CVSS:3."):
                    ver = vector.split("/", 1)[0].split(":", 1)[1]
                return float(score), vector, src, ver
    return None, None, None, None


def effective_score(v: dict) -> float:
    """CVSS if known, else a value derived from severity so sorting stays meaningful."""
    s = v.get("cvss")
    if isinstance(s, (int, float)):
        return float(s)
    return SEVERITY_FALLBACK_SCORE.get((v.get("sev") or "UNKNOWN").upper(), 0.0)


SUMMARY_VERSION = 2   # 2 = counts per distinct CVE (1.1.1); stored summaries without it count per package


def summarize(vulns: Iterable[dict]) -> dict:
    """Counts per distinct CVE id.  Trivy reports one finding per affected package, so one ffmpeg
    CVE can show up four times (libavcodec, libavformat, ...): it counts once, with its highest
    severity and score, fixable if any of its packages has a fix."""
    by_id: dict[str, dict] = {}
    for v in vulns:
        vid = v.get("id") or "?"
        sev = (v.get("sev") or "UNKNOWN").upper()
        cur = by_id.get(vid)
        if cur is None:
            by_id[vid] = {"sev": sev, "score": effective_score(v), "fix": bool(v.get("fix")), "kev": bool(v.get("kev"))}
            continue
        if SEV_RANK.get(sev, 0) > SEV_RANK.get(cur["sev"], 0):
            cur["sev"] = sev
        cur["score"] = max(cur["score"], effective_score(v))
        cur["fix"] = cur["fix"] or bool(v.get("fix"))
        cur["kev"] = cur["kev"] or bool(v.get("kev"))
    counts = {s: 0 for s in SEVERITIES}
    max_cvss = 0.0
    fixable = fixable_high = kev = 0
    for e in by_id.values():
        counts[e["sev"] if e["sev"] in counts else "UNKNOWN"] += 1
        max_cvss = max(max_cvss, e["score"])
        if e["fix"]:
            fixable += 1
            if e["sev"] in ("CRITICAL", "HIGH"):
                fixable_high += 1
        if e["kev"]:
            kev += 1
    return {
        "v": SUMMARY_VERSION,
        "total": len(by_id),
        "counts": counts,
        "max_cvss": round(max_cvss, 1),
        "fixable": fixable,
        "fixable_high": fixable_high,
        "kev": kev,
    }


def worse(a: dict | None, b: dict | None) -> bool:
    """Is summary a worse than b?  Used for 'block auto-update if the new image is worse'."""
    if not a or not b:
        return False
    ca, cb = a.get("counts", {}), b.get("counts", {})
    if ca.get("CRITICAL", 0) != cb.get("CRITICAL", 0):
        return ca.get("CRITICAL", 0) > cb.get("CRITICAL", 0)
    return ca.get("HIGH", 0) > cb.get("HIGH", 0)


PRIORITY_ORDER = ("critical", "high", "medium", "low", "none")


def priority_rank(p: str) -> int:
    return len(PRIORITY_ORDER) - PRIORITY_ORDER.index(p) if p in PRIORITY_ORDER else 0


def container_priority(summary: dict, audit: list[dict], exposed: bool, update_available: bool) -> tuple[str, list[str]]:
    """Explainable prioritisation combining CVSS, exploitation (KEV), exposure and fixability."""
    reasons: list[str] = []
    c = summary.get("counts", {})
    level = "none"

    def bump(new: str, why: str) -> None:
        nonlocal level
        reasons.append(why)
        if priority_rank(new) > priority_rank(level):
            level = new

    if summary.get("kev"):
        bump("critical", f"{summary['kev']} known-exploited vulnerabilit{'y' if summary['kev'] == 1 else 'ies'} (CISA KEV)")
    if c.get("CRITICAL") and exposed:
        bump("critical", f"{c['CRITICAL']} critical CVE(s) in a container reachable from the network")
    elif c.get("CRITICAL"):
        bump("high", f"{c['CRITICAL']} critical CVE(s)")
    if summary.get("fixable_high") and update_available:
        bump("high", "an image update is available and fixes are published for high/critical CVEs")
    elif summary.get("fixable_high"):
        bump("medium", f"{summary['fixable_high']} high/critical CVE(s) have fixes upstream")
    elif c.get("HIGH"):
        bump("medium", f"{c['HIGH']} high CVE(s)")
    high_audit = [a for a in audit if a.get("severity") == "high"]
    if high_audit:
        bump("medium", f"{len(high_audit)} risky configuration setting(s)")
    if level == "none" and (c.get("MEDIUM") or c.get("LOW")):
        bump("low", "only medium/low CVEs")
    if level == "none" and update_available:
        bump("low", "image update available")
    return level, reasons
