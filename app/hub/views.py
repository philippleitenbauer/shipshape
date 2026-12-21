"""Turn raw host reports into the enriched views the portal shows."""
from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any

from ..core.eol import describe as eol_describe
from ..core.eol import evaluate as eol_evaluate
from ..core.policy import effective_policy
from ..core.refs import parse, same_line_newer
from ..core.util import now
from ..core.vulns import (PRIORITY_ORDER, SEV_RANK, container_priority, effective_score, priority_rank, sev_rank,
                          summarize)
from ..node.dockerapi import is_exposed

if TYPE_CHECKING:
    from .hub import Hub

UPDATE_STATES_ACTIONABLE = ("update_available", "recreate_pending")


class Views:
    def __init__(self, hub: "Hub"):
        self.hub = hub
        self._cache: dict[str, Any] = {}
        self._cache_version = -1
        self._lock = threading.Lock()

    # ------------------------------------------------------------ shared context
    def _ctx(self) -> dict:
        settings = self.hub.settings()
        ignores = self.hub.ignores()
        ign_map: dict[str, list[dict]] = {}
        for ig in ignores:
            ign_map.setdefault(ig["vuln_id"], []).append(ig)
        return {
            "settings": settings,
            "default_policy": settings["updates"]["default_policy"],
            "policies": self.hub.policies(),
            "enrich": self.hub.enricher.lookup(),
            "ignores": ign_map,
            "hosts": {h["id"]: h for h in self.hub.list_hosts()},
            "min_age": float(settings["updates"].get("min_age_hours", 0)) * 3600,
            "eol": self.hub.enricher.eol_data() if (settings.get("enrichment") or {}).get("eol", True) else None,
        }

    @staticmethod
    def enrich_vuln(v: dict, ctx: dict, repo: str | None) -> dict:
        e = ctx["enrich"].get(v.get("id"))
        out = dict(v)
        if e:
            out["kev"] = bool(e.get("kev"))
            out["kev_ransomware"] = bool(e.get("kev_ransomware"))
            out["epss"] = e.get("epss")
            out["epss_pct"] = e.get("epss_percentile")
        for ig in ctx["ignores"].get(v.get("id"), []):
            if ig["scope"] == "*" or (repo and ig["scope"] == repo):
                out["ignored"] = {"id": ig["id"], "reason": ig.get("reason"), "expires_at": ig.get("expires_at"), "scope": ig["scope"]}
                break
        return out

    # ------------------------------------------------------------ main build
    def build(self) -> dict:
        with self._lock:
            if self._cache_version == self.hub.version and self._cache:
                return self._cache
            version = self.hub.version
        ctx = self._ctx()
        reports = self.hub.reports()
        environments: list[dict] = []
        hosts_out: list[dict] = []
        kpi = {"containers": 0, "running": 0, "environments": 0, "updates": 0, "critical": 0, "high": 0,
               "kev": 0, "audit_high": 0, "unscanned": 0, "eosl": 0, "eol": 0, "eol_soon": 0}
        unique_vulns: set[tuple[str, str]] = set()
        for host_id, host in ctx["hosts"].items():
            rep = reports.get(host_id) or {}
            hinfo = rep.get("host") or host.get("info") or {}
            h = {
                "id": host_id, "name": host["name"], "kind": host["kind"], "online": host["online"],
                "last_seen": host.get("last_seen"), "agent_version": host.get("agent_version") or hinfo.get("node_version"),
                "docker_ok": hinfo.get("docker_ok", bool(rep)), "docker_error": hinfo.get("docker_error"),
                "docker_version": hinfo.get("docker_version"), "os": hinfo.get("os"), "arch": hinfo.get("arch"),
                "hostname": hinfo.get("hostname"), "readonly": hinfo.get("readonly"),
                "helper_available": hinfo.get("helper_available"), "trivy_version": hinfo.get("trivy_version"),
                "trivy_db": hinfo.get("trivy_db"), "self_container": hinfo.get("self_container"),
                "last_check": rep.get("last_check"), "next_check": rep.get("next_check"),
                "current_job": rep.get("current_job"), "report_at": host.get("report_at"),
                "containers": 0, "updates": 0, "critical": 0, "high": 0, "priority": "none",
            }
            images = rep.get("images") or {}
            updates = rep.get("updates") or {}
            candidates = rep.get("candidates") or {}
            policies = ctx["policies"].get(host_id, {})
            image_summaries: dict[str, dict] = {}
            for iid, img in images.items():
                image_summaries[iid] = img
            for env in rep.get("environments") or []:
                e_out = self._env_view(host_id, host, env, images, updates, candidates, policies, ctx, unique_vulns)
                environments.append(e_out)
                h["containers"] += len(e_out["containers"])
                h["updates"] += e_out["update_count"]
                h["critical"] += e_out["vulns"]["counts"]["CRITICAL"]
                h["high"] += e_out["vulns"]["counts"]["HIGH"]
                if priority_rank(e_out["priority"]) > priority_rank(h["priority"]):
                    h["priority"] = e_out["priority"]
                kpi["containers"] += len(e_out["containers"])
                kpi["running"] += sum(1 for c in e_out["containers"] if c["state"] == "running")
                kpi["updates"] += e_out["update_count"]
                kpi["audit_high"] += e_out["audit"]["high"]
                kpi["unscanned"] += sum(1 for c in e_out["containers"] if not c["scan"].get("scanned_at"))
                kpi["eosl"] += sum(1 for c in e_out["containers"] if c["scan"].get("eosl"))
                # containers running end-of-life software: base OS or a runtime / app
                kpi["eol"] += sum(1 for c in e_out["containers"]
                                  if c["scan"].get("eosl") or any(x["status"] == "eol" for x in c["eol"]))
                kpi["eol_soon"] += sum(1 for c in e_out["containers"]
                                       if any(x["status"] == "eol_soon" for x in c["eol"]))
            hosts_out.append(h)
        kpi["environments"] = len(environments)
        crit = high = kev = 0
        seen = set()
        for env in environments:
            for c in env["containers"]:
                key = c["image_id"]
                if key in seen:
                    continue
                seen.add(key)
                crit += c["vulns"]["counts"]["CRITICAL"]
                high += c["vulns"]["counts"]["HIGH"]
                kev += c["vulns"]["kev"]
        kpi.update(critical=crit, high=high, kev=kev, unique_cves=len({v for v, _ in unique_vulns}),
                   hosts=len(hosts_out), hosts_online=sum(1 for h in hosts_out if h["online"]))
        environments.sort(key=lambda e: (-priority_rank(e["priority"]), e["host_name"].lower(), e["name"].lower()))
        attention = [e for e in environments if e["priority"] in ("critical", "high")][:10]
        nexts = [h["next_check"] for h in hosts_out if h.get("next_check")]
        lasts = [((h.get("last_check") or {}).get("finished")) for h in hosts_out if (h.get("last_check") or {}).get("finished")]
        result = {
            "version": version,
            "generated_at": now(),
            "kpi": kpi,
            "hosts": hosts_out,
            "environments": environments,
            "attention": [{"id": e["id"], "host_id": e["host_id"], "host_name": e["host_name"], "name": e["name"],
                           "kind": e["kind"], "priority": e["priority"], "reasons": e["reasons"][:4],
                           "update_count": e["update_count"], "vulns": e["vulns"]} for e in attention],
            "next_check": min(nexts) if nexts else None,
            "last_check": max(lasts) if lasts else None,
        }
        with self._lock:
            self._cache = result
            self._cache_version = version
        return result

    def _env_view(self, host_id, host, env, images, updates, candidates, policies, ctx, unique_vulns) -> dict:
        containers_out = []
        env_vulns: list[dict] = []
        env_audit = {"high": 0, "medium": 0, "low": 0, "info": 0}
        best = "none"
        reasons: list[str] = []
        update_count = 0
        for c in env.get("containers") or []:
            cv = self._container_view(c, images, updates, candidates, policies, ctx)
            for v in cv.pop("_vulns"):
                env_vulns.append(v)
                unique_vulns.add((v["id"], v.get("pkg") or ""))
            for f in c.get("audit") or []:
                env_audit[f.get("severity", "info")] = env_audit.get(f.get("severity", "info"), 0) + 1
            if cv["update"]["actionable"]:
                update_count += 1
            if priority_rank(cv["priority"]) > priority_rank(best):
                best = cv["priority"]
            for r in cv["reasons"]:
                tagged = f"{cv['name']}: {r}" if len(env.get("containers") or []) > 1 else r
                if tagged not in reasons:
                    reasons.append(tagged)
            containers_out.append(cv)
        # an environment's vulnerability counts are per unique (image, vuln) pair
        dedup = {}
        for v in env_vulns:
            dedup[(v["_image"], v["id"], v.get("pkg"))] = v
        summary = summarize(dedup.values())
        if env["kind"] == "compose":
            env_policy = policies.get(f"project:{env['name']}")
        else:
            env_policy = policies.get(f"container:{env['name']}")
        compose = env.get("compose")
        if compose:
            compose = {k: v for k, v in compose.items() if k != "files"}
            compose["file_count"] = len((env.get("compose") or {}).get("files") or [])
        return {
            "id": env["id"],
            "uid": f"{host_id}|{env['id']}",
            "host_id": host_id,
            "host_name": host["name"],
            "host_online": host["online"],
            "kind": env["kind"],
            "name": env["name"],
            "containers": containers_out,
            "vulns": summary,
            "audit": env_audit,
            "priority": best,
            "reasons": reasons[:8],
            "update_count": update_count,
            "policy_override": env_policy,
            "compose": compose,
            "is_self": any(c["is_self"] for c in containers_out),
        }

    def _container_view(self, c, images, updates, candidates, policies, ctx) -> dict:
        img = images.get(c["image_id"]) or {}
        p = parse(c["image_ref"])
        repo = p.short_name if p else None
        vulns_all = [self.enrich_vuln(v, ctx, repo) for v in img.get("vulns") or []]
        active = [v for v in vulns_all if not v.get("ignored")]
        for v in active:
            v["_image"] = c["image_id"]
        summary = summarize(active)
        u = updates.get(c["image_ref"]) or {}
        status = c.get("update_status") or u.get("status") or "unchecked"
        policy, source = effective_policy(c, policies, ctx["default_policy"])
        actionable = status in UPDATE_STATES_ACTIONABLE
        cooldown = None
        if status == "update_available" and policy == "auto" and ctx["min_age"] and c.get("remote_first_seen"):
            remaining = c["remote_first_seen"] + ctx["min_age"] - now()
            cooldown = remaining if remaining > 0 else None
        exposed = is_exposed(c)
        prio, reasons = container_priority(summary, c.get("audit") or [], exposed, actionable)
        frozen = self.frozen_tag(c, p, status, u.get("newer"))
        if frozen:
            reasons.append(frozen["text"])
        if (img.get("os") or {}).get("eosl"):
            reasons.append(f"base OS {img['os'].get('family')} {img['os'].get('name')} is end-of-life (no more security fixes)")
            if priority_rank(prio) < priority_rank("high"):
                prio = "high"
        software = self.software_status(c, ctx)
        for e in software:
            if e["status"] == "eol":
                reasons.insert(0, eol_describe(e))
                if priority_rank(prio) < priority_rank("high"):
                    prio = "high"
            elif e["status"] == "eol_soon":
                reasons.append(eol_describe(e))
                if priority_rank(prio) < priority_rank("medium"):
                    prio = "medium"
        view = {k: c.get(k) for k in ("id", "name", "image_ref", "image_id", "image_created", "image_platform", "state",
                                       "health", "started_at", "restart_count", "project", "service", "ports",
                                       "network_mode", "is_self", "auto_remove", "labels", "audit", "restart_policy")}
        view.update({
            "exposed": exposed,
            "policy": policy,
            "policy_source": source,
            "policy_override": policies.get(f"container:{c['name']}"),
            "vulns": summary,
            "ignored_vulns": len(vulns_all) - len(active),
            "scan": {"status": img.get("status"), "scanned_at": img.get("scanned_at"), "error": img.get("error"),
                     "os": img.get("os"), "eosl": bool((img.get("os") or {}).get("eosl"))},
            "update": {
                "status": status, "actionable": actionable, "remote_digest": u.get("remote_digest"),
                "local_digests": u.get("local_digests") or [], "checked_at": u.get("checked_at"), "error": u.get("error"),
                "newer": u.get("newer"), "first_seen": c.get("remote_first_seen"), "cooldown_remaining": cooldown,
                "blocked": c.get("blocked"), "candidate": candidates.get(c["image_ref"]),
                "line": same_line_newer(u.get("newer")), "frozen": frozen,
            },
            "software": software,
            "eol": [e for e in software if e["status"] in ("eol", "eol_soon")],
            "priority": prio,
            "reasons": reasons,
            "_vulns": active,
        })
        return view

    @staticmethod
    def frozen_tag(c: dict, p, status: str, newer: dict | None) -> dict | None:
        """A fixed version tag (8.7) is often never rebuilt: "up to date" then only means nothing new
        was pushed to it.  Say so when a newer tag of the same major version exists."""
        line = same_line_newer(newer)
        if status != "up_to_date" or not line or not p or not p.tag:
            return None
        created = c.get("image_created")
        age = int((now() - created) / 86400) if isinstance(created, (int, float)) else None
        major = p.tag.lstrip("v").split(".")[0]
        text = f"tag {p.tag} is behind {line['tag']}, the newest {major}.x tag"
        if age is not None and age >= 90:
            text += f"; its image was built {age} days ago, so this tag no longer seems to get rebuilds"
        text += " - change the tag in the compose file (Shipshape never changes tags)"
        return {"tag": p.tag, "line": line["tag"], "age_days": age, "text": text}

    @staticmethod
    def software_status(c: dict, ctx: dict) -> list[dict]:
        """Lifecycle status of the runtimes / apps detected in a container (empty if disabled)."""
        if ctx.get("eol") is None:
            return []
        return [eol_evaluate(sw, ctx["eol"].get(sw.get("product"))) for sw in c.get("software") or [] if sw.get("product")]

    # ------------------------------------------------------------ details
    def image_vulns(self, host_id: str, image_id: str, include_ignored: bool = True) -> dict:
        rep = self.hub.report(host_id) or {}
        img = (rep.get("images") or {}).get(image_id)
        if not img:
            return {"vulns": [], "scan": None}
        ctx = self._ctx()
        ref = None
        for env in rep.get("environments") or []:
            for c in env.get("containers") or []:
                if c["image_id"] == image_id:
                    ref = c["image_ref"]
                    break
        p = parse(ref) if ref else None
        vulns = [self.enrich_vuln(v, ctx, p.short_name if p else None) for v in img.get("vulns") or []]
        if not include_ignored:
            vulns = [v for v in vulns if not v.get("ignored")]
        vulns.sort(key=lambda v: (-(1 if v.get("kev") else 0), -effective_score(v), -sev_rank(v.get("sev")), v["id"]))
        return {"vulns": vulns, "scan": {k: img.get(k) for k in ("scanned_at", "status", "error", "os", "scanner")},
                "image_ref": ref, "repo": p.short_name if p else None}

    def all_vulns(self, host_id: str | None = None) -> list[dict]:
        """CVEs aggregated across hosts/images with the list of affected containers."""
        ctx = self._ctx()
        agg: dict[str, dict] = {}
        for hid, rep in self.hub.reports().items():
            if host_id and hid != host_id:
                continue
            host = ctx["hosts"].get(hid)
            if not host:
                continue
            images = rep.get("images") or {}
            for env in rep.get("environments") or []:
                for c in env.get("containers") or []:
                    img = images.get(c["image_id"])
                    if not img:
                        continue
                    p = parse(c["image_ref"])
                    repo = p.short_name if p else None
                    for v in img.get("vulns") or []:
                        ev = self.enrich_vuln(v, ctx, repo)
                        a = agg.get(v["id"])
                        if a is None:
                            a = agg[v["id"]] = {
                                "id": v["id"], "sev": v.get("sev"), "cvss": v.get("cvss"), "vec": v.get("vec"),
                                "src": v.get("src"), "cv": v.get("cv"), "title": v.get("title"), "url": v.get("url"),
                                "pub": v.get("pub"), "kev": ev.get("kev", False), "kev_ransomware": ev.get("kev_ransomware", False),
                                "epss": ev.get("epss"), "epss_pct": ev.get("epss_pct"),
                                "pkgs": set(), "fixes": set(), "affected": [], "_keys": set(), "ignored": None,
                                "ignored_all": True,
                            }
                        if (v.get("cvss") or 0) > (a["cvss"] or 0):
                            a.update(cvss=v.get("cvss"), vec=v.get("vec"), src=v.get("src"), cv=v.get("cv"))
                        if SEV_RANK.get(v.get("sev") or "UNKNOWN", 0) > SEV_RANK.get(a["sev"] or "UNKNOWN", 0):
                            a["sev"] = v.get("sev")
                        a["pkgs"].add(f"{v.get('pkg')} {v.get('ver')}")
                        if v.get("fix"):
                            a["fixes"].add(f"{v.get('pkg')} {v.get('fix')}")
                        if ev.get("ignored"):
                            a["ignored"] = ev["ignored"]
                        else:
                            a["ignored_all"] = False
                        key = (hid, c["name"])
                        if key not in a["_keys"]:
                            a["_keys"].add(key)
                            a["affected"].append({"host_id": hid, "host_name": host["name"], "env": env["id"],
                                                  "env_name": env["name"], "container": c["name"], "image_ref": c["image_ref"],
                                                  "image_id": c["image_id"], "repo": repo, "ignored": bool(ev.get("ignored"))})
        out = []
        for a in agg.values():
            a.pop("_keys")
            a["pkgs"] = sorted(a["pkgs"])[:20]
            a["fixes"] = sorted(a["fixes"])[:20]
            a["fixable"] = bool(a["fixes"])
            if not a.pop("ignored_all"):
                a["ignored"] = None if all(not x["ignored"] for x in a["affected"]) else a["ignored"]
                a["partially_ignored"] = any(x["ignored"] for x in a["affected"])
            out.append(a)
        out.sort(key=lambda a: (-(1 if a["kev"] else 0), -effective_score(a), -len(a["affected"]), a["id"]))
        return out


__all__ = ["Views", "PRIORITY_ORDER"]
