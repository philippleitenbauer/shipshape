"""Exploit intelligence (CISA KEV, FIRST EPSS) and software lifecycle data (endoflife.date).

CVSS says how bad a vulnerability *could* be; KEV says it *is being exploited* and EPSS
estimates the probability of exploitation in the next 30 days.  Together they help to
decide what to patch first.  Both feeds are optional and fail gracefully offline.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import TYPE_CHECKING

import httpx

from ..core.util import chunks, now

if TYPE_CHECKING:
    from .hub import Hub

log = logging.getLogger("shipshape.enrich")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EOL_URL = "https://endoflife.date/api/{product}.json"
EOL_MAX_AGE = 24 * 3600
EOL_FIELDS = ("cycle", "eol", "latest", "lts", "support", "releaseDate")


class Enricher:
    def __init__(self, hub: "Hub"):
        self.hub = hub
        self._cache: dict[str, dict] = {}
        self._loaded = False
        self._eol: dict[str, list[dict]] | None = None
        self._eol_probe = 0.0
        self._lock = threading.Lock()

    def lookup(self) -> dict[str, dict]:
        with self._lock:
            if not self._loaded:
                self._cache = {r["vuln_id"]: r for r in self.hub.db.query("SELECT * FROM enrich")}
                self._loaded = True
            return self._cache

    # ------------------------------------------------------------ lifecycle data
    def eol_data(self) -> dict[str, list[dict]]:
        """product -> release cycles (newest first), as cached from endoflife.date."""
        with self._lock:
            if self._eol is None:
                raw = self.hub.db.kv_get("meta", "eol_data", {}) or {}
                self._eol = {p: d.get("cycles") or [] for p, d in raw.items()}
            return self._eol

    def eol_missing(self) -> bool:
        """New products without lifecycle data (looked at once a minute)."""
        t = time.time()
        if t - self._eol_probe < 60:
            return False
        self._eol_probe = t
        if self.hub.cfg.demo or not (self.hub.settings().get("enrichment") or {}).get("eol", True):
            return False
        return bool(self._all_products() - set(self.eol_data()))

    def _all_products(self) -> set[str]:
        from ..core.eol import PRODUCTS
        out = set()
        for rep in self.hub.reports().values():
            for env in rep.get("environments") or []:
                for c in env.get("containers") or []:
                    for sw in c.get("software") or []:
                        if sw.get("product") in PRODUCTS:
                            out.add(sw["product"])
        return out

    def _refresh_eol(self, client: httpx.Client, products: set[str]) -> bool:
        data = self.hub.db.kv_get("meta", "eol_data", {}) or {}
        changed = False
        for product in sorted(products):
            entry = data.get(product) or {}
            if time.time() - (entry.get("fetched_at") or 0) < EOL_MAX_AGE:
                continue
            if time.time() - (entry.get("failed_at") or 0) < 3600:
                continue
            try:
                r = client.get(EOL_URL.format(product=product))
                r.raise_for_status()
                cycles = [{k: c.get(k) for k in EOL_FIELDS if k in c} for c in r.json() if isinstance(c, dict)]
            except (httpx.HTTPError, ValueError) as e:
                log.info("endoflife.date unavailable for %s: %s", product, e)
                data[product] = {**entry, "failed_at": time.time()}   # keep the last known data, retry in 1 h
                continue
            if cycles != entry.get("cycles"):
                changed = True
            data[product] = {"fetched_at": time.time(), "cycles": cycles}
            time.sleep(0.2)
        self.hub.db.kv_set("meta", "eol_data", data)
        with self._lock:
            self._eol = None
        return changed

    def _all_cves(self) -> set[str]:
        ids = set()
        for rep in self.hub.reports().values():
            for img in (rep.get("images") or {}).values():
                for v in img.get("vulns") or []:
                    vid = v.get("id") or ""
                    if vid.startswith("CVE-"):
                        ids.add(vid)
        return ids

    def refresh(self) -> bool:
        if self.hub.cfg.demo:
            return False
        settings = self.hub.settings().get("enrichment") or {}
        cves = self._all_cves()
        products = self._all_products() if settings.get("eol", True) else set()
        if not cves and not products:
            return False
        changed = False
        with httpx.Client(timeout=30, headers={"User-Agent": "shipshape/1.0"}, follow_redirects=True) as client:
            if products:
                changed |= self._refresh_eol(client, products)
            if not cves:
                return changed
            if settings.get("kev", True):
                changed |= self._refresh_kev(client, cves)
            if settings.get("epss", True):
                changed |= self._refresh_epss(client, cves)
        if changed:
            with self._lock:
                self._loaded = False
        return changed

    def _refresh_kev(self, client: httpx.Client, cves: set[str]) -> bool:
        last = self.hub.db.kv_get("meta", "kev_fetched_at", 0) or 0
        known = self.hub.db.kv_get("meta", "kev_ids", None)
        if known is None or time.time() - last > 12 * 3600:
            try:
                r = client.get(KEV_URL)
                r.raise_for_status()
                data = r.json()
                known = {}
                for v in data.get("vulnerabilities") or []:
                    known[v.get("cveID")] = {
                        "added": v.get("dateAdded"),
                        "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known",
                    }
                self.hub.db.kv_set("meta", "kev_ids", known)
                self.hub.db.kv_set("meta", "kev_fetched_at", time.time())
            except (httpx.HTTPError, ValueError) as e:
                log.info("KEV feed unavailable: %s", e)
                if known is None:
                    return False
        changed = False
        existing = {r["vuln_id"]: r for r in self.hub.db.query("SELECT vuln_id, kev FROM enrich")}
        for cve in cves:
            info = known.get(cve)
            kev = 1 if info else 0
            if cve in existing and existing[cve]["kev"] == kev:
                continue
            self.hub.db.execute(
                "INSERT INTO enrich(vuln_id, kev, kev_added, kev_ransomware, updated_at) VALUES (?,?,?,?,?) "
                "ON CONFLICT(vuln_id) DO UPDATE SET kev=excluded.kev, kev_added=excluded.kev_added, kev_ransomware=excluded.kev_ransomware",
                (cve, kev, (info or {}).get("added"), 1 if (info or {}).get("ransomware") else 0, 0),
            )
            changed = True
        return changed

    def _refresh_epss(self, client: httpx.Client, cves: set[str]) -> bool:
        stale_before = now() - 24 * 3600
        rows = {r["vuln_id"]: r for r in self.hub.db.query("SELECT vuln_id, epss, updated_at FROM enrich")}
        # enrich.updated_at tracks the EPSS refresh (KEV inserts start at 0)
        todo = sorted(c for c in cves if c not in rows or (rows[c]["updated_at"] or 0) < stale_before)
        if not todo:
            return False
        changed = False
        for batch in chunks(todo[:5000], 80):
            try:
                r = client.get(EPSS_URL, params={"cve": ",".join(batch)})
                r.raise_for_status()
                data = r.json().get("data") or []
            except (httpx.HTTPError, ValueError) as e:
                log.info("EPSS API unavailable: %s", e)
                break
            found = {d.get("cve"): d for d in data}
            for cve in batch:
                d = found.get(cve)
                epss = float(d["epss"]) if d and d.get("epss") is not None else None
                pct = float(d["percentile"]) if d and d.get("percentile") is not None else None
                self.hub.db.execute(
                    "INSERT INTO enrich(vuln_id, epss, epss_percentile, updated_at) VALUES (?,?,?,?) "
                    "ON CONFLICT(vuln_id) DO UPDATE SET epss=excluded.epss, epss_percentile=excluded.epss_percentile, updated_at=excluded.updated_at",
                    (cve, epss, pct, now()),
                )
                changed = True
            time.sleep(0.5)
        return changed
