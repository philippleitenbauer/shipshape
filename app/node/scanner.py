"""Vulnerability scanning with Trivy (bundled in the image)."""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
import time

from ..core.util import jload, parse_iso, truncate
from ..core.vulns import pick_cvss

log = logging.getLogger("shipshape.scanner")


class ScanError(Exception):
    pass


class TrivyScanner:
    def __init__(self, binary: str, cache_dir: str):
        self.binary = binary
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        self._version: str | None = None

    # ------------------------------------------------------------ meta
    def available(self) -> bool:
        return bool(shutil.which(self.binary))

    def version(self) -> str | None:
        if self._version is None and self.available():
            try:
                out = subprocess.run([self.binary, "--version", "--format", "json"], capture_output=True, text=True, timeout=30)
                data = jload(out.stdout, {}) or {}
                self._version = data.get("Version") or out.stdout.strip().splitlines()[0]
            except Exception:  # noqa: BLE001
                self._version = "unknown"
        return self._version

    def db_info(self) -> dict:
        meta = jload(_read(os.path.join(self.cache_dir, "db", "metadata.json")), {}) or {}
        return {
            "updated_at": parse_iso(meta.get("UpdatedAt")),
            "next_update": parse_iso(meta.get("NextUpdate")),
            "downloaded_at": parse_iso(meta.get("DownloadedAt")),
            "present": os.path.exists(os.path.join(self.cache_dir, "db", "trivy.db")),
            "java_present": os.path.exists(os.path.join(self.cache_dir, "java-db", "trivy-java.db")),
        }

    def _env(self, extra: dict | None = None) -> dict:
        env = dict(os.environ)
        env["TRIVY_NO_PROGRESS"] = "true"
        env["TRIVY_CACHE_DIR"] = self.cache_dir
        env.setdefault("TRIVY_DISABLE_VEX_NOTICE", "true")
        if extra:
            env.update(extra)
        return env

    # ------------------------------------------------------------ database
    def update_db(self, java: bool = True, timeout: int = 900, db_repository: str = "") -> str | None:
        """Download/refresh the vulnerability DBs.  Returns an error string or None."""
        info = self.db_info()
        if info["present"] and info["next_update"] and info["next_update"] > time.time():
            need_main = False
        else:
            need_main = True
        errors = []
        cmds = []
        if need_main:
            cmds.append(["image", "--download-db-only", "--cache-dir", self.cache_dir, "--quiet"])
        if java and (not info["java_present"] or _age(os.path.join(self.cache_dir, "java-db", "metadata.json")) > 3 * 86400):
            cmds.append(["image", "--download-java-db-only", "--cache-dir", self.cache_dir, "--quiet"])
        for args in cmds:
            if db_repository and "--download-db-only" in args:
                args += ["--db-repository", db_repository]
            try:
                p = subprocess.run([self.binary, *args], capture_output=True, text=True, timeout=timeout, env=self._env())
                if p.returncode != 0:
                    errors.append(truncate((p.stderr or p.stdout).strip(), 600))
            except subprocess.TimeoutExpired:
                errors.append("database download timed out")
            except OSError as e:
                errors.append(str(e))
        return "; ".join(errors) or None

    # ------------------------------------------------------------ scanning
    def scan(self, target: str, source: str = "docker", timeout_minutes: int = 15, java: bool = True,
             extra_env: dict | None = None) -> dict:
        """Scan one image.  source: 'docker' (local image via socket) or 'remote' (registry)."""
        info = self.db_info()
        args = [
            "image", target,
            "--format", "json",
            "--scanners", "vuln",
            "--image-src", source,
            "--cache-dir", self.cache_dir,
            "--timeout", f"{max(1, timeout_minutes)}m",
            "--quiet",
            "--list-all-pkgs=false",
        ]
        if info["present"]:
            args.append("--skip-db-update")
        if info["java_present"]:
            # the Java DB is refreshed by update_db(); never download it mid-scan
            args.append("--skip-java-db-update")
        with tempfile.NamedTemporaryFile(prefix="trivy-", suffix=".json", delete=False) as tmp:
            out_path = tmp.name
        args += ["--output", out_path]
        try:
            p = subprocess.run([self.binary, *args], capture_output=True, text=True,
                               timeout=timeout_minutes * 60 + 60, env=self._env(extra_env))
            if p.returncode != 0:
                raise ScanError(truncate((p.stderr or p.stdout or f"trivy exited with {p.returncode}").strip(), 1500))
            data = jload(_read(out_path), None)
            if data is None:
                raise ScanError("trivy produced no JSON output")
            return parse_report(data)
        except subprocess.TimeoutExpired as e:
            raise ScanError(f"scan timed out after {timeout_minutes} minutes") from e
        finally:
            try:
                os.unlink(out_path)
            except OSError:
                pass


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def _age(path: str) -> float:
    try:
        return time.time() - os.path.getmtime(path)
    except OSError:
        return float("inf")


def parse_report(data: dict) -> dict:
    """Convert Trivy JSON into a compact, de-duplicated list of findings."""
    meta = data.get("Metadata") or {}
    os_info = meta.get("OS") or {}
    vulns: dict[tuple[str, str, str], dict] = {}
    for result in data.get("Results") or []:
        target = result.get("Target") or ""
        rclass = result.get("Class") or ""
        for v in result.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID") or "?"
            pkg = v.get("PkgName") or v.get("PkgID") or "?"
            installed = v.get("InstalledVersion") or ""
            key = (vid, pkg, installed)
            score, vector, src, ver = pick_cvss(v.get("CVSS"))
            item = {
                "id": vid,
                "pkg": pkg,
                "ver": installed,
                "fix": v.get("FixedVersion") or "",
                "sev": (v.get("Severity") or "UNKNOWN").upper(),
                "cvss": score,
                "vec": vector,
                "src": src,
                "cv": ver,
                "title": truncate(v.get("Title") or (v.get("Description") or "").split("\n")[0], 180),
                "url": v.get("PrimaryURL") or "",
                "pub": (v.get("PublishedDate") or "")[:10],
                "status": v.get("Status") or "",
                "type": result.get("Type") or rclass,
                "target": truncate(target, 120),
            }
            prev = vulns.get(key)
            if prev is None or (item["cvss"] or 0) > (prev["cvss"] or 0):
                vulns[key] = item
    return {
        "os": {
            "family": os_info.get("Family"),
            "name": os_info.get("Name"),
            "eosl": bool(os_info.get("EOSL")),
        },
        "vulns": sorted(vulns.values(), key=lambda x: (-(x["cvss"] or 0), x["id"])),
    }


def write_json(path: str, obj) -> None:  # pragma: no cover - debugging helper
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)
