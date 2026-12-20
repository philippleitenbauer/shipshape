"""Tasks executed inside short-lived helper containers (or in-process when files are local).

Invoked as:  python -m app.node.helper_tasks <task> <json-args>
Prints one line  SHIPSHAPE_RESULT:<json>  that the caller parses.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

MARKER = "SHIPSHAPE_RESULT:"
MAX_FILE = 256 * 1024


def probe(args: dict) -> dict:
    files = {}
    missing = []
    for path in args.get("files", []) + args.get("env_files", []):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                files[path] = f.read(MAX_FILE)
        except FileNotFoundError:
            missing.append(path)
        except OSError as e:
            missing.append(f"{path} ({e.strerror})")
    services: dict = {}
    config_error = None
    if args.get("base_args"):
        try:
            p = subprocess.run(
                [args.get("docker_bin", "docker"), *args["base_args"], "config", "--format", "json"],
                capture_output=True, text=True, timeout=120, cwd=args.get("working_dir") or None,
            )
            if p.returncode == 0:
                data = json.loads(p.stdout or "{}")
                for name, svc in (data.get("services") or {}).items():
                    services[name] = {
                        "image": svc.get("image"),
                        "build": bool(svc.get("build")),
                        "profiles": svc.get("profiles") or [],
                        "network_mode": svc.get("network_mode"),
                        "pull_policy": svc.get("pull_policy"),
                    }
            else:
                config_error = (p.stderr or p.stdout).strip()[-1500:]
        except (OSError, subprocess.TimeoutExpired, ValueError) as e:
            config_error = str(e)
    return {"files": files, "missing": missing, "services": services, "config_error": config_error}


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: helper_tasks <task> <json>", file=sys.stderr)
        return 2
    task, raw = sys.argv[1], sys.argv[2]
    args = json.loads(raw)
    if task == "probe":
        result = probe(args)
    else:
        print(f"unknown task {task}", file=sys.stderr)
        return 2
    sys.stdout.write(MARKER + json.dumps(result) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    raise SystemExit(main())
