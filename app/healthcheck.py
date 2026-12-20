"""Container health check:  python -m app.healthcheck

standalone / server: GET http://127.0.0.1:$PORT/healthz
agent:               the poll loop touches $DATA_DIR/.heartbeat every turn; healthy while it is fresh.
An unreachable central server does NOT make an agent unhealthy (it keeps its local schedule);
only a stuck process does.
"""
from __future__ import annotations

import os
import sys
import time
import urllib.request


def main() -> int:
    mode = os.environ.get("MODE", "standalone").strip().lower()
    if mode == "agent":
        path = os.path.join(os.environ.get("DATA_DIR", "/data"), ".heartbeat")
        try:
            age = time.time() - os.path.getmtime(path)
        except OSError:
            print("no heartbeat yet")
            return 1
        print(f"heartbeat {age:.0f}s ago")
        return 0 if age < 900 else 1
    port = os.environ.get("PORT", "18930").strip() or "18930"
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as r:
            return 0 if r.status == 200 else 1
    except Exception as e:  # noqa: BLE001
        print(f"healthz failed: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
