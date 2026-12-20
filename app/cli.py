"""Command line entry points used by helper containers.

    python -m app.cli recreate <container-id> <image-ref>

Used for self-update of a Shipshape container that was started with `docker run`
(compose-managed instances are restarted with `docker compose up -d` instead).
"""
from __future__ import annotations

import sys
import time

from .core.util import setup_logging
from .node.dockerapi import DockerHost
from .node.updater import UpdateError, recreate_container


class _PrintCtx:
    def log(self, msg: str) -> None:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    def progress(self, msg: str) -> None:
        self.log(msg)


def main(argv: list[str]) -> int:
    setup_logging()
    if len(argv) < 3 or argv[0] != "recreate":
        print(__doc__)
        return 2
    cid, ref = argv[1], argv[2]
    time.sleep(5)  # let the calling job report that the helper started
    docker = DockerHost()
    try:
        recreate_container(docker, cid, ref, _PrintCtx(), verify_timeout=180, stable_seconds=20, rollback=True)
        return 0
    except UpdateError as e:
        print(f"self-update failed: {e}", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
