"""Small helpers shared by hub, node and agent."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Iterable

log = logging.getLogger("shipshape")


def now() -> float:
    return time.time()


def new_id() -> str:
    return uuid.uuid4().hex


def iso(ts: float | None) -> str | None:
    if not ts:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def parse_iso(value: str | None) -> float | None:
    if not value:
        return None
    try:
        v = value.strip()
        if v.endswith("Z"):
            v = v[:-1] + "+00:00"
        # docker returns nanosecond precision - trim to microseconds
        m = re.match(r"^(.*\.\d{6})\d*([+-].*)?$", v)
        if m:
            v = m.group(1) + (m.group(2) or "")
        dt = datetime.fromisoformat(v)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = dt.timestamp()
        return ts if ts > 0 else None
    except (ValueError, OverflowError):
        return None


def jdump(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str, sort_keys=False)


def jload(raw: str | bytes | None, default: Any = None) -> Any:
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


def stable_hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()


def sha256_hex(data: str | bytes) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def chunks(seq: list, size: int) -> Iterable[list]:
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def truncate(text: str | None, limit: int) -> str:
    if not text:
        return ""
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def short_digest(d: str | None) -> str:
    if not d:
        return ""
    return d.split(":", 1)[-1][:12]


# ---------------------------------------------------------------- secret masking
SECRET_NAME_RE = re.compile(
    r"(pass(word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|"
    r"_pw$|^pw_|db_pass|smtp_pass|license[_-]?key|webhook)",
    re.I,
)
MASK = "\u2022\u2022\u2022\u2022\u2022\u2022"


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name or ""))


_YAML_KV = re.compile(r"^(\s*-?\s*)([\"']?)([A-Za-z0-9_.\-]+)\2(\s*[:=]\s*)(.+?)\s*$")


def mask_config_text(text: str) -> str:
    """Mask values of secret-looking keys in compose YAML / .env style text.

    Handles ``KEY: value``, ``KEY=value`` and list style ``- KEY=value``.  The structure
    of the file stays readable, only values are replaced.
    """
    out = []
    for line in text.splitlines():
        m = _YAML_KV.match(line)
        if m and is_secret_name(m.group(3)):
            value = m.group(5)
            if value and not value.startswith(("${", "$", "{", "[", "|", ">")) and value not in ('""', "''"):
                line = f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(2)}{m.group(4)}{MASK}"
        out.append(line)
    return "\n".join(out)


def setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    for noisy in ("urllib3", "httpx", "httpcore", "docker", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
