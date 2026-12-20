"""Update policy resolution and scheduling maths shared by hub (display) and node (execution)."""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

POLICIES = ("auto", "notify", "ignore")
LABEL_POLICY = "shipshape.policy"
LABEL_SCAN = "shipshape.scan"
LABEL_SELF = "shipshape.self"
LABEL_HELPER = "shipshape.helper"


def effective_policy(container: dict, policies: dict[str, str], default: str) -> tuple[str, str]:
    """Return (policy, source) for one container.

    Precedence (most specific wins):
      1. portal override for the container
      2. ``shipshape.policy`` label on the container
      3. portal override for its compose project
      4. global default
    """
    name = container.get("name", "")
    p = policies.get(f"container:{name}")
    if p in POLICIES:
        return p, "container"
    label = (container.get("labels") or {}).get(LABEL_POLICY, "").strip().lower()
    if label in POLICIES:
        return label, "label"
    project = container.get("project")
    if project:
        p = policies.get(f"project:{project}")
        if p in POLICIES:
            return p, "project"
    return (default if default in POLICIES else "notify"), "default"


def scan_enabled(container: dict) -> bool:
    label = (container.get("labels") or {}).get(LABEL_SCAN, "").strip().lower()
    return label not in ("false", "0", "no", "off")


# ---------------------------------------------------------------- time helpers
def local_tz() -> ZoneInfo:
    name = os.environ.get("TZ", "").strip()
    if name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            pass
    try:
        return datetime.now().astimezone().tzinfo  # type: ignore[return-value]
    except Exception:  # pragma: no cover
        return ZoneInfo("UTC")


def _parse_hhmm(value: str, default: tuple[int, int]) -> tuple[int, int]:
    try:
        h, m = value.strip().split(":", 1)
        h_i, m_i = int(h), int(m)
        if 0 <= h_i < 24 and 0 <= m_i < 60:
            return h_i, m_i
    except (ValueError, AttributeError):
        pass
    return default


def jitter_seconds(seed: str, spread: int = 180) -> int:
    """Deterministic per-host jitter so many agents don't hit registries at the same second."""
    if spread <= 0:
        return 0
    return int(hashlib.sha256(seed.encode()).hexdigest(), 16) % spread


def next_run(schedule: dict, last_run: float | None, now_ts: float, seed: str = "") -> float:
    """Compute the next check time from a schedule definition.

    schedule = {"mode": "interval", "interval_minutes": 360}
             | {"mode": "daily", "time": "03:00", "days": [0..6]}   (0 = Monday)
             | {"mode": "manual"}
    """
    mode = (schedule or {}).get("mode", "interval")
    if mode == "manual":
        return float("inf")
    if mode == "daily":
        tz = local_tz()
        hh, mm = _parse_hhmm(schedule.get("time", "03:00"), (3, 0))
        days = [d for d in (schedule.get("days") or list(range(7))) if isinstance(d, int) and 0 <= d <= 6] or list(range(7))
        jit = jitter_seconds(seed, 120)
        today = datetime.fromtimestamp(now_ts, tz)
        occurrences = []
        for add in range(-8, 9):
            cand = (today + timedelta(days=add)).replace(hour=hh, minute=mm, second=0, microsecond=0)
            if cand.weekday() in days:
                occurrences.append(cand.timestamp() + jit)
        past = [t for t in occurrences if t <= now_ts]
        future = [t for t in occurrences if t > now_ts]
        # catch up a missed run (e.g. host was off at the scheduled time)
        if last_run and past and last_run < past[-1] - 60:
            return now_ts
        return future[0] if future else now_ts + 86400
    minutes = schedule.get("interval_minutes", 360)
    try:
        minutes = max(5, int(minutes))
    except (TypeError, ValueError):
        minutes = 360
    if not last_run:
        return now_ts + 45 + jitter_seconds(seed, 60)   # first run shortly after start
    return last_run + minutes * 60 + jitter_seconds(seed, min(180, minutes * 6))


def in_window(window: dict, now_ts: float) -> bool:
    """Is now inside the maintenance window?  Windows may wrap past midnight."""
    if not window or not window.get("enabled"):
        return True
    tz = local_tz()
    dt = datetime.fromtimestamp(now_ts, tz)
    sh, sm = _parse_hhmm(window.get("start", "02:00"), (2, 0))
    eh, em = _parse_hhmm(window.get("end", "05:00"), (5, 0))
    days = [d for d in (window.get("days") or list(range(7))) if isinstance(d, int)] or list(range(7))
    start_min, end_min = sh * 60 + sm, eh * 60 + em
    cur = dt.hour * 60 + dt.minute
    if start_min == end_min:
        return dt.weekday() in days
    if start_min < end_min:
        return start_min <= cur < end_min and dt.weekday() in days
    # wraps midnight: the window "belongs" to the day it started on
    if cur >= start_min:
        return dt.weekday() in days
    if cur < end_min:
        return (dt.weekday() - 1) % 7 in days
    return False
