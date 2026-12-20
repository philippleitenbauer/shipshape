"""The scheduler must actually fire: first check shortly after start, then every interval."""
from app.core.db import DB
from app.node.engine import next_check_time


def _simulate(db, schedule, start, seconds, tick=20):
    fired = []
    t = start
    while t < start + seconds:
        if t >= next_check_time(db, schedule, t, seed="host-1"):
            db.kv_set("n_state", "last_check_started", t)     # what Node._tick does
            fired.append(t)
        t += tick
    return fired


def test_interval_schedule_fires_after_start_and_every_interval(tmp_path):
    db = DB(str(tmp_path / "s.db"))
    start = 1_700_000_000.0
    fired = _simulate(db, {"mode": "interval", "interval_minutes": 60}, start, 3 * 3600 + 600)
    assert fired, "no scheduled check ever fired"
    assert fired[0] - start <= 130                       # first check ~1-2 minutes after start
    gaps = [b - a for a, b in zip(fired, fired[1:])]
    assert len(gaps) >= 2
    assert all(3600 <= g <= 3600 + 200 for g in gaps)


def test_manual_schedule_never_fires(tmp_path):
    db = DB(str(tmp_path / "s.db"))
    assert _simulate(db, {"mode": "manual"}, 1_700_000_000.0, 7200) == []


def test_daily_schedule_fires_once_per_day(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    db = DB(str(tmp_path / "s.db"))
    start = 1_700_000_000.0                               # 2023-11-14 22:13 UTC
    fired = _simulate(db, {"mode": "daily", "time": "03:00", "days": list(range(7))}, start, 3 * 86400, tick=60)
    assert len(fired) == 3
    import datetime as dt
    assert all(dt.datetime.fromtimestamp(f, dt.timezone.utc).hour == 3 for f in fired)
