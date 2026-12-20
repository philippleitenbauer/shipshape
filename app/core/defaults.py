"""Default settings and helpers to merge/validate them."""
from __future__ import annotations

import copy
from typing import Any

ALL_DAYS = [0, 1, 2, 3, 4, 5, 6]

DEFAULTS: dict[str, Any] = {
    "schedule": {
        "mode": "interval",          # interval | daily | manual
        "interval_minutes": 360,
        "time": "03:00",
        "days": ALL_DAYS,
    },
    "updates": {
        "default_policy": "notify",  # auto | notify | ignore
        "window": {"enabled": False, "start": "02:00", "end": "05:00", "days": ALL_DAYS},
        "min_age_hours": 12,          # cooldown: only auto-apply digests that have been public this long
        "verify_timeout": 120,
        "stable_seconds": 15,
        "rollback": True,
        "prune": True,
        "block_if_worse": False,      # needs scanner.scan_candidates
        "self_update": "notify",      # off | notify | auto
        "newer_tags": True,
    },
    "scanner": {
        "enabled": True,
        "rescan_hours": 24,
        "scan_stopped": True,
        "java_db": True,
        "timeout_minutes": 15,
        "scan_candidates": False,
        "db_repository": "",
    },
    "notifications": {
        "portal_url": "",
        "email": {
            "enabled": False, "host": "", "port": 587, "security": "starttls",
            "username": "", "password": "", "from": "", "to": "",
        },
        "telegram": {"enabled": False, "bot_token": "", "chat_id": "", "thread_id": ""},
        "webhook": {"enabled": False, "url": "", "format": "json", "token": ""},
        "events": {
            "vulns": True,
            "min_severity": "HIGH",
            "min_cvss": 0.0,
            "only_fixable": False,
            "kev_always": True,
            "eol": True,              # runtimes / apps that reached (or near) end-of-life
            "updates": True,
            "newer_tags": False,
            "update_results": True,
            "host_offline": True,
            "errors": True,
        },
    },
    "registries": [],                 # [{"registry": "ghcr.io", "username": "...", "password": "..."}]
    "hosts": {"offline_minutes": 15},
    "enrichment": {"kev": True, "epss": True, "eol": True},
}

SECRET_FIELDS = (
    ("notifications", "email", "password"),
    ("notifications", "telegram", "bot_token"),
    ("notifications", "webhook", "url"),
    ("notifications", "webhook", "token"),
)
SECRET_PLACEHOLDER = "__unchanged__"


def deep_merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        out = copy.deepcopy(base)
        for k, v in override.items():
            out[k] = deep_merge(base.get(k), v) if k in base else copy.deepcopy(v)
        return out
    return copy.deepcopy(override) if override is not None else copy.deepcopy(base)


def get_path(d: dict, path: tuple[str, ...]) -> Any:
    cur: Any = d
    for p in path:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(p)
    return cur


def set_path(d: dict, path: tuple[str, ...], value: Any) -> None:
    cur = d
    for p in path[:-1]:
        cur = cur.setdefault(p, {})
    cur[path[-1]] = value


def node_config_defaults() -> dict:
    return {
        "schedule": copy.deepcopy(DEFAULTS["schedule"]),
        "updates": copy.deepcopy(DEFAULTS["updates"]),
        "scanner": copy.deepcopy(DEFAULTS["scanner"]),
        "registries": [],
        "policies": {},
    }
