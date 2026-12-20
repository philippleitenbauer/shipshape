"""End-of-life detection (host side) and lifecycle matching (hub side)."""
from datetime import date

import pytest

from app.core.eol import describe, detect_software, evaluate, match_cycle, recommended_cycle

NODE = [
    {"cycle": "24", "eol": "2028-04-30", "latest": "24.3.0", "lts": "2025-10-28"},
    {"cycle": "23", "eol": "2025-06-01", "latest": "23.11.1", "lts": False},
    {"cycle": "22", "eol": "2027-04-30", "latest": "22.20.0", "lts": "2024-10-29"},
    {"cycle": "20", "eol": "2026-04-30", "latest": "20.19.5", "lts": "2023-10-24"},
    {"cycle": "14", "eol": "2023-04-30", "latest": "14.21.3", "lts": "2021-10-26"},
]
MYSQL = [{"cycle": "8.4", "eol": "2032-04-30"}, {"cycle": "8.0", "eol": "2026-04-30"}, {"cycle": "5.7", "eol": "2023-10-31"}]
TODAY = date(2026, 1, 15)


def _img(*env):
    return {"Config": {"Env": list(env)}}


# ---------------------------------------------------------------- detection
@pytest.mark.parametrize("ref,env,expected", [
    ("myapp:1.0", ["NODE_VERSION=14.21.3", "PATH=/bin"], [("nodejs", "14.21.3", "image variable NODE_VERSION")]),
    ("node:18-alpine", [], [("nodejs", "18", "image tag 18-alpine")]),
    ("node:lts", [], []),                                                    # no version in the tag
    ("postgres:16", ["PG_MAJOR=16", "PG_VERSION=16.4-1.pgdg120+1"], [("postgresql", "16.4", "image variable PG_VERSION")]),
    ("mariadb:11", ["MARIADB_VERSION=1:11.4.2+maria~ubu2404"], [("mariadb", "11.4.2", "image variable MARIADB_VERSION")]),
    ("eclipse-temurin:17-jre", ["JAVA_VERSION=jdk-17.0.9+9"], [("eclipse-temurin", "17.0.9", "image variable JAVA_VERSION")]),
    ("openjdk:11", ["JAVA_VERSION=11.0.16"], [("openjdk-builds-from-oracle", "11.0.16", "image variable JAVA_VERSION")]),
    ("bitnami/redis:6.2.14", [], [("redis", "6.2.14", "image tag 6.2.14")]),
    ("ghcr.io/someone/app:2.0", [], []),
    ("mcr.microsoft.com/dotnet/aspnet:6.0", ["ASPNET_VERSION=6.0.36"], [("dotnet", "6.0.36", "image variable ASPNET_VERSION")]),
])
def test_detect_software(ref, env, expected):
    got = [(s["product"], s["version"], s["source"]) for s in detect_software(ref, _img(*env))]
    assert got == expected


def test_detect_several_products_in_one_image():
    sw = detect_software("nextcloud:29-apache", _img("PHP_VERSION=8.2.24", "NEXTCLOUD_VERSION=29.0.8"))
    assert {s["product"] for s in sw} == {"php", "nextcloud"}


def test_detect_handles_missing_image():
    assert detect_software("node:20", None) == [{"product": "nodejs", "version": "20", "source": "image tag 20"}]
    assert detect_software("sha256:" + "a" * 64, None) == []


# ---------------------------------------------------------------- matching
def test_match_cycle():
    assert match_cycle(NODE, "14.21.3") == (NODE[4], True)
    assert match_cycle(NODE, "20") == (NODE[3], True)
    assert match_cycle(MYSQL, "8.0.35") == (MYSQL[1], True)
    assert match_cycle(MYSQL, "8") == (MYSQL[0], False)           # newest 8.x line, flagged inexact
    assert match_cycle(NODE, "99.1") == (None, False)


def test_recommended_prefers_supported_lts():
    assert recommended_cycle(NODE, TODAY)["cycle"] == "24"
    assert recommended_cycle(NODE, date(2029, 1, 1)) is None


@pytest.mark.parametrize("version,status", [("14.21.3", "eol"), ("23.1.0", "eol"), ("20.11.0", "eol_soon"), ("22.1.0", "supported")])
def test_evaluate_status(version, status):
    e = evaluate({"product": "nodejs", "version": version, "source": "x"}, NODE, today=TODAY)
    assert e["status"] == status
    assert e["recommended"] == "24"


def test_evaluate_eol_soon_and_description():
    e = evaluate({"product": "nodejs", "version": "20.19.0", "source": "image variable NODE_VERSION"}, NODE, today=date(2026, 2, 1))
    assert e["status"] == "eol_soon" and e["days_left"] == 88
    assert describe(e) == "Node.js 20 reaches end-of-life on 2026-04-30 (88 days) - upgrade to Node.js 24"
    e = evaluate({"product": "nodejs", "version": "14.21.3", "source": "x"}, NODE, today=TODAY)
    assert describe(e) == "Node.js 14 is end-of-life since 2023-04-30 (no more security fixes) - upgrade to Node.js 24"


def test_evaluate_without_data_or_unknown_release():
    assert evaluate({"product": "nodejs", "version": "14", "source": "x"}, None)["status"] == "unknown"
    e = evaluate({"product": "nodejs", "version": "99", "source": "x"}, NODE, today=TODAY)
    assert e["status"] == "unknown" and "not listed" in e["note"]


def test_boolean_eol_values():
    cycles = [{"cycle": "2", "eol": False}, {"cycle": "1", "eol": True}]
    assert evaluate({"product": "traefik", "version": "2.11", "source": "x"}, cycles, today=TODAY)["status"] == "supported"
    assert evaluate({"product": "traefik", "version": "1.7", "source": "x"}, cycles, today=TODAY)["status"] == "eol"
