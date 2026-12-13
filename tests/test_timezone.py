"""Timestamps are the local wall clock - the [project] tz, else the system.

Pins: the store stamps local time (the _now() helper and sqlite's
datetime('now','localtime') default agree), [project] tz parses and a bad zone
is refused loudly, and apply_timezone pins the process so both stamps follow it.
One clock, so the store, the UI and the agent never read an hour apart.
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager
from datetime import UTC, datetime

import pytest

from buglight import config as config_mod
from buglight.config import apply_timezone
from buglight.graph import Store, _now


@contextmanager
def pinned_tz(tz: str):
    old = os.environ.get("TZ")
    os.environ["TZ"] = tz
    time.tzset()
    try:
        yield
    finally:
        if old is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old
        time.tzset()


def _offset_hours() -> int:
    """Local minus UTC, in whole hours - the process's current zone."""
    u = datetime.now(UTC).replace(tzinfo=None)
    return round((datetime.now() - u).total_seconds() / 3600)


def test_store_stamps_the_local_wall_clock(tmp_path):
    # New York in any season is hours off UTC; the stamp must track local, not UTC
    with pinned_tz("America/New_York"):
        s = Store(tmp_path / "db.sqlite")
        try:
            nid = s.add_node("goal", "open", {})  # created_at via _now()
            row = s.db.execute(
                "SELECT created_at, datetime('now','localtime') AS sql_now FROM node "
                "WHERE id=?",
                (nid,),
            ).fetchone()
            stamped = datetime.strptime(row["created_at"], "%Y-%m-%d %H:%M:%S")
            # the Python helper and the sqlite default agree on the zone
            sql_now = datetime.strptime(row["sql_now"], "%Y-%m-%d %H:%M:%S")
            assert abs((stamped - sql_now).total_seconds()) < 10
            # and both are the local wall clock, not UTC
            assert abs((stamped - datetime.now()).total_seconds()) < 10
            utc_now = datetime.now(UTC).replace(tzinfo=None)
            assert abs((stamped - utc_now).total_seconds()) > 3 * 3600
        finally:
            s.close()


def test_now_helper_follows_the_process_zone():
    with pinned_tz("Asia/Tokyo"):
        assert _offset_hours() == 9
        stamped = datetime.strptime(_now(), "%Y-%m-%d %H:%M:%S")
        assert abs((stamped - datetime.now()).total_seconds()) < 10


def test_project_tz_parses(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[project]\ntz = "Europe/Warsaw"\n')
    acc = config_mod.load(p)
    assert acc.tz == "Europe/Warsaw"
    ws = config_mod.Workspace(path=tmp_path, root=tmp_path)
    assert config_mod.resolve(acc, ws).tz == "Europe/Warsaw"


def test_project_tz_absent_is_system(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text("[access]\nidentities = []\n")
    assert config_mod.load(p).tz == ""


def test_project_tz_rejects_an_unknown_zone(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[project]\ntz = "Mars/Phobos"\n')
    with pytest.raises(config_mod.ConfigError, match="unknown timezone"):
        config_mod.load(p)


def test_project_rejects_an_unknown_key(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[project]\nhorizon = "wide"\n')
    with pytest.raises(config_mod.ConfigError, match="unknown"):
        config_mod.load(p)


def test_save_round_trips_project_tz(tmp_path):
    # the panel rewrites the whole file; tz must survive the round-trip
    p = tmp_path / "config.toml"
    config_mod.save(config_mod.ProjectAccess(path=p, tz="Europe/Warsaw"))
    assert "[project]" in p.read_text()
    assert config_mod.load(p).tz == "Europe/Warsaw"


def test_apply_timezone_pins_and_empty_is_a_noop():
    old = os.environ.get("TZ")
    try:
        apply_timezone("America/New_York")
        off_ny = _offset_hours()
        apply_timezone("Asia/Tokyo")
        assert _offset_hours() == 9
        assert _offset_hours() != off_ny
        apply_timezone("")  # no-op: the zone stays Tokyo
        assert os.environ["TZ"] == "Asia/Tokyo"
        assert _offset_hours() == 9
    finally:
        if old is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old
        time.tzset()
