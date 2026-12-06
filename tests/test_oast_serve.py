"""The quiet background poller behind `buglight serve`.

A plant can fire minutes after the run that planted it, and a poll is
destructive server-side - so serve drains in the background and the events
land in the store like any evidence. Two promises are pinned here: an idle
project (no callback session ever) is never touched, and the drain goes
through the same tool dispatch as everything else (the activity trail shows
it), so there is one way for events to become rows.
"""

import pytest

from buglight.oast import OASTPool, OASTServer
from buglight.server import poll_once
from buglight.tools import WriteContext, call
from test_oast import FakeInteractsh


@pytest.fixture()
def ws(tmp_path):
    from buglight.project import init_project

    init_project("demo", tmp_path / "ws")
    return tmp_path / "ws"


def mk_pool(fake) -> OASTPool:
    return OASTPool(
        {"default": OASTServer("https://oast.pro")}, transport=fake.transport()
    )


def open_project(ws):
    from buglight.project import get_project

    return get_project("demo", ws)


def test_the_poller_drains_what_the_run_left_behind(ws):
    fake = FakeInteractsh()
    proj = open_project(ws)

    # a run plants a callback and ends before anything fires
    with proj.store() as s:
        ctx = WriteContext(store=s, actor="worker#1", role="worker", oast=mk_pool(fake))
        host = call(ctx, "oob_alloc", {})["url"].split("//", 1)[1]
    fake.interaction(host, raw="fired after the run")

    assert poll_once(ws, None, mk_pool(fake)) == 1

    with proj.store() as s:
        row = s.db.execute("SELECT * FROM oob_event").fetchone()
        assert row["raw_request"] == "fired after the run"
        act = s.db.execute("SELECT * FROM activity ORDER BY id DESC").fetchone()
        assert act["actor"] == "oast" and act["kind"] == "oob"

    # the next round finds nothing new and loses nothing
    assert poll_once(ws, None, mk_pool(fake)) == 0
    with proj.store() as s:
        assert s.db.execute("SELECT COUNT(*) FROM oob_event").fetchone()[0] == 1


def test_a_project_without_a_session_is_never_touched(ws):
    fake = FakeInteractsh()
    assert poll_once(ws, None, mk_pool(fake)) == 0
    assert fake.requests == []  # no registration, no poll, nothing


def test_a_dead_server_does_not_stop_the_round(ws):
    import httpx

    fake = FakeInteractsh()
    proj = open_project(ws)
    with proj.store() as s:
        ctx = WriteContext(store=s, actor="worker#1", role="worker", oast=mk_pool(fake))
        call(ctx, "oob_alloc", {})

    dead = OASTPool(
        {"default": OASTServer("https://oast.pro")},
        transport=httpx.MockTransport(lambda r: httpx.Response(503, text="gone")),
    )
    # the session row exists, the server is sick: quietly zero, no crash
    assert poll_once(ws, None, dead) == 0


def test_pool_follows_each_projects_own_servers(tmp_path):
    """[oast.*] is defined globally; a project lists which it may use. Two
    projects allowing the same server share a pool (sessions inside are keyed by
    store); an empty access list falls back to the public default."""
    from buglight import config as config_mod
    from buglight.oast import DEFAULT_OAST_URL, pool_for

    g = tmp_path / "global.toml"
    g.write_text("[oast.own]\nurl = 'https://oast.acme.test'\ntoken = 't'\n")
    ws = config_mod.load_workspace(g)

    def cfg_for(name, oast):
        return config_mod.resolve(
            config_mod.ProjectAccess(path=tmp_path / name, oast=frozenset(oast)), ws
        )

    pa = pool_for(cfg_for("a", ["own"]))
    pb = pool_for(cfg_for("b", ["own"]))
    assert pa is pb and set(pa.servers) == {"own"}
    public = pool_for(cfg_for("c", []))  # nothing allowed -> public default
    assert public is not pa
    assert public.servers["default"].url == DEFAULT_OAST_URL


def test_poller_without_a_pool_uses_the_projects_config(ws, monkeypatch):
    """serve's loop passes no pool: each project's tools pick their own."""
    from buglight import oast as oast_mod

    seen = []

    def spy(cfg):
        seen.append(cfg.path)
        raise oast_mod.OASTError("down")

    monkeypatch.setattr(oast_mod, "pool_for", spy)
    with open_project(ws).store() as s:
        s.db.execute(
            "INSERT INTO oob_session (base_url, correlation_id, secret_key,"
            " private_key) VALUES ('https://oast.pro', 'c', 'k', 'p')"
        )
        s.db.commit()
    assert poll_once(ws, None) == 0
    assert seen == [ws / "demo" / "config" / "config.toml"]
