"""serve: one process, every project. REST and MCP see the same store."""

import json

import pytest

from buglight import project as project_mod
from buglight.server import create_app


@pytest.fixture()
def app(tmp_path, monkeypatch):
    # the model roster and the accounts are global now; a temp one keeps the
    # test hermetic and off the real ~/.config. api_key and the passwords are
    # secrets that must never leave on the wire - the panel sends nicks only.
    gconf = tmp_path / "global.toml"
    gconf.write_text(
        f'[workspace]\nroot = "{tmp_path}"\n\n'
        "[llm.default]\nmodel = 'd'\nbase_url = 'http://127.0.0.1:1/v1'\n\n"
        "[llm.cheap]\nmodel = 'm'\napi_key = 'sk-secret-1'\n"
        "base_url = 'http://127.0.0.1:1/v1'\n\n"
        "[llm.local]\nmodel = 'q'\nbase_url = 'http://127.0.0.1:1/v1'\n\n"
        "[identity.acme-a]\nkind = 'bearer'\npassword = 'pw-secret'\n\n"
        "[mailbox.imap]\nhost = 'imap.acme.test'\npassword = 'mb-secret'\n\n"
        "[oast.default]\nurl = 'https://oast.example'\ntoken = 'tok-secret'\n"
    )
    monkeypatch.setenv("BUGLIGHT_CONFIG", str(gconf))
    proj = project_mod.init_project("acme", tmp_path)
    with proj.store() as s:
        s.asset_upsert("root_domain", "acme.test")
        s.add_node("goal", "open", {"text": "test goal"})
        s.record_coverage("/api", "sqli", "no_issue_found", evidence="traffic 1")
        s.record_fact(
            None,
            "login form posts to /rest/user/login",
            source="target_response",
            confidence="observed",
        )
        s.db.execute(
            "INSERT INTO traffic (method, url, host, status, actor, req_headers) "
            "VALUES ('GET', 'https://acme.test/api', 'acme.test', 200, 'cli', "
            '\'{"content-type": "application/json"}\')'
        )
        s.db.commit()
    return create_app(root=tmp_path)


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient

    # base_url mirrors real deployment: the MCP transport checks the Host
    # header and "testserver" would be rightly rejected as misdirected
    with TestClient(app, base_url="http://127.0.0.1:8733") as c:
        yield c


def test_projects_and_overview(client):
    r = client.get("/api/projects")
    assert r.status_code == 200
    assert r.json() == [{"name": "acme", "path": r.json()[0]["path"]}]
    ov = client.get("/api/projects/acme/overview").json()
    assert ov["goals"][0]["text"] == "test goal"
    assert ov["counts"]["assets"] == {"root_domain": 1}


def test_project_appears_while_serving(client, tmp_path):
    """No restart needed: the registry is a directory scan per request."""
    assert client.get("/api/projects/late/overview").status_code == 404
    project_mod.init_project("late", tmp_path)
    assert client.get("/api/projects/late/overview").status_code == 200


def test_unknown_project_and_node_are_404(client):
    assert client.get("/api/projects/nope/overview").status_code == 404
    assert client.get("/api/projects/acme/nodes/999").status_code == 404


def test_traffic_exchange_endpoint_shows_the_wire(client):
    """The UI's expand row: the full exchange, or 404 - never a hole."""
    ex = client.get("/api/projects/acme/traffic/1")
    assert ex.status_code == 200
    body = ex.json()
    assert body["req_headers"] == {"content-type": "application/json"}
    assert body["req_body"] == "" and body["resp_body"] == ""
    assert client.get("/api/projects/acme/traffic/999").status_code == 404


def test_facts_endpoint_lists_observations(client):
    rows = client.get("/api/projects/acme/facts?q=login").json()
    assert rows[0]["summary"] == "login form posts to /rest/user/login"
    assert rows[0]["confidence"] == "observed"
    assert client.get("/api/projects/acme/facts?q=nothing-here").json() == []


def test_graph_endpoint_maps_the_store(client):
    g = client.get("/api/projects/acme/graph").json()
    kinds = {n["kind"] for n in g["nodes"]}
    assert {"goal", "fact", "asset"} <= kinds
    keys = {n["key"] for n in g["nodes"]}
    assert all(e["src"] in keys and e["dst"] in keys for e in g["edges"])


def test_llm_calls_face(client, tmp_path):
    """The trace face: what the model was shown and did, readable over REST."""
    proj = project_mod.get_project("acme", tmp_path)
    with proj.store() as s:
        s.db.execute(
            "INSERT INTO llm_call (actor, model, latency_ms, "
            "prompt_tokens, completion_tokens, status, trace) "
            "VALUES ('worker#1', 'default/gpt-x', 900, 10, 2, 'ok', "
            "'{\"messages\": []}')"
        )
        s.db.commit()
    rows = client.get("/api/projects/acme/llm-calls").json()
    assert rows[0]["actor"] == "worker#1"
    assert rows[0]["model"] == "default/gpt-x"
    assert rows[0]["trace"] == '{"messages": []}'


def test_llm_stats_face(client, tmp_path):
    """The spend board over REST: totals, anatomy, per-actor - the numbers
    the optimization work reads."""
    proj = project_mod.get_project("acme", tmp_path)
    with proj.store() as s:
        s.db.execute(
            "INSERT INTO llm_call (actor, prompt_tokens, completion_tokens,"
            " cached_tokens, trace) VALUES ('worker#1', 100, 10, 60,"
            ' \'{"messages": [{"role": "system", "content": "S"}]}\')'
        )
        s.db.commit()
    st = client.get("/api/projects/acme/llm-stats").json()
    assert st["totals"]["calls"] == 1
    assert st["totals"]["cached_tokens"] == 60
    assert st["anatomy"]["system"] > 0
    assert st["actors"][0]["actor"] == "worker#1"
    assert st["growth"][0]["turns"] == 1


def test_scope_check_face(client, tmp_path):
    scope = tmp_path / "acme" / "scope.toml"
    scope.write_text('[[rule]]\nkind = "domain"\nvalue = "acme.test"\n')
    ok = client.get(
        "/api/projects/acme/scope/check", params={"target": "https://acme.test/x"}
    ).json()
    assert ok["in_scope"] is True
    out = client.get(
        "/api/projects/acme/scope/check", params={"target": "https://evil.test/"}
    ).json()
    assert out["in_scope"] is False


def test_mcp_endpoint_is_mounted(client):
    # A bare GET /mcp is a long-lived SSE stream - the smoke test is a
    # JSON-RPC POST, which streamable HTTP answers and closes.
    r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        },
        headers={"Accept": "application/json, text/event-stream"},
    )
    assert r.status_code == 200
    assert "buglight" in r.text


def test_mcp_tools_share_the_store(app):
    import asyncio

    mcp = app.state.mcp
    names = {t.name for t in asyncio.run(mcp.list_tools())}
    assert {
        "project_list",
        "graph_overview",
        "node_detail",
        "finding_list",
        "asset_list",
        "coverage_list",
        "traffic_search",
        "activity_list",
        "scope_check",
        "intent_add",
        "fact_record",
        "finding_report",
        "coverage_record",
        "goal_prove",
        "ask_operator",
    } <= names
    # what the human alone holds exists nowhere as a tool
    assert not any(n in names for n in ("kill", "scope_edit", "project_delete"))

    projects = asyncio.run(mcp.call_tool("project_list", {}))
    assert "acme" in str(projects.content)

    overview = asyncio.run(mcp.call_tool("graph_overview", {"project": "acme"}))
    assert "test goal" in str(overview.content)

    with pytest.raises(Exception):
        asyncio.run(mcp.call_tool("graph_overview", {"project": "nope"}))


def test_only_mode_serves_one_project(tmp_path):
    project_mod.init_project("one", tmp_path)
    project_mod.init_project("two", tmp_path)
    from fastapi.testclient import TestClient

    with TestClient(create_app(root=tmp_path, only="one")) as c:
        assert [p["name"] for p in c.get("/api/projects").json()] == ["one"]
        assert c.get("/api/projects/two/overview").status_code == 404


def test_spa_fallback_serves_the_ui(client):
    r = client.get("/")
    if r.status_code != 200:
        pytest.skip("frontend not built in this checkout")
    assert 'id="root"' in r.text  # the SPA shell
    # client-side routes fall back to the same shell
    assert 'id="root"' in client.get("/p/acme/findings").text
    # unknown API paths stay 404, not index.html
    assert client.get("/api/nope").status_code == 404


def test_human_writes_through_the_operator_dispatch(client):
    r = client.post("/api/projects/acme/hints", json={"text": "look at basket"})
    assert r.status_code == 200 and r.json()["id"] > 0
    r = client.post(
        "/api/projects/acme/goals",
        json={"text": "idor on basket", "todos": ["cross-user"]},
    )
    gid = r.json()["id"]
    r = client.post(
        f"/api/projects/acme/goals/{gid}/close",
        json={"state": "met", "proof": "finding #1"},
    )
    assert r.json()["state"] == "met"
    ov = client.get("/api/projects/acme/overview").json()
    assert any(g["state"] == "met" for g in ov["goals"])


def test_hint_close_endpoint(client):
    hid = client.post(
        "/api/projects/acme/hints", json={"text": "stale pointer"}
    ).json()["id"]
    r = client.post(
        f"/api/projects/acme/hints/{hid}/close", json={"state": "abandoned"}
    )
    assert r.status_code == 200 and r.json() == {"id": hid, "state": "abandoned"}
    ov = client.get("/api/projects/acme/overview").json()
    closed = next(h for h in ov["hints"] if h["id"] == hid)
    assert closed["state"] == "abandoned"  # still visible, like goals
    # a bad state is refused
    r = client.post(f"/api/projects/acme/hints/{hid}/close", json={"state": "met"})
    assert r.status_code == 400


def test_scope_edit_is_validated_and_lands_at_once(client):
    """The consent editor: GET is a rule table, PUT replaces it whole -
    refused first if any rule is garbage - and the decision follows at once."""
    r = client.get("/api/projects/acme/scope")
    assert r.json()["rules"][0]["value"] == "acme.test"
    bad = client.put(
        "/api/projects/acme/scope",
        json={"rules": [{"kind": "magic", "value": "x"}]},
    )
    assert bad.status_code == 400
    good = client.put(
        "/api/projects/acme/scope",
        json={
            "rules": [
                {"kind": "domain", "value": "new.acme.test", "note": "per brief"},
                {"kind": "wildcard", "value": "*.old.acme.test", "in_scope": False},
            ]
        },
    )
    assert good.status_code == 200
    rules = client.get("/api/projects/acme/scope").json()["rules"]
    assert [(x["kind"], x["value"], x["in_scope"]) for x in rules] == [
        ("domain", "new.acme.test", True),
        ("wildcard", "*.old.acme.test", False),
    ]
    assert rules[0]["note"] == "per brief"
    r = client.get(
        "/api/projects/acme/scope/check", params={"target": "https://new.acme.test/"}
    )
    assert r.json()["in_scope"] is True


def test_a_scope_file_that_does_not_load_is_refused_both_ways(client, tmp_path):
    """The consent is the one file that must never be guessed at: a hand edit
    that the reader refuses is a 400 naming it, and no save overwrites what
    the panel cannot read."""
    (tmp_path / "acme" / "config" / "scope.toml").write_text(
        '[[rule]]\nkind = "domain"\nvalue = "x"\nin_scope = "no"\n'
    )
    r = client.get("/api/projects/acme/scope")
    assert r.status_code == 400 and "in_scope" in r.json()["detail"]
    put = client.put(
        "/api/projects/acme/scope",
        json={"rules": [{"kind": "domain", "value": "y"}]},
    )
    assert put.status_code == 400 and "in_scope" in put.json()["detail"]


def test_project_config_face_lists_the_roster_by_nick_only(client):
    """The access editor: which global accounts this engagement may use,
    picked from the roster - names only. A credential stays in the global
    file; the wire carries nicks and nothing else."""
    r = client.get("/api/projects/acme/config").json()
    assert (r["identities"], r["mailboxes"], r["oast"]) == ([], [], [])
    assert r["roster"] == {
        "identities": ["acme-a"],
        "mailboxes": ["imap"],
        "oast": ["default"],
        "proxies": [],
    }
    body = json.dumps(r)
    for secret in ("sk-secret-1", "pw-secret", "mb-secret", "tok-secret"):
        assert secret not in body


def test_project_config_save_lands_and_scopes_the_effective_config(client, tmp_path):
    put = client.put(
        "/api/projects/acme/config",
        json={
            "identities": ["acme-a", "ghost"],
            "egress_headers": {"User-Agent": "hackerone/me"},
            "proxy": "res1",
        },
    )
    assert put.status_code == 200
    r = client.get("/api/projects/acme/config").json()
    # a listed nick stays listed even when the roster lost it - unlisting is
    # the human's call, never a save side effect
    assert r["identities"] == ["acme-a", "ghost"]
    assert r["egress_headers"] == {"User-Agent": "hackerone/me"}
    assert r["proxy"] == "res1"  # the egress-proxy selection round-trips
    assert (
        'identities = ["acme-a", "ghost"]'
        in (tmp_path / "acme" / "config" / "config.toml").read_text()
    )


def test_project_config_save_refuses_over_a_file_it_cannot_read(client, tmp_path):
    """A rewrite must never drop what it does not understand: a hand section
    in config.toml is refused, named, in both directions."""
    (tmp_path / "acme" / "config" / "config.toml").write_text(
        "[access]\nidentities = []\n\n[report]\nformat = 'pdf'\n"
    )
    r = client.get("/api/projects/acme/config")
    assert r.status_code == 400 and "[report]" in r.json()["detail"]
    put = client.put("/api/projects/acme/config", json={"identities": ["acme-a"]})
    assert put.status_code == 400
    assert "[report]" in (tmp_path / "acme" / "config" / "config.toml").read_text()


def test_engine_unknown_profile_is_400(client):
    # a model nick not in the global roster is refused before the tour starts
    r = client.post("/api/projects/acme/engine/start", json={"planner": "nope"})
    assert r.status_code == 400


def test_engine_lifecycle(client, monkeypatch):
    from buglight.llm import Reply

    class FakeLLM:
        def __init__(self, *a, **k):
            pass

        def chat(self, messages, tools=None, **kw):
            return Reply(content=None)

        def close(self):
            pass

    monkeypatch.setattr("buglight.llm.LLMClient", FakeLLM)

    # "cheap" is a model from the global roster (set up in the app fixture)
    r = client.post(
        "/api/projects/acme/engine/start",
        json={"planner": "cheap", "worker": "cheap", "workers": 1},
    )
    assert r.status_code == 200 and r.json()["run_id"] > 0
    assert client.get("/api/projects/acme/engine").json()["running"] is True
    # one engine per project
    assert client.post("/api/projects/acme/engine/start", json={}).status_code == 409
    r = client.post("/api/projects/acme/engine/stop")
    assert r.status_code == 200
    status = client.get("/api/projects/acme/engine").json()
    assert status["running"] is False
    assert status["run"]["state"] == "stopped"
    assert client.post("/api/projects/acme/engine/stop").status_code == 409


def test_engine_start_resolves_the_model_against_the_global_roster(client, tmp_path):
    """The model nick is looked up in the global roster, and an unknown one is
    a 400 naming the global file. A broken PROJECT config (identities, headers)
    is a 400 naming that file instead."""
    gconf = tmp_path / "global.toml"
    r = client.post("/api/projects/acme/engine/start", json={"planner": "nope"})
    assert r.status_code == 400
    assert "nope" in r.json()["detail"] and str(gconf) in r.json()["detail"]
    cfgp = tmp_path / "acme" / "config" / "config.toml"
    cfgp.write_text("[identity.a\n")  # broken project config: a 400, never a guess
    r = client.post("/api/projects/acme/engine/start", json={"planner": "local"})
    assert r.status_code == 400 and str(cfgp) in r.json()["detail"]


def test_run_config_is_saved_per_project_and_survives_a_reload(client, tmp_path):
    """The panel's dial: GET shows defaults until saved, PUT persists it to
    config/run.toml, a partial PUT keeps the rest, garbage is a 400 that
    leaves the file untouched. Profiles are nicks from the global roster -
    names only, never secrets."""
    r = client.get("/api/projects/acme/run-config").json()
    assert r["settings"]["noise"] == "balanced"
    assert r["llm_profiles"] == ["cheap", "default", "local"]
    assert "stealth" in r["noise_profiles"]
    assert "sk-secret-1" not in json.dumps(r)

    put = client.put(
        "/api/projects/acme/run-config",
        json={"planner": "cheap", "noise": "stealth", "budget_tokens": 900_000},
    )
    assert put.status_code == 200
    assert (
        client.put("/api/projects/acme/run-config", json={"workers": 3}).json()[
            "settings"
        ]["noise"]
        == "stealth"
    )
    assert (tmp_path / "acme" / "config" / "run.toml").exists()

    bad = client.put("/api/projects/acme/run-config", json={"noise": "loud"})
    assert bad.status_code == 400 and "loud" in bad.json()["detail"]

    s = client.get("/api/projects/acme/run-config").json()["settings"]
    assert (s["planner"], s["noise"], s["budget_tokens"], s["workers"]) == (
        "cheap",
        "stealth",
        900_000,
        3,
    )


def test_run_config_surfaces_a_broken_project_config(client, tmp_path):
    # the roster still lists the global models; the broken project config is
    # surfaced as a warning naming that file
    (tmp_path / "acme" / "config" / "config.toml").write_text("[identity.a\n")
    r = client.get("/api/projects/acme/run-config").json()
    assert r["llm_profiles"] == ["cheap", "default", "local"]
    assert "config.toml" in r["config_error"]
    (tmp_path / "acme" / "config" / "run.toml").write_text("workers = 'x'\n")
    assert client.get("/api/projects/acme/run-config").status_code == 400


def test_engine_start_uses_and_saves_the_dial(client, tmp_path, monkeypatch):
    """An empty start body runs on the saved dial; what started is saved."""
    from buglight.llm import Reply

    class FakeLLM:
        def __init__(self, *a, **k):
            pass

        def chat(self, messages, tools=None, **kw):
            return Reply(content=None)

        def close(self):
            pass

    monkeypatch.setattr("buglight.llm.LLMClient", FakeLLM)
    # "cheap" is a model from the global roster (set up in the app fixture)
    client.put(
        "/api/projects/acme/run-config",
        json={"planner": "cheap", "worker": "cheap", "workers": 1},
    )
    r = client.post("/api/projects/acme/engine/start", json={})
    assert r.status_code == 200 and r.json()["planner"] == "cheap"
    client.post("/api/projects/acme/engine/stop")

    bad = client.post("/api/projects/acme/engine/start", json={"noise": "loud"})
    assert bad.status_code == 400 and "loud" in bad.json()["detail"]
    r = client.post(
        "/api/projects/acme/engine/start", json={"noise": "stealth", "workers": 1}
    )
    assert r.status_code == 200
    client.post("/api/projects/acme/engine/stop")
    s = client.get("/api/projects/acme/run-config").json()["settings"]
    assert (s["planner"], s["noise"]) == ("cheap", "stealth")


def test_events_start_tails_from_now_not_from_the_whole_history(tmp_path):
    """The SSE activity tail with no cursor (after=0) starts at the newest id,
    so opening the page does not replay the entire log 50 rows at a time; an
    explicit cursor is honored verbatim."""
    from buglight.server import _events_start

    proj = project_mod.init_project("tail", tmp_path)
    with proj.store() as s:
        assert _events_start(s, 0) == 0  # empty log: nothing to replay
        for i in range(1, 6):
            s.db.execute(
                "INSERT INTO activity (actor, kind, summary) VALUES (?, ?, ?)",
                ("cli", "decision", f"row {i}"),
            )
        s.db.commit()
        assert _events_start(s, 0) == 5  # no cursor -> tail from the newest id
        assert _events_start(s, 2) == 2  # explicit cursor passed through
