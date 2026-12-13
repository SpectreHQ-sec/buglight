"""The read query layer: one contract for MCP, REST and the future UI.

The seed graph exercises every shape: lineage, anchors, evidence, coverage,
traffic, activity - so the tests assert real joins, not empty lists."""

import json
import os
import time

import pytest

from buglight import queries
from buglight.graph import Store
from buglight.tools import wire_chars


@pytest.fixture()
def seeded(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    # what exists
    dom = s.asset_upsert("root_domain", "acme.test")
    ep = s.asset_upsert(
        "endpoint", "GET /api/orders", parent_id=dom, data={"status": 200}
    )
    # exploration
    goal = s.add_node(
        "goal",
        "open",
        {"text": "read other tenants' orders", "todos": ["map /api/orders"]},
    )
    intent = s.add_node(
        "intent", "open", {"summary": "IDOR on /api/orders"}, priority=5
    )
    running = s.add_node("intent", "running", {"summary": "probe /api/users"})
    s.db.execute(
        "UPDATE node SET owner='worker#1', heartbeat_at='2026-01-01 00:00:00' "
        "WHERE id=?",
        (running,),
    )
    fact = s.record_fact(intent, "order id is a sequential integer", asset_ids=[ep])
    s.add_edge(goal, intent, "spawns")
    cur = s.db.execute(
        "INSERT INTO traffic (method, url, host, status, actor) "
        "VALUES ('GET','https://acme.test/api/orders/1','acme.test',200,'cli')"
    )
    tid = int(cur.lastrowid)
    finding = s.report_finding(
        intent,
        "IDOR on /api/orders",
        "idor",
        evidence=[{"kind": "traffic", "ref": str(tid), "quote": "HTTP/1.1 200 OK"}],
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        asset_ids=[ep],
    )
    s.add_edge(finding, goal, "proves")
    s.record_coverage(
        "/api/users", "sqli", "no_issue_found", evidence="traffic 2-9", intent_id=intent
    )
    s.record_coverage(
        "/api/orders", "xss", "ruled_out", reason="no reflection", intent_id=intent
    )
    s.db.execute(
        "INSERT INTO activity (run_id, node_id, actor, kind, summary) "
        "VALUES (NULL, ?, 'worker#1', 'writeback', 'fact recorded')",
        (fact,),
    )
    s.db.commit()
    yield s
    s.close()


def test_overview_counts_and_lists(seeded):
    ov = queries.overview(seeded, name="acme")
    assert ov["project"] == "acme"
    assert ov["counts"]["assets"] == {"root_domain": 1, "endpoint": 1}
    assert ov["counts"]["intents"] == {"open": 1, "running": 1}
    assert ov["counts"]["findings"] == {"confirmed": 1}
    assert ov["counts"]["coverage"] == {"no_issue_found": 1, "ruled_out": 1}
    assert ov["counts"]["traffic"] == 1
    assert ov["goals"][0]["text"] == "read other tenants' orders"
    assert ov["goals"][0]["todos"] == ["map /api/orders"]
    assert [f["id"] for f in ov["frontier"]]  # the open intent is queued
    assert ov["running"][0]["owner"] == "worker#1"
    assert ov["findings"][0]["severity"] == "high"
    assert ov["recent_activity"][0]["summary"] == "fact recorded"


def test_overview_brief_is_the_executor_shape(seeded):
    ov = queries.overview(seeded, brief=True)
    assert ov["last_findings"][0]["text"] == "IDOR on /api/orders"
    assert ov["last_facts"][0]["text"] == "order id is a sequential integer"


def test_overview_carries_the_humans_hints(seeded):
    # the steering must reach the agents: a hint unseen by the planner is
    # a tour guessing at ports instead of walking through the given door
    hid = seeded.add_node(
        "hint",
        "active",
        {"text": "start at the entry URL", "context": "entry: https://acme.test/"},
    )
    for ov in (
        queries.overview(seeded, name="acme"),
        queries.overview(seeded, brief=True),
    ):
        assert ov["hints"][0]["text"] == "start at the entry URL"
        assert ov["hints"][0]["context"] == "entry: https://acme.test/"
        assert ov["hints"][0]["state"] == "active"
    assert "recent_activity" not in ov

    # a closed hint is visible history for the human - and stops steering:
    # the planner's brief only ever carries active hints
    seeded.db.execute("UPDATE node SET state='abandoned' WHERE id=?", (hid,))
    seeded.db.commit()
    ov = queries.overview(seeded, name="acme")
    assert [(h["id"], h["state"]) for h in ov["hints"]] == [(hid, "abandoned")]
    assert queries.overview(seeded, brief=True)["hints"] == []


def test_node_detail_lineage_and_evidence(seeded):
    fid = seeded.db.execute("SELECT id FROM node WHERE kind='finding'").fetchone()["id"]
    det = queries.node_detail(seeded, int(fid))
    assert det["kind"] == "finding"
    assert det["evidence"][0]["quote"] == "HTTP/1.1 200 OK"
    assert {p["rel"] for p in det["parents"]} == {"yields"}
    assert {y["rel"] for y in det["yields"]} == {"proves"}
    assert det["assets"][0]["key"] == "GET /api/orders"
    # the intent's negative results hang off it
    iid = seeded.db.execute(
        "SELECT id FROM node WHERE kind='intent' AND state='open'"
    ).fetchone()["id"]
    det = queries.node_detail(seeded, int(iid))
    assert {c["outcome"] for c in det["coverage"]} == {"no_issue_found", "ruled_out"}
    with pytest.raises(LookupError):
        queries.node_detail(seeded, 99999)


def test_findings_sorted_worst_first(seeded):
    out = queries.findings(seeded)
    assert out[0]["class"] == "idor"
    assert out[0]["cvss_vector"].startswith("CVSS:3.1/")
    assert queries.findings(seeded, state="dismissed") == []


def test_traffic_search_filters(seeded):
    assert queries.traffic_search(seeded, host="acme.test")[0]["status"] == 200
    assert queries.traffic_search(seeded, url="/api/orders") != []
    assert queries.traffic_search(seeded, host="other.test") == []


def test_facts_list_is_the_human_view(seeded):
    """What the run has learned, browsable: newest first, filterable, each
    row pointing at the intent that yielded it."""
    out = queries.facts(seeded)
    assert out[0]["summary"] == "order id is a sequential integer"
    assert out[0]["confidence"] == "inferred"
    assert out[0]["intent_id"] is not None
    assert queries.facts(seeded, q="sequential") != []
    assert queries.facts(seeded, q="no-such-observation") == []


def test_graph_map_carries_the_whole_shape(seeded):
    """The map's raw material: every kind, every rel, anchors as edges.
    The physics is the UI's problem."""
    g = queries.graph_map(seeded)
    kinds = {n["kind"] for n in g["nodes"]}
    assert {"goal", "intent", "fact", "finding", "asset"} <= kinds
    rels = {e["rel"] for e in g["edges"]}
    assert {"spawns", "yields", "proves", "anchors"} <= rels
    keys = {n["key"] for n in g["nodes"]}
    assert all(e["src"] in keys and e["dst"] in keys for e in g["edges"])
    goal = next(n for n in g["nodes"] if n["kind"] == "goal")
    assert goal["label"] == "read other tenants' orders"


def test_traffic_exchange_reads_both_sides_from_the_blob_store(tmp_path):
    """The UI's expand row: headers parsed, bodies read from the blob store,
    truncation flagged rather than hidden. A missing exchange is None."""
    s = Store(tmp_path / "db.sqlite")
    try:
        blobs = tmp_path / "blobs"
        blobs.mkdir()
        (blobs / "reqblob").write_bytes(b'{"q": 1}')
        (blobs / "respblob").write_bytes(b"ok " * 10)
        s.db.execute(
            "INSERT INTO blob (sha, size, path) VALUES "
            "('shar', 8, 'reqblob'), ('shas', 30, 'respblob')"
        )
        cur = s.db.execute(
            "INSERT INTO traffic (method, url, host, status, actor, "
            "req_headers, req_body_sha, resp_headers, resp_body_sha) VALUES "
            "('POST', 'https://acme.test/api', 'acme.test', 201, 'cli', "
            "'{\"content-type\": \"application/json\"}', 'shar', "
            "'not-json', 'shas')"
        )
        s.db.commit()
        ex = queries.traffic_exchange(s, int(cur.lastrowid))
        assert ex["req_headers"] == {"content-type": "application/json"}
        assert ex["req_body"] == '{"q": 1}'
        assert ex["resp_body"] == "ok " * 10  # unparsable headers degrade to {}
        assert ex["resp_headers"] == {}
        assert ex["req_truncated"] is False and ex["resp_truncated"] is False
        cut = queries.traffic_exchange(s, int(cur.lastrowid), body_limit=4)
        assert cut["req_truncated"] is True and cut["req_body"] == '{"q"'
        assert queries.traffic_exchange(s, 999) is None
    finally:
        s.close()


def test_assets_and_coverage(seeded):
    assert queries.assets(seeded, type="endpoint")[0]["data"] == {"status": 200}
    cov = queries.coverage(seeded, surface="/api/users")
    assert cov[0]["evidence"] == "traffic 2-9"


def test_llm_calls_expose_the_exchange(seeded):
    """What the model was shown and did: metering always, the trace when the
    tour ran with it. Newest first - the last call is what just happened."""
    seeded.db.execute(
        "INSERT INTO llm_call (actor, model, latency_ms, "
        "prompt_tokens, completion_tokens, status, trace) "
        "VALUES ('worker#1', 'default/gpt-x', 1200, 400, 80, 'ok', "
        '\'{"messages": [{"role": "user", "content": "hi"}]}\')'
    )
    seeded.db.execute(
        "INSERT INTO llm_call (actor, model, status, error) "
        "VALUES ('planner', 'backup/gpt-y', 'error', 'boom')"
    )
    seeded.db.commit()
    rows = queries.llm_calls(seeded, limit=50)
    assert rows[0]["actor"] == "planner" and rows[0]["status"] == "error"
    assert rows[0]["error"] == "boom" and rows[0]["trace"] is None
    assert rows[1]["model"] == "default/gpt-x"
    assert rows[1]["prompt_tokens"] == 400 and rows[1]["completion_tokens"] == 80
    assert '"user"' in rows[1]["trace"]
    assert len(queries.llm_calls(seeded, limit=1)) == 1


def test_llm_stats_anatomy_and_growth(seeded):
    """The spend board: metering says how much, traces say what for. The
    anatomy bucket 'schemas' is the billed remainder no message explains -
    tool schemas ride in prompt_tokens but never in the trace."""
    trace = json.dumps(
        {
            "messages": [
                {"role": "system", "content": "S" * 100},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "t1",
                            "function": {"name": "http_request", "arguments": "{}"},
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "t1", "content": "R" * 400},
            ]
        }
    )
    seeded.db.execute(
        "INSERT INTO llm_call (actor, prompt_tokens, completion_tokens,"
        " cached_tokens, trace) VALUES ('worker#1', 500, 10, 300, ?)",
        (trace,),
    )
    seeded.db.execute(
        "INSERT INTO llm_call (actor, prompt_tokens, completion_tokens,"
        " cached_tokens, trace) VALUES ('worker#1', 900, 20, 700, ?)",
        (trace,),
    )
    seeded.db.execute(
        "INSERT INTO llm_call (actor, prompt_tokens, completion_tokens)"
        " VALUES ('planner', 300, 5)"
    )
    seeded.db.commit()
    st = queries.llm_stats(seeded)
    assert st["totals"]["calls"] == 3
    assert st["totals"]["cached_tokens"] == 1000
    assert st["totals"]["traced"] == 2
    # anatomy counts traced calls only, as serialized messages (what is
    # billed); schemas are measured from the roster the role is sent
    sys_msg = json.dumps({"role": "system", "content": "S" * 100})
    assert st["anatomy"]["system"] == 2 * len(sys_msg)
    assert st["anatomy"]["tool"] > 0
    assert st["anatomy"]["schemas"] == 2 * wire_chars("worker")
    # chars/token calibrated on the traced calls, not assumed
    assert st["chars_per_token"] > 0
    # the tool flood is named
    assert st["tools"][0]["name"] == "http_request"
    assert st["tools"][0]["calls"] == 2
    # growth tracks the first->last prompt of each actor-intent lane
    grow = {g["actor"]: g for g in st["growth"]}
    assert grow["worker#1"]["turns"] == 2
    assert grow["worker#1"]["first_prompt_tokens"] == 500
    assert grow["worker#1"]["last_prompt_tokens"] == 900
    # spend per actor, worst first
    assert st["actors"][0]["actor"] == "worker#1"
    # what it bought: the seeded fixture already holds facts and findings
    assert st["yield"]["findings_facts"] > 0
    # run filter works
    assert queries.llm_stats(seeded, run_id=999)["totals"]["calls"] == 0


# ------------------------------------------------------------------ clock


def test_localts_is_a_passthrough_now_that_the_store_stamps_local():
    """The store stamps local time, so a timestamp is already the wall clock;
    the display boundary must not shift it a second time (that double-shift is
    how a tour timeline reads an hour off)."""
    old = os.environ.get("TZ")
    os.environ["TZ"] = "Europe/Warsaw"
    time.tzset()
    try:
        assert queries._localts("2026-12-01 20:19:16") == "2026-12-01 20:19:16"
    finally:
        if old is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = old
        time.tzset()


def test_clocks_pass_through_what_is_not_a_stamp():
    assert queries._localts(None) is None
    assert queries._localts("") == ""
    assert queries._localts("not a stamp") == "not a stamp"


# ------------------------------------------------- the agents' brief shape


def test_brief_gists_rows_and_drops_the_dead_weight(seeded):
    """The brief rides every turn of every thread, so it is shaped for the
    model, not for the reader: agent-written text reads as a gist with the
    cut marked (node_read holds the whole), clocks are out (the model has
    none), todos are out (the planner wrote them). The human's window
    keeps every word."""
    long_id = seeded.add_node("intent", "open", {"summary": "x" * 400})
    ov = queries.overview(seeded, brief=True)
    row = {f["id"]: f for f in ov["frontier"]}[long_id]
    assert row["text"].startswith("x" * queries.BRIEF_TEXT)
    assert row["text"].endswith(f" …[truncated: node #{long_id}]")
    assert set(row) == {"id", "priority", "text"}
    assert set(ov["goals"][0]) == {"id", "state", "text"}
    assert "created_at" not in ov["last_facts"][0]
    assert "heartbeat_at" not in ov["running"][0]
    full = queries.overview(seeded)
    assert {f["id"]: f for f in full["frontier"]}[long_id]["text"] == "x" * 400
    assert full["goals"][0]["todos"] == ["map /api/orders"]


def test_brief_collapses_what_the_reader_already_holds(seeded):
    """A refresh resends what moved, not the world: goals and hints the
    opening brief already carried stand as ids, and only the rows that
    changed are worth the resend."""
    base = queries.overview(seeded, brief=True)
    gid = base["goals"][0]["id"]
    fresh = queries.overview(seeded, brief=True, baseline=base)
    assert fresh["goals"] == []
    assert fresh["as_briefed"]["goals"] == [gid]
    assert fresh["frontier"] == base["frontier"]  # live work is always fresh
    # a goal that moved is what a refresh owes
    seeded.db.execute("UPDATE node SET state='met' WHERE id=?", (gid,))
    seeded.db.commit()
    fresh = queries.overview(seeded, brief=True, baseline=base)
    assert [(g["id"], g["state"]) for g in fresh["goals"]] == [(gid, "met")]
    assert fresh["as_briefed"]["goals"] == []
    # and steering that arrived after the brief is steering the reader missed
    hid = seeded.add_node("hint", "active", {"text": "start at the search box"})
    fresh = queries.overview(seeded, brief=True, baseline=base)
    assert [h["id"] for h in fresh["hints"]] == [hid]
    assert fresh["as_briefed"]["hints"] == []


def test_brief_hypotheses_are_compact_and_omitted_when_empty(seeded):
    assert "open_hypotheses" not in queries.overview(seeded, brief=True)
    hid = seeded.add_node(
        "fact",
        "confirmed",
        {"subtype": "hypothesis", "status": "open", "summary": "basket ids guessable"},
    )
    ov = queries.overview(seeded, brief=True)
    assert ov["open_hypotheses"] == [{"id": hid, "text": "basket ids guessable"}]
    assert queries.overview(seeded)["open_hypotheses"][0]["status"] == "open"
