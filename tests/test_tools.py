"""Write tools: the gates live in the tool, not the prompt. Each test is a
rule of the discipline - if one of these flips, the workbench starts lying."""

import pytest

from buglight.graph import Store
from buglight.tools import (
    ROLE_TOOLS,
    ToolRefused,
    WriteContext,
    call,
    specs_for,
)


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def ctx(store, role="worker", actor=None, intent_id=None):
    actor = actor or {
        "planner": "planner",
        "worker": "worker#1",
        "operator": "human",
        "harness": "harness",
    }.get(role, role)
    return WriteContext(store=store, actor=actor, role=role, intent_id=intent_id)


# ---------------------------------------------------------------- roles


def test_worker_may_not_add_intents(store):
    with pytest.raises(ToolRefused, match="may not call"):
        call(ctx(store), "intent_add", {"summary": "sneaky work"})


def test_worker_may_not_close_goals_or_hint(store):
    with pytest.raises(ToolRefused, match="may not call"):
        call(ctx(store), "goal_close", {"goal_id": 1, "state": "met"})
    with pytest.raises(ToolRefused, match="may not call"):
        call(ctx(store), "hint_add", {"text": "psst"})
    with pytest.raises(ToolRefused, match="may not call"):
        call(ctx(store), "hint_close", {"hint_id": 1, "state": "consumed"})


def test_hint_close_is_final_and_never_deletes(store):
    op = ctx(store, role="operator")
    hid = call(op, "hint_add", {"text": "look at basket"})["id"]
    # the agent's roles may not close the human's hint - planner/worker are
    # stopped by the role gate, harness by the handler (same as goal_close)
    for role in ("planner", "worker"):
        with pytest.raises(ToolRefused, match="may not call"):
            call(
                ctx(store, role=role),
                "hint_close",
                {"hint_id": hid, "state": "consumed"},
            )
    with pytest.raises(ToolRefused, match="only the operator"):
        call(
            ctx(store, role="harness"),
            "hint_close",
            {"hint_id": hid, "state": "consumed"},
        )
    out = call(op, "hint_close", {"hint_id": hid, "state": "abandoned"})
    assert out == {"id": hid, "state": "abandoned"}
    # like goals: still there, just closed - nothing in this store is deleted
    row = store.db.execute(
        "SELECT state FROM node WHERE id=? AND kind='hint'", (hid,)
    ).fetchone()
    assert row["state"] == "abandoned"
    assert f"hint abandoned: #{hid}" in [
        r["summary"] for r in store.db.execute("SELECT summary FROM activity")
    ]
    # bad states and missing hints are clean refusals, not crashes
    with pytest.raises(ToolRefused, match="consumed or abandoned"):
        call(op, "hint_close", {"hint_id": hid, "state": "met"})
    with pytest.raises(ToolRefused, match="no hint #999"):
        call(op, "hint_close", {"hint_id": 999, "state": "consumed"})


def test_kill_and_scope_are_not_tools(store):
    for name in ("kill", "scope_edit", "run_stop", "project_delete"):
        with pytest.raises(ToolRefused, match="no such tool"):
            call(ctx(store, role="operator"), name, {})


def test_unknown_role_is_refused(store):
    with pytest.raises(ToolRefused, match="unknown role"):
        call(ctx(store, role="martian"), "activity_note", {"summary": "x"})


def test_specs_only_show_what_the_role_may_do():
    worker = {t["function"]["name"] for t in specs_for("worker")}
    planner = {t["function"]["name"] for t in specs_for("planner")}
    assert "intent_add" not in worker and "intent_add" in planner
    assert "finding_report" in worker
    # planner-only: intent generation (add + withdraw) and goal proving;
    # worker-only: delivering a checked retest verdict. Everything else shared.
    assert (
        worker - {"retest_verdict"}
        | {"intent_add", "intent_withdraw", "goal_add", "goal_prove"}
        == planner
    )


def test_hidden_keeps_a_door_out_of_sight_not_out_of_reach():
    """The roster and the permission are different things: what the model
    sees is the engine's to shrink per call; what the role may do is the
    discipline's and does not move."""
    worker = {t["function"]["name"] for t in specs_for("worker")}
    shut = {"oob_events", "mailbox_read", "retest_verdict", "intent_settle"}
    lean = {t["function"]["name"] for t in specs_for("worker", hidden=shut)}
    assert lean == worker - shut
    for name in shut:
        assert name in ROLE_TOOLS["worker"]  # permitted, merely hidden


# --------------------------------------------------------------- intents


def test_planner_adds_intent_with_todos_and_lineage(store):
    goal = call(
        ctx(store, "planner"),
        "goal_add",
        {"text": "IDOR on orders", "todos": ["enumerate"]},
    )["id"]
    out = call(
        ctx(store, "planner"),
        "intent_add",
        {
            "summary": "test id param",
            "priority": 3,
            "hypothesis": "ids are sequential",
            "todos": ["probe 1"],
            "goal_id": goal,
        },
    )
    row = store.db.execute("SELECT * FROM node WHERE id=?", (out["id"],)).fetchone()
    assert row["state"] == "open" and row["priority"] == 3
    edge = store.db.execute(
        "SELECT rel FROM edge WHERE src_id=? AND dst_id=?", (goal, out["id"])
    ).fetchone()
    assert edge["rel"] == "spawns"


def test_settle_done_needs_a_record_behind_the_claim(store):
    call(ctx(store, "planner"), "intent_add", {"summary": "probe x"})
    claim = store.claim_intent("worker#1")
    w = WriteContext(
        store=store,
        actor="worker#1",
        role="worker",
        intent_id=claim["id"],
        token=claim["token"],
    )
    with pytest.raises(ToolRefused, match="record behind the claim"):
        call(w, "intent_settle", {"state": "done"})
    # an honest negative is a record: done lands with coverage behind it
    call(
        w,
        "coverage_record",
        {
            "surface": "/api/x",
            "risk_area": "idor",
            "outcome": "no_issue_found",
            "evidence": "traffic 1-4",
        },
    )
    out = call(w, "intent_settle", {"state": "done"})
    assert out["state"] == "done"


def test_intent_add_refuses_a_stub_summary(store):
    # The planner's "placeholder" slip never enters the frontier.
    with pytest.raises(ToolRefused, match="real summary"):
        call(ctx(store, "planner"), "intent_add", {"summary": "placeholder"})
    with pytest.raises(ToolRefused, match="real summary"):
        call(ctx(store, "planner"), "intent_add", {"summary": "   "})


def test_planner_withdraws_its_own_mis_created_intent(store):
    iid = call(ctx(store, "planner"), "intent_add", {"summary": "probe z"})["id"]
    out = call(ctx(store, "planner"), "intent_withdraw", {"intent_id": iid})
    assert out["state"] == "deleted"
    # it drops out of the frontier: nothing left to claim
    assert store.claim_intent("worker#1") is None


def test_worker_may_not_withdraw_intents(store):
    iid = call(ctx(store, "planner"), "intent_add", {"summary": "probe w"})["id"]
    with pytest.raises(ToolRefused, match="may not call"):
        call(ctx(store), "intent_withdraw", {"intent_id": iid})


def test_withdraw_refuses_a_claimed_or_missing_intent(store):
    iid = call(ctx(store, "planner"), "intent_add", {"summary": "probe v"})["id"]
    store.claim_intent("worker#1")  # a worker now holds the lease
    with pytest.raises(ToolRefused, match="claimed by a worker"):
        call(ctx(store, "planner"), "intent_withdraw", {"intent_id": iid})
    with pytest.raises(ToolRefused, match="no intent #999"):
        call(ctx(store, "planner"), "intent_withdraw", {"intent_id": 999})


def test_settle_exhausted_needs_a_reason(store):
    call(ctx(store, "planner"), "intent_add", {"summary": "probe y"})
    claim = store.claim_intent("worker#1")
    w = WriteContext(
        store=store,
        actor="worker#1",
        role="worker",
        intent_id=claim["id"],
        token=claim["token"],
    )
    with pytest.raises(ToolRefused, match="needs a reason"):
        call(w, "intent_settle", {"state": "exhausted"})
    out = call(
        w,
        "intent_settle",
        {"state": "exhausted", "reason": "checked all ids, nothing there"},
    )
    assert out["state"] == "exhausted"


# ----------------------------------------------------------------- facts


def test_fact_record_fills_intent_from_context(store):
    i = call(ctx(store, "planner"), "intent_add", {"summary": "work"})["id"]
    out = call(
        ctx(store, "worker", intent_id=i),
        "fact_record",
        {"summary": "ids are sequential"},
    )
    edge = store.db.execute(
        "SELECT rel FROM edge WHERE src_id=? AND dst_id=?", (i, out["id"])
    ).fetchone()
    assert edge["rel"] == "yields"


def test_repeat_fact_is_refused(store):
    i = call(ctx(store, "planner"), "intent_add", {"summary": "work"})["id"]
    c = ctx(store, intent_id=i)
    call(c, "fact_record", {"summary": "ids are sequential"})
    with pytest.raises(ToolRefused, match="delta"):
        call(c, "fact_record", {"summary": "IDs are  sequential"})


# -------------------------------------------------------------- findings


def traffic(store) -> int:
    """A captured exchange for evidence to cite: proof must point at what
    exists, so the fixtures need a real row behind every ref."""
    cur = store.db.execute(
        "INSERT INTO traffic (method, url, host, status) "
        "VALUES ('GET','https://acme.test/api/orders/1','acme.test',200)"
    )
    store.db.commit()
    return int(cur.lastrowid)


def test_finding_without_evidence_is_refused(store):
    with pytest.raises(ToolRefused, match="evidence"):
        call(
            ctx(store),
            "finding_report",
            {"title": "IDOR", "class": "idor", "evidence": []},
        )


def test_finding_score_comes_from_the_vector(store):
    out = call(
        ctx(store),
        "finding_report",
        {
            "title": "IDOR on orders",
            "class": "idor",
            "evidence": [
                {"kind": "traffic", "ref": str(traffic(store)), "quote": "200 OK"}
            ],
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        },
    )
    row = store.db.execute("SELECT * FROM node WHERE id=?", (out["id"],)).fetchone()
    import json

    p = json.loads(row["payload"])
    assert p["severity"] == "high" and p["cvss_score"] > 7


def test_finding_evidence_ref_must_exist(store):
    with pytest.raises(ToolRefused, match="does not exist"):
        call(
            ctx(store),
            "finding_report",
            {
                "title": "IDOR on orders",
                "class": "idor",
                "evidence": [{"kind": "traffic", "ref": "12", "quote": "200 OK"}],
            },
        )


def test_duplicate_finding_points_to_update(store):
    ref = str(traffic(store))
    args = {
        "title": "IDOR on orders",
        "class": "idor",
        "evidence": [{"kind": "traffic", "ref": ref, "quote": "200 OK"}],
    }
    call(ctx(store), "finding_report", args)
    with pytest.raises(ToolRefused, match="finding_update"):
        call(ctx(store), "finding_report", args)
    # the escape hatch exists - and it is explicit
    call(ctx(store), "finding_report", {**args, "force_register": True})


def test_finding_update_extends_evidence_and_detail(store):
    fid = call(
        ctx(store),
        "finding_report",
        {
            "title": "IDOR on orders",
            "class": "idor",
            "evidence": [
                {"kind": "traffic", "ref": str(traffic(store)), "quote": "200 OK"}
            ],
            "detail": "one sample",
        },
    )["id"]
    out = call(
        ctx(store),
        "finding_update",
        {
            "finding_id": fid,
            "evidence": [
                {"kind": "traffic", "ref": str(traffic(store)), "quote": "200 OK"}
            ],
            "detail_add": "second sample confirms",
        },
    )
    assert out["evidence_added"] == 1
    import json

    row = store.db.execute("SELECT payload FROM node WHERE id=?", (fid,)).fetchone()
    p = json.loads(row["payload"])
    assert "second sample confirms" in p["detail"]
    n = store.db.execute(
        "SELECT COUNT(*) FROM evidence WHERE node_id=?", (fid,)
    ).fetchone()[0]
    assert n == 2


# -------------------------------------------------------------- coverage


def test_negative_needs_evidence_and_rulings_need_reasons(store):
    with pytest.raises(ToolRefused, match="evidence"):
        call(
            ctx(store),
            "coverage_record",
            {"surface": "/api", "risk_area": "sqli", "outcome": "no_issue_found"},
        )
    with pytest.raises(ToolRefused, match="reason"):
        call(
            ctx(store),
            "coverage_record",
            {"surface": "/api", "risk_area": "xss", "outcome": "ruled_out"},
        )
    out = call(
        ctx(store),
        "coverage_record",
        {
            "surface": "/api",
            "risk_area": "sqli",
            "outcome": "no_issue_found",
            "evidence": "traffic 20-28",
        },
    )
    assert out["id"] > 0


# ----------------------------------------------------------------- goals


def test_goal_prove_without_backing_is_refused(store):
    g = call(ctx(store, "planner"), "goal_add", {"text": "prove idor"})["id"]
    with pytest.raises(ToolRefused, match="backing"):
        call(ctx(store, "planner"), "goal_prove", {"goal_id": g, "proof": "trust me"})


def test_goal_prove_with_findings_sets_met_and_edges(store):
    g = call(ctx(store, "planner"), "goal_add", {"text": "prove idor"})["id"]
    fid = call(
        ctx(store),
        "finding_report",
        {
            "title": "IDOR on orders",
            "class": "idor",
            "evidence": [
                {"kind": "traffic", "ref": str(traffic(store)), "quote": "200 OK"}
            ],
        },
    )["id"]
    out = call(
        ctx(store, "planner"),
        "goal_prove",
        {"goal_id": g, "proof": "finding #1", "finding_ids": [fid]},
    )
    assert out["state"] == "met"
    edge = store.db.execute(
        "SELECT rel FROM edge WHERE src_id=? AND dst_id=?", (fid, g)
    ).fetchone()
    assert edge["rel"] == "proves"


def test_goal_prove_needs_confirmed_findings(store):
    g = call(ctx(store, "planner"), "goal_add", {"text": "x"})["id"]
    with pytest.raises(ToolRefused, match="confirmed"):
        call(
            ctx(store, "planner"),
            "goal_prove",
            {"goal_id": g, "proof": "p", "finding_ids": [999]},
        )


# ------------------------------------------------------------------ misc


def test_ask_operator_lands_in_activity(store):
    call(
        ctx(store),
        "ask_operator",
        {"question": "is staging in scope?", "context": "scope.toml is silent"},
    )
    row = store.db.execute(
        "SELECT kind, summary FROM activity ORDER BY id DESC"
    ).fetchone()
    assert row["kind"] == "ask"
    assert "staging" in row["summary"]


def test_activity_note_records_the_decision(store):
    call(
        ctx(store, "planner"),
        "activity_note",
        {"summary": "dropped sqli on /search", "detail": "parameterized"},
    )
    row = store.db.execute("SELECT actor, kind, summary FROM activity").fetchone()
    assert row["actor"] == "planner" and row["kind"] == "decision"


def test_every_role_has_a_toolset():
    assert set(ROLE_TOOLS) == {"planner", "worker", "harness", "operator"}
    assert ROLE_TOOLS["operator"] >= ROLE_TOOLS["worker"]
