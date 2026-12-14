"""The engine: planner/worker loop on scripted replies and a fake wire.

The LLM is fake; everything else is real - the store's lease and gates, the
egress capture, the write dispatch. What these tests pin down: the full
work cycle, the forced wrap-up (exploration closed, write-back open), the
lease fence, and that a crashing worker settles blocked instead of leaking
a claim."""

import copy
import itertools
import threading
import time

import httpx
import pytest

from buglight import untrusted
from buglight.egress import BODY_LIMIT, Egress
from buglight.engine import (
    COMPACT_ARGS,
    COMPACT_KEEP_TURNS,
    FOLD_AT,
    RESULT_LIMIT,
    Engine,
    EngineConfig,
    _assistant_msg,
    _cluster_probe,
    _compact_history,
    _compact_line,
    _need_int,
    _tool_msg,
)
from buglight.llm import LLMError, Reply, ToolCall, Usage
from buglight.project import init_project
from buglight.scope import Rule
from buglight.tool_filter import ToolFilter
from buglight.tools import ToolRefused, WriteContext


class FakeLLM:
    """Scripted replies, split per role. Empty script = silence (no tools)."""

    def __init__(self, planner=(), worker=()):
        self.scripts = {"planner": list(planner), "worker": list(worker)}
        self.lock = threading.Lock()
        self.closed = False
        self.seen: list = []  # what the model was shown, per call (snapshots)

    def chat(self, messages, tools=None, **kw):
        role = (
            "planner"
            if messages[0]["content"].startswith("You are the planner")
            else "worker"
        )
        self.seen.append(copy.deepcopy(messages))
        with self.lock:
            script = self.scripts[role]
            reply = script.pop(0) if script else Reply(content=None)
        return reply

    def close(self):
        self.closed = True


_call_ids = itertools.count(1)


def turn(*calls, content=None):
    return Reply(
        content=content,
        tool_calls=[
            ToolCall(id=f"c{next(_call_ids)}", name=n, arguments=a) for n, a in calls
        ],
        usage=Usage(prompt_tokens=100, completion_tokens=10),
    )


def wire(status=200, body=b'{"ok":true}', headers=None):
    def handler(request):
        return httpx.Response(status, content=body, headers=headers or {})

    return handler


@pytest.fixture()
def project(tmp_path):
    return init_project("demo", tmp_path / "ws")


def make_engine(project, llm, handler=wire(), result_filter=None, rules=None, **cfg):
    store = project.store()
    egress = Egress(
        store,
        rules or [Rule("domain", "acme.test")],
        transport=httpx.MockTransport(handler),
        blob_dir=project.blobs_path,
    )
    engine = Engine(
        project,
        EngineConfig(planner_interval=0.05, sweeper_interval=0.05, **cfg),
        planner_llm=llm,
        worker_llm=llm,
        egress=egress,
        result_filter=result_filter,
    )
    return engine


def test_planner_and_worker_calls_hit_their_own_models(project):
    """Each role runs on its own client: a planner call goes to planner_llm, a
    worker call to worker_llm. The routing is by actor, not by prompt-sniffing."""

    class Recorder:
        def __init__(self, tag):
            self.tag, self.calls = tag, 0

        def chat(self, messages, tools=None, **kw):
            self.calls += 1
            return Reply(content=self.tag, usage=Usage(1, 1), via=self.tag)

        def close(self):
            pass

    planner, worker = Recorder("P"), Recorder("W")
    engine = Engine(project, EngineConfig(), planner_llm=planner, worker_llm=worker)
    msg = [{"role": "user", "content": "x"}]
    engine._chat(actor="planner", intent_id=None, messages=msg)
    engine._chat(actor="worker#1", intent_id=None, messages=msg)
    engine._chat(actor="worker#2", intent_id=None, messages=msg)
    assert (planner.calls, worker.calls) == (1, 2)


def seed_intent(project, summary="probe the id param"):
    with project.store() as s:
        return s.add_node("intent", "open", {"summary": summary})


def settle_state(project, nid):
    with project.store() as s:
        return s.db.execute("SELECT state FROM node WHERE id=?", (nid,)).fetchone()[
            "state"
        ]


# ------------------------------------------------------------- full cycle


def test_worker_full_cycle(project):
    llm = FakeLLM(
        worker=[
            turn(
                (
                    "http_request",
                    {"method": "GET", "url": "https://acme.test/api/Orders/1024"},
                )
            ),
            turn(
                (
                    "fact_record",
                    {
                        "summary": "order ids are sequential",
                        "confidence": "observed",
                        "source": "target_response",
                    },
                ),
                (
                    "finding_report",
                    {
                        "title": "IDOR on /api/Orders",
                        "class": "idor",
                        "evidence": [
                            {
                                "kind": "traffic",
                                "ref": "1",
                                "quote": '200 OK {"orderId":1024}',
                            }
                        ],
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                    },
                ),
            ),
            turn(
                (
                    "coverage_record",
                    {
                        "surface": "/api/Orders",
                        "risk_area": "sqli",
                        "outcome": "no_issue_found",
                        "evidence": "traffic 2-9, 8 payloads",
                    },
                ),
                ("intent_settle", {"state": "done"}),
            ),
        ]
    )
    engine = make_engine(project, llm)
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()

    assert settle_state(project, nid) == "done"
    with project.store() as s:
        assert s.db.execute("SELECT COUNT(*) FROM traffic").fetchone()[0] == 1
        assert (
            s.db.execute("SELECT COUNT(*) FROM node WHERE kind='fact'").fetchone()[0]
            == 1
        )
        f = s.db.execute("SELECT * FROM finding").fetchone()
        assert f["title"] == "IDOR on /api/Orders" and f["severity"] == "high"
        cov = s.db.execute("SELECT COUNT(*) FROM coverage").fetchone()[0]
        assert cov == 1
        # the traffic landed tied to the intent
        t = s.db.execute("SELECT intent_id FROM traffic").fetchone()
        assert t["intent_id"] == nid


# --------------------------------------------------------------- wrap-up


def test_wrap_up_closes_exploration_not_writeback(project):
    llm = FakeLLM(
        worker=[
            turn(
                (
                    "http_request",
                    {"method": "GET", "url": "https://acme.test/api/Orders/1024"},
                )
            ),
            # turn 2 arrives with the wrap-up notice: probing must be refused,
            # write-back must still land
            turn(
                (
                    "http_request",
                    {"method": "GET", "url": "https://acme.test/api/Orders/1025"},
                ),
                (
                    "finding_report",
                    {
                        "title": "IDOR on /api/Orders",
                        "class": "idor",
                        "evidence": [
                            {"kind": "traffic", "ref": "1", "quote": "200 OK"}
                        ],
                    },
                ),
                ("intent_settle", {"state": "done"}),
            ),
        ]
    )
    engine = make_engine(project, llm, budget_turns_per_intent=3)
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()

    assert settle_state(project, nid) == "done"
    with project.store() as s:
        # only the first request reached the wire
        assert s.db.execute("SELECT COUNT(*) FROM traffic").fetchone()[0] == 1
        # but the finding still landed
        assert s.db.execute("SELECT COUNT(*) FROM finding").fetchone()[0] == 1


def test_write_back_drain_is_bounded(project):
    """A wrapped intent lands what it holds - but for a bounded number of
    turns. Writing records one call at a time, each carrying the whole
    history, metered a wrapped intent past the tour cap (seen: 100k)."""
    llm = FakeLLM(
        worker=[
            turn(("fact_record", {"summary": f"observation {i}"})) for i in range(6)
        ]
    )
    engine = make_engine(project, llm, budget_tokens=0, budget_drain_turns=3)
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()

    assert len(llm.seen) == 3  # the drain stops at the limit
    assert settle_state(project, nid) == "done"  # what it held landed
    with project.store() as s:
        assert (
            s.db.execute("SELECT COUNT(*) FROM node WHERE kind='fact'").fetchone()[0]
            == 3
        )


# ------------------------------------------------------------ lease fence


# ----------------------------------------------------- context compaction


def test_old_tool_calls_fold_to_stubs_and_pointers():
    messages = [{"role": "system", "content": "sys"}]
    refs = {}
    for i in range(5):
        reply = turn(("http_request", {"method": "GET", "url": "https://acme.test/x"}))
        messages.append(_assistant_msg(reply))
        tc = reply.tool_calls[0]
        result = {"traffic_id": i + 1, "status": 200, "body": "b" * 500}
        refs[tc.id] = _compact_line("http_request", result)
        messages.append(_tool_msg(tc.id, result, "http_request"))
    # under the fold bar not one byte is rewritten - the history stays
    # append-only, which is what the provider's prefix cache is keyed on
    before = copy.deepcopy(messages)
    assert not _compact_history(messages, refs, fold_at=10**9)
    assert messages == before
    # over the bar: one fold, every stale call and result at once
    assert _compact_history(messages, refs, fold_at=0)
    calls = [m["tool_calls"][0] for m in messages if m["role"] == "assistant"]
    for tc in calls[:2]:
        # the payload goes, the call stands: id and name survive the fold
        assert tc["function"]["name"] == "http_request" and tc["id"]
        assert tc["function"]["arguments"] == COMPACT_ARGS
    for tc in calls[2:]:
        assert "acme.test" in tc["function"]["arguments"]  # recent stay verbatim
    tools = [m for m in messages if m["role"] == "tool"]
    for i, m in enumerate(tools[:2], start=1):
        # the pointer is framed like every target-derived block
        pointer = f"traffic #{i} - traffic_get(id, offset) reads it back]"
        assert f"[compact: http_request → {pointer}" in m["content"]
        assert untrusted.is_wrapped(m["content"])
    for i, m in enumerate(tools[2:], start=3):
        assert f'"traffic_id": {i}' in m["content"]  # recent stay verbatim
    before = copy.deepcopy(messages)
    assert not _compact_history(messages, refs, fold_at=0)  # idempotent
    assert messages == before


def test_history_is_append_only_between_folds():
    """The prefix freeze: a provider's prefix cache serves a request only up
    to the first byte that changed since the last call, so between folds the
    history must grow by append only. A fold rewrites the stale block once -
    and its pointers are frozen: their bytes are never minted twice."""
    messages = [{"role": "system", "content": "sys"}]
    refs = {}

    def add_turn(i: int, size: int) -> None:
        reply = turn(
            ("http_request", {"method": "GET", "url": f"https://acme.test/{i}"})
        )
        messages.append(_assistant_msg(reply))
        tc = reply.tool_calls[0]
        result = {"traffic_id": i, "status": 200, "body": "b" * size}
        refs[tc.id] = _compact_line("http_request", result)
        messages.append(_tool_msg(tc.id, result, "http_request"))

    def changed_since(snapshot: list[dict]) -> list[int]:
        return [
            i
            for i, (a, b) in enumerate(zip(snapshot, messages, strict=False))
            if a != b
        ]

    def turn_idx(k: int) -> list[int]:
        # the message list is [system, (assistant, tool) per turn]
        return [2 * k - 1, 2 * k]

    # below the bar: three turns of history, not one byte rewritten
    for i in (1, 2, 3):
        snapshot = copy.deepcopy(messages)
        add_turn(i, 300)
        assert not _compact_history(messages, refs, fold_at=10**9)
        assert changed_since(snapshot) == []

    # the fold: exactly the stale block changes - payloads stubbed,
    # results pointed, nothing else touched
    snapshot = copy.deepcopy(messages)
    add_turn(4, 300)
    add_turn(5, 300)
    assert _compact_history(messages, refs, fold_at=0)
    assert changed_since(snapshot) == turn_idx(1) + turn_idx(2)
    assert (
        messages[turn_idx(1)[0]]["tool_calls"][0]["function"]["arguments"]
        == COMPACT_ARGS
    )
    assert "acme.test/5" in str(messages[turn_idx(5)[0]]["tool_calls"])

    # the fold is frozen: re-running it rewrites not one byte
    frozen = copy.deepcopy(messages)
    assert not _compact_history(messages, refs, fold_at=0)
    assert messages == frozen

    # the next fold reaches only the newly stale block; the old pointers
    # keep their bytes (the nonce is minted once, at the fold)
    snapshot = copy.deepcopy(messages)
    add_turn(6, 300)
    assert _compact_history(messages, refs, fold_at=0)
    assert changed_since(snapshot) == turn_idx(3)

    # and append-only resumes immediately after a fold
    snapshot = copy.deepcopy(messages)
    add_turn(7, 300)
    assert not _compact_history(messages, refs, fold_at=10**9)
    assert changed_since(snapshot) == []


def test_tool_results_trim_but_keep_the_pointer():
    result = {"traffic_id": 8, "status": 200, "body": "x" * 50_000}
    msg = _tool_msg("c1", result, "http_request")
    # +160: the frame's two fences and nonce around the trimmed payload
    assert len(msg["content"]) <= RESULT_LIMIT + 160
    # the pointer to the full record survives the framing; the frame closes
    assert (
        "…[truncated: traffic #8 - traffic_get(id, offset) reads it back]"
        in msg["content"]
    )
    assert untrusted.is_wrapped(msg["content"])


def test_long_tour_stays_flat_and_rereads_through_the_store(project):
    """Seven probes and a reread: by the end, old results have compacted to
    pointers, the full exchange is still reachable through traffic_get, and
    each turn pays for the work at hand - not for everything ever seen."""
    body = b'{"blob": "' + b"x" * 8000 + b'"}'
    llm = FakeLLM(
        worker=[
            turn(("http_request", {"method": "GET", "url": f"https://acme.test/p/{i}"}))
            for i in range(7)
        ]
        + [
            turn(("traffic_get", {"id": 1})),
            turn(("fact_record", {"summary": "swept /p", "confidence": "observed"})),
            turn(("intent_settle", {"state": "done"})),
        ]
    )
    engine = make_engine(
        project, llm, handler=wire(body=body), budget_turns_per_intent=12
    )
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()
    assert settle_state(project, nid) == "done"

    last = llm.seen[-1]
    tools = [m for m in last if m["role"] == "tool"]
    old, recent = tools[:-COMPACT_KEEP_TURNS], tools[-COMPACT_KEEP_TURNS:]
    # the fold turns old bulk into pointers once it crosses the bar; the
    # newest exchanges stay verbatim for the model to quote
    assert old and sum("[compact: " in m["content"][:200] for m in old) >= 3
    assert all("[compact: " not in m["content"][:200] for m in recent)
    assert any("traffic #1" in m["content"] for m in old)  # pointers carry the where
    assert any('"resp_body"' in m["content"] for m in recent)  # reread landed
    # flat payload: bounded by the fold bar + keep window + one exchange -
    # not growing with every exchange the worker has ever seen
    sizes = [sum(len(m["content"] or "") for m in msgs) for msgs in llm.seen]
    assert max(sizes) < FOLD_AT + COMPACT_KEEP_TURNS * RESULT_LIMIT + 8_000


def test_traffic_get_rereads_the_response_not_the_request(project):
    """The request a reread used to carry was the model's own - the
    arguments are still in the assistant message above - so the reread is
    the response plus the label of what it answers. The full request stays
    in traffic: the operator's eye and quote verification read it from
    the store, never off the wire."""

    engine = make_engine(project, FakeLLM(), handler=wire())
    cap = engine.egress.send(
        "POST", "https://acme.test/x", body='{"probe": 1}', actor="worker#1"
    )
    out = engine._traffic_get(cap.traffic_id)
    assert out["resp_body"] == '{"ok":true}'
    assert out["method"] == "POST" and out["url"] == "https://acme.test/x"
    assert "req_body" not in out and "req_headers" not in out
    # the request is still in the store, for the eye and the verifier
    row = engine.store.db.execute(
        "SELECT req_body_sha FROM traffic WHERE id=?", (cap.traffic_id,)
    ).fetchone()
    assert row["req_body_sha"]


def test_a_big_body_arrives_whole(project):
    """No dumb size cut at birth: the body rides whole and the optional
    local filter is the only cut - it needs everything to keep what
    matters. traffic_get holds the windows for the rest."""
    engine = make_engine(project, FakeLLM(), handler=wire(body=b"x" * 20_000))
    ctx = WriteContext(store=engine.store, actor="worker#1", role="worker")
    out = engine._run_tool(
        ctx,
        ToolCall(
            id="c1",
            name="http_request",
            arguments={"method": "GET", "url": "https://acme.test/big"},
        ),
        wrapping=False,
    )
    assert out["body"] == "x" * 20_000  # whole, at birth
    assert "truncated" not in out and "body_more" not in out


def test_a_small_body_rides_whole_with_no_pointer(project):
    """Small bodies are data - they ride whole and no pointer appears."""
    engine = make_engine(project, FakeLLM(), handler=wire(body=b'{"ok": true}'))
    ctx = WriteContext(store=engine.store, actor="worker#1", role="worker")
    out = engine._run_tool(
        ctx,
        ToolCall(
            id="c1",
            name="http_request",
            arguments={"method": "GET", "url": "https://acme.test/x"},
        ),
        wrapping=False,
    )
    assert out["body"] == '{"ok": true}'
    assert "truncated" not in out and "body_more" not in out


def test_traffic_get_reads_a_body_back_in_windows(project):
    """Windows plus the head keep every byte reachable without ever
    minting the whole body on the wire: the tail is on demand."""
    engine = make_engine(project, FakeLLM(), handler=wire(body=b"x" * 20_000))
    cap = engine.egress.send("GET", "https://acme.test/big", actor="worker#1")
    first = engine._traffic_get(cap.traffic_id)
    assert first["resp_body"] == "x" * BODY_LIMIT
    assert first["window"] == f"0..{BODY_LIMIT} of 20000"
    assert f"offset {BODY_LIMIT}" in first["more"]
    mid = engine._traffic_get(cap.traffic_id, offset=BODY_LIMIT)
    assert mid["window"] == f"{BODY_LIMIT}..{2 * BODY_LIMIT} of 20000"
    last = engine._traffic_get(cap.traffic_id, offset=2 * BODY_LIMIT)
    assert last["resp_body"] == "x" * (20_000 - 2 * BODY_LIMIT)
    assert "more" not in last  # the tail is the end of the body


# -------------------------------------------------------- settle discipline


def test_silence_gets_wrap_up_chance_then_honest_settle(project):
    """A worker that stops talking mid-intent must not vanish: the engine
    offers the wrap-up, then settles the claim honestly - exhausted when
    nothing was recorded, never a hollow done."""

    class QuietLLM(FakeLLM):
        def __init__(self):
            super().__init__()
            self.seen: list = []

        def chat(self, messages, tools=None, **kw):
            self.seen.append(copy.deepcopy(messages))
            return super().chat(messages, tools=tools, **kw)

    llm = QuietLLM()  # silence from the first turn
    engine = make_engine(project, llm)
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()

    assert settle_state(project, nid) == "exhausted"
    with project.store() as s:
        row = s.db.execute(
            "SELECT blocked_reason FROM node WHERE id=?", (nid,)
        ).fetchone()
        assert "without recording" in row["blocked_reason"]
    # the wrap-up was offered before the engine closed the claim
    assert any("WRAP UP NOW" in (m["content"] or "") for msgs in llm.seen for m in msgs)


def test_settle_after_lease_lost_is_refused(project):
    llm = FakeLLM(
        worker=[
            turn(("intent_settle", {"state": "done"})),
        ]
    )
    engine = make_engine(project, llm)
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    # the sweeper reclaims the claim mid-flight
    engine.store.db.execute(
        "UPDATE node SET state='open', unclaim_token=NULL WHERE id=?", (nid,)
    )
    engine.store.db.commit()
    engine._work("worker#1", claim)
    engine.stop()
    # the stale worker could not settle what was no longer its own
    assert settle_state(project, nid) == "open"


def test_crashing_worker_settles_blocked(project):
    class BoomLLM(FakeLLM):
        def chat(self, messages, tools=None, **kw):
            raise RuntimeError("endpoint on fire")

    engine = make_engine(project, BoomLLM())
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()
    assert settle_state(project, nid) == "blocked"
    with project.store() as s:
        row = s.db.execute(
            "SELECT blocked_reason FROM node WHERE id=?", (nid,)
        ).fetchone()
        assert "on fire" in row["blocked_reason"]


# --------------------------------------------------------------- planner


def test_planner_emits_small_batches(project):
    llm = FakeLLM(
        planner=[
            turn(
                (
                    "intent_add",
                    {
                        "summary": "test authorization on /api/Orders",
                        "todos": ["user A vs user B"],
                        "priority": 3,
                    },
                ),
                ("intent_add", {"summary": "map /api/Products/search params"}),
            ),
            turn(),  # and then nothing more: silence is a valid plan
        ]
    )
    engine = make_engine(project, llm)
    engine._planner_once()
    engine.stop()
    with project.store() as s:
        open_intents = s.db.execute(
            "SELECT COUNT(*) FROM node WHERE kind='intent' AND state='open'"
        ).fetchone()[0]
        assert open_intents == 2


def test_planner_silence_adds_nothing(project):
    engine = make_engine(project, FakeLLM(planner=[turn()]))
    engine._planner_once()
    engine.stop()
    with project.store() as s:
        assert s.db.execute("SELECT COUNT(*) FROM node").fetchone()[0] == 0


def test_opening_is_compact_and_clockless(project):
    """The opening rides every turn of the intent, so it pays twice: compact
    JSON (no indentation bytes) and no clock fields - the model has no clock
    to weigh timestamps, they are pure resend cost."""
    engine = make_engine(project, FakeLLM())
    _system, opening = engine._worker_opening({"id": 1, "payload": {"summary": "s"}})
    text = opening["content"]
    assert "\n " not in text  # compact separators: no indentation bytes
    for stamp in ("created_at", "updated_at", "heartbeat_at"):
        assert stamp not in text
    assert '"intent"' in text and '"situation"' in text  # the shape stands


def test_opening_announces_the_sandbox_when_configured(project):
    """A configured [sandbox] is announced in the opening next to scope and
    budget, so the worker learns the offline lane exists without hunting the
    roster. The sandbox_exec schema carries the contract; this is the signal."""
    project.config_path.write_text('[sandbox]\ncontainer = "sbx"\n')
    engine = make_engine(project, FakeLLM())
    _system, opening = engine._worker_opening({"id": 1, "payload": {"summary": "s"}})
    assert '"sandbox"' in opening["content"]
    assert "sandbox_exec" in opening["content"]


def test_opening_omits_the_sandbox_when_unconfigured(project):
    """No [sandbox], no mention - the lane is opt-in and a project without one
    pays nothing for it on the wire."""
    engine = make_engine(project, FakeLLM())
    _system, opening = engine._worker_opening({"id": 1, "payload": {"summary": "s"}})
    assert '"sandbox"' not in opening["content"]


def test_the_exchange_is_kept_by_default(project):
    """llm trace is on by default: a metering-only run cannot be audited
    after the fact - the trace is the readable face of what the model was
    shown and did."""
    llm = FakeLLM(worker=[turn(("intent_settle", {"state": "done"}))])
    engine = make_engine(project, llm)
    engine._chat(
        actor="worker#1",
        intent_id=None,
        messages=[
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "the opening"},
        ],
    )
    with project.store() as s:
        row = s.db.execute("SELECT trace FROM llm_call").fetchone()
    assert row["trace"] and '"messages"' in row["trace"]
    assert "the opening" in row["trace"]


# ------------------------------------------------------------ budget tour


def test_budget_counts_cached_input_at_the_cache_rate(project):
    """The meter counts what a call costs, not what it mentions: cached
    input rides the provider's prefix cache at a fraction of the price, and
    a raw counter would cut a tour short over tokens nobody paid full price
    for."""
    llm = FakeLLM()
    engine = make_engine(project, llm, budget_tokens=50)
    engine._spend(Usage(prompt_tokens=100, completion_tokens=0, cached_tokens=90))
    # 10 full-price plus 90 at the cache rate: 19 billed against 50
    assert engine._spent.billed == pytest.approx(19)
    assert engine._budget_left()
    engine._spend(Usage(prompt_tokens=100, completion_tokens=0, cached_tokens=0))
    assert not engine._budget_left()


def test_budget_exhaustion_stops_claims(project):
    llm = FakeLLM(
        worker=[
            turn(("intent_settle", {"state": "done"})),
        ]
    )
    engine = make_engine(project, llm, budget_tokens=50)
    nid = seed_intent(project)
    engine._spend(Usage(prompt_tokens=60, completion_tokens=0))  # tour blown
    t = threading.Thread(target=engine._worker_loop, args=(1,), daemon=True)
    t.start()
    time.sleep(0.4)
    engine.stop()
    t.join(timeout=5)
    # the worker idled instead of claiming: the budget was already spent
    assert settle_state(project, nid) == "open"


def test_tour_closes_itself_when_the_wrap_up_is_over(project):
    # budget spent and nothing held: the run ends 'done' with no human hand
    llm = FakeLLM()
    engine = make_engine(project, llm, budget_tokens=50)
    engine._spend(Usage(prompt_tokens=60, completion_tokens=0))  # tour blown
    engine.start()
    deadline = time.time() + 15
    while time.time() < deadline and not engine.finished:
        time.sleep(0.05)
    assert engine.finished
    with project.store() as s:
        run = s.db.execute("SELECT * FROM run").fetchone()
        assert run["state"] == "done" and run["ended_at"] is not None
    # a human stopping the finished tour a minute later changes nothing
    engine.stop("stopped")
    with project.store() as s:
        run = s.db.execute("SELECT * FROM run").fetchone()
        assert run["state"] == "done"


def test_budget_spent_buys_write_back_not_more_probing(project):
    """Past the tour cap a held claim is wrapped up, not fed: probes refuse,
    write-back stays open, and the claim settles on the records it made. The
    budget is never eaten past by exploration still in flight."""
    llm = FakeLLM(
        worker=[
            turn(("http_request", {"method": "GET", "url": "https://acme.test/a"})),
            turn(("http_request", {"method": "GET", "url": "https://acme.test/b"})),
            turn(
                ("http_request", {"method": "GET", "url": "https://acme.test/c"}),
                (
                    "fact_record",
                    {"summary": "surface mapped", "confidence": "observed"},
                ),
            ),
            turn(("intent_settle", {"state": "done"})),
        ]
    )
    # each fake chat costs 110 tokens: the 150-token tour cap is crossed
    # after the second chat, so the third probe arrives to a wrapped claim
    engine = make_engine(project, llm, handler=wire(), budget_tokens=150)
    nid = seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()
    assert settle_state(project, nid) == "done"

    # the budget forced the wrap-up before the third probe - and told the
    # model why: this is the final write-back, not a low turn budget
    assert any("TOUR BUDGET IS SPENT" in (m["content"] or "") for m in llm.seen[2])
    # the probe came back refused; the write-back in the same batch landed
    after = [m["content"] for m in llm.seen[3] if m["role"] == "tool"]
    assert any("wrap-up: exploration is closed" in c for c in after)
    assert any("surface mapped" in c or '"id"' in c for c in after)


# ------------------------------------------------------------- thread smoke


def test_engine_threads_do_a_tour(project):
    llm = FakeLLM(
        planner=[turn(("intent_add", {"summary": "probe the id param"})), turn()],
        worker=[
            turn(
                ("fact_record", {"summary": "ids are sequential"}),
                ("intent_settle", {"state": "done"}),
            ),
            turn(("intent_settle", {"state": "done"})),
            turn(),
        ],
    )
    engine = make_engine(project, llm)
    engine.start()
    deadline = time.time() + 15
    while time.time() < deadline:
        with project.store() as s:
            running = s.db.execute(
                "SELECT COUNT(*) FROM node WHERE kind='intent' "
                "AND state IN ('open','running')"
            ).fetchone()[0]
            facts = s.db.execute(
                "SELECT COUNT(*) FROM node WHERE kind='fact'"
            ).fetchone()[0]
        if running == 0 and facts >= 1:
            break
        time.sleep(0.1)
    engine.stop()
    with project.store() as s:
        assert (
            s.db.execute("SELECT COUNT(*) FROM node WHERE kind='fact'").fetchone()[0]
            >= 1
        )
        assert (
            s.db.execute(
                "SELECT COUNT(*) FROM node WHERE kind='intent' AND state='done'"
            ).fetchone()[0]
            >= 1
        )
        run = s.db.execute("SELECT * FROM run").fetchone()
        assert run["state"] == "done" and run["spent_tokens"] > 0


# ------------------------------------------------------- the brief refresh


def test_graph_brief_reflects_only_what_changed_since_the_opening(project):
    """The worker holds its opening brief, so a refresh is not the world
    again: standing goals and hints stand as as_briefed ids, and what
    moved mid-intent is what rides back."""
    engine = make_engine(project, FakeLLM())
    nid = seed_intent(project, summary="probe the id param")
    engine.store.add_node("goal", "open", {"text": "break the auth"})
    claim = engine.store.claim_intent("worker#1")
    ctx = WriteContext(store=engine.store, actor="worker#1", intent_id=nid)
    engine._worker_opening(claim, ctx)
    gid = ctx.opening["goals"][0]["id"]

    brief = engine._run_tool(
        ctx, ToolCall(id="g1", name="graph_brief", arguments={}), wrapping=False
    )
    assert brief["goals"] == []
    assert brief["as_briefed"]["goals"] == [gid]

    engine.store.db.execute("UPDATE node SET state='met' WHERE id=?", (gid,))
    engine.store.db.commit()
    brief = engine._run_tool(
        ctx, ToolCall(id="g2", name="graph_brief", arguments={}), wrapping=False
    )
    assert [(g["id"], g["state"]) for g in brief["goals"]] == [(gid, "met")]
    engine.stop()


# ---------------------------------------------------------- roster economy


def test_the_roster_never_changes_within_a_conversation(project):
    """The tools array rides the provider's prefix cache: a roster that
    changes inside a conversation re-prices the whole history at full
    input rate. What a conversation starts with, it keeps - including the
    settle tool the worker prompt promises from turn one."""

    class ToolSpy(FakeLLM):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.rosters = []

        def chat(self, messages, tools=None, **kw):
            self.rosters.append({t["function"]["name"] for t in (tools or [])})
            return super().chat(messages, tools=tools, **kw)

    llm = ToolSpy(worker=[turn(("fact_record", {"summary": "an observation"}))])
    engine = make_engine(project, llm)
    seed_intent(project)
    claim = engine.store.claim_intent("worker#1")
    engine._work("worker#1", claim)
    engine.stop()

    assert llm.rosters and all(r == llm.rosters[0] for r in llm.rosters)
    assert "intent_settle" in llm.rosters[0]
    assert "oob_events" in llm.rosters[0] and "mailbox_read" in llm.rosters[0]
    assert "retest_verdict" not in llm.rosters[0]  # the one tour-stable door


def test_the_retest_door_opens_on_the_store_record(project):
    """The one gated door is the one that stays shut for a whole tour: a
    verdict is meaningless until a retest is underway, and the store - not
    hope - says one is."""
    engine = make_engine(project, FakeLLM())
    assert engine._shut_doors() == {"retest_verdict"}
    fid = engine.store.add_node("finding", "confirmed", {"title": "x"})
    engine.store.db.execute(
        "INSERT INTO retest (finding_id, state, snapshot) VALUES (?, 'running', '{}')",
        (fid,),
    )
    engine.store.db.commit()
    assert engine._shut_doors() == set()


# ------------------------------------------------- the optional result filter


class FilterLLM:
    """The local filter model's one canned answer."""

    def __init__(self, content):
        self.content = content

    def chat(self, messages, **kw):
        return Reply(content=self.content)

    def close(self):
        pass


def probe(engine, name, args):
    ctx = WriteContext(store=engine.store, actor="worker#1", log=False)
    return engine._run_probe_tool(
        ctx, ToolCall(id="c1", name=name, arguments=args), False
    )


FILTER_BODY = (
    "<nav>" + "menu " * 700 + "</nav>SECRET-TOKEN: deadbeef<footer>" + "x " * 700
).encode()


def test_result_filter_cuts_at_birth_and_the_address_stays(project):
    filt = ToolFilter(FilterLLM('{"keep": ["SECRET-TOKEN: deadbeef"]}'), min_chars=10)
    engine = make_engine(
        project, FakeLLM(), handler=wire(200, FILTER_BODY), result_filter=filt
    )
    out = probe(
        engine, "http_request", {"method": "GET", "url": "https://acme.test/api"}
    )
    assert out["filtered"] is True
    assert "SECRET-TOKEN: deadbeef" in out["body"]  # what matters, verbatim
    assert "menu" not in out["body"]  # the chrome is gone
    assert out["body_chars"] == len(FILTER_BODY)  # the full length is stated
    assert "traffic_get" in out["body_more"]  # and where the whole thing lives


def test_the_address_door_is_never_filtered(project):
    """traffic_get returns the body whole, filter or not: an address that
    leads to another substitute is the reread loop already paid for."""
    filt = ToolFilter(FilterLLM('{"keep": ["SECRET-TOKEN: deadbeef"]}'), min_chars=10)
    engine = make_engine(
        project, FakeLLM(), handler=wire(200, FILTER_BODY), result_filter=filt
    )
    out = probe(
        engine, "http_request", {"method": "GET", "url": "https://acme.test/api"}
    )
    assert out["filtered"] is True
    back = probe(engine, "traffic_get", {"id": out["traffic_id"]})
    assert back["resp_body"] == FILTER_BODY.decode()  # whole - the truth


def test_without_the_filter_the_result_is_unchanged(project):
    """The regression pin: no [tool_filter] in config, no difference - the
    body rides whole with no cut markers and no new fields."""
    engine = make_engine(project, FakeLLM(), handler=wire(200, FILTER_BODY))
    out = probe(
        engine, "http_request", {"method": "GET", "url": "https://acme.test/api"}
    )
    assert "filtered" not in out
    assert out["body"] == FILTER_BODY.decode()
    assert "body_more" not in out


# ------------------------------------------------- dns_resolve + soft-wall


def test_dns_resolve_batches_and_refuses_out_of_scope(project, monkeypatch):
    """One call maps a candidate list to addresses or null, and an
    out-of-scope name is refused before any lookup - scope is consent even
    for a resolution."""
    looked_up: list[str] = []

    def fake_getaddrinfo(host, *a, **k):
        looked_up.append(host)
        if host == "live.acme.test":
            return [(2, 1, 6, "", ("203.0.113.9", 0))]
        raise OSError("Name or service not known")

    monkeypatch.setattr("buglight.engine.socket.getaddrinfo", fake_getaddrinfo)
    engine = make_engine(project, FakeLLM(), rules=[Rule("wildcard", "*.acme.test")])
    out = engine._dns_resolve(
        ["live.acme.test", "dead.acme.test", "evil.test", "LIVE.acme.test."]
    )
    assert out["resolved"]["live.acme.test"] == ["203.0.113.9"]
    assert out["resolved"]["dead.acme.test"] is None
    assert "evil.test" in out["refused"]  # out of scope: never resolved
    assert "evil.test" not in looked_up
    assert looked_up.count("live.acme.test") == 1  # case-folded + deduped
    assert engine._dns_resolve([])["error"]


def test_ct_subdomains_scope_gates_the_query_and_flags_results(project, monkeypatch):
    """The queried domain must be in scope - the one thing that leaves is a
    domain the engagement covers. Returned names are flagged in/out of scope so
    the model knows which it may probe; nothing redirects the fixed source."""
    monkeypatch.setattr(
        "buglight.ct.subdomains",
        lambda d: ["api.acme.test", "vpn.acme.test", "leak.evil.test"],
    )
    engine = make_engine(project, FakeLLM(), rules=[Rule("wildcard", "*.acme.test")])

    # an out-of-scope domain is refused before any lookup
    with pytest.raises(ToolRefused, match="not enumerated"):
        engine._ct_subdomains("evil.test")

    out = engine._ct_subdomains("acme.test")
    flags = {h["host"]: h["in_scope"] for h in out["subdomains"]}
    assert flags == {
        "api.acme.test": True,
        "vpn.acme.test": True,
        "leak.evil.test": False,  # returned as a lead, but not probeable
    }


def test_ct_subdomains_empty_source_is_a_soft_note(project, monkeypatch):
    monkeypatch.setattr("buglight.ct.subdomains", lambda d: [])
    engine = make_engine(project, FakeLLM(), rules=[Rule("wildcard", "*.acme.test")])
    out = engine._ct_subdomains("acme.test")
    assert out["subdomains"] == [] and "unavailable" in out["note"]
    assert engine._ct_subdomains("")["error"]


def test_dead_probes_steer_the_worker_off_a_failing_loop(project):
    """A run of probes that never reach the wire injects DEAD_PROBES once and
    logs the steer - the mechanical backstop under the prompt, so a hostname
    sweep cannot grind to the turn cap one dead guess at a time."""
    import buglight.engine as engine_mod

    def handler(request):
        raise httpx.ConnectError("No address associated with hostname")

    fails = [
        ("http_request", {"method": "POST", "url": f"https://h{i}.acme.test/"})
        for i in range(engine_mod.PROBE_FAIL_NUDGE)
    ]
    from buglight import prompts

    llm = FakeLLM(
        worker=[
            turn(*fails),
            turn(("intent_settle", {"state": "blocked", "reason": "hosts dead"})),
        ]
    )
    engine = make_engine(
        project, llm, handler=handler, rules=[Rule("wildcard", "*.acme.test")]
    )
    nid = seed_intent(project)
    engine.start()
    deadline = time.time() + 15
    terminal = ("blocked", "exhausted", "done", "stopped")
    while time.time() < deadline and settle_state(project, nid) not in terminal:
        time.sleep(0.05)
    engine.stop("done")

    assert settle_state(project, nid) in terminal
    with project.store() as s:
        steer = s.db.execute(
            "SELECT count(*) FROM activity WHERE kind='decision'"
            " AND summary LIKE '%steered off the loop%'"
        ).fetchone()[0]
    assert steer == 1
    # the nudge reached the model: a later worker call was shown DEAD_PROBES
    marker = prompts.DEAD_PROBES[:40]
    worker_calls = [
        m for m in llm.seen if m[0]["content"].startswith("You are an exec")
    ]
    assert any(
        marker in (msg.get("content") or "") for call in worker_calls for msg in call
    )


# --------------------------------------------------------------------------
# Hunt robustness: a bad tool call is a readable refusal, not a logged crash;
# a transient planner failure is retried, not counted as a round; http_probe
# sweeps a path list in one turn and clusters the result.
# --------------------------------------------------------------------------


def test_http_request_missing_args_refuses_without_noise(project):
    """http_request with no url is a ToolRefused the model reads - not a
    KeyError logged as an engine error (the log is for real faults)."""
    engine = make_engine(project, FakeLLM())
    ctx = WriteContext(store=engine.store, actor="worker#1", role="worker")
    out = engine._run_tool(
        ctx,
        ToolCall(id="c1", name="http_request", arguments={"method": "GET"}),
        wrapping=False,
    )
    assert "error" in out and "method and url" in out["error"]
    n = engine.store.db.execute(
        "SELECT COUNT(*) FROM activity WHERE kind='error'"
    ).fetchone()[0]
    assert n == 0


def test_node_read_bad_id_refuses(project):
    """A non-integer id is a readable refusal, not an int() crash."""
    engine = make_engine(project, FakeLLM())
    ctx = WriteContext(store=engine.store, actor="worker#1", role="worker")
    out = engine._run_tool(
        ctx,
        ToolCall(id="c1", name="node_read", arguments={"id": "not-a-number"}),
        wrapping=False,
    )
    assert "error" in out and "integer" in out["error"]


def test_need_int_contract():
    assert _need_int({"id": "5"}, "id") == 5
    assert _need_int({}, "offset", default=0) == 0
    with pytest.raises(ToolRefused):
        _need_int({}, "id")
    with pytest.raises(ToolRefused):
        _need_int({"id": "x"}, "id")


def test_cluster_probe_collapses_the_404_wall():
    """A wall of identical 404s is one row with a count; the lone live path
    leads (rarest cluster first); sample paths cap at five."""
    hits = [{"path": f"p{i}", "status": 404, "len": 120, "id": i} for i in range(40)]
    hits.append({"path": "admin", "status": 200, "len": 2000, "id": 99})
    clusters = _cluster_probe(hits)
    assert clusters[0]["status"] == 200 and clusters[0]["count"] == 1
    wall = next(c for c in clusters if c["status"] == 404)
    assert wall["count"] == 40
    assert len(wall["paths"]) == 5  # sample bounded, not 40 lines


def test_http_probe_sweeps_and_clusters(project):
    """One call probes many paths through the scope gate, captures each, and
    returns clusters by status - the live paths stand out from the wall."""

    def handler(request):
        p = request.url.path
        if p == "/admin":
            return httpx.Response(200, content=b"panel")
        if p == "/api/users":
            return httpx.Response(401, content=b"no")
        return httpx.Response(404, content=b"nope")

    engine = make_engine(project, FakeLLM(), handler=handler)
    ctx = WriteContext(store=engine.store, actor="worker#1", role="worker")
    out = engine._run_tool(
        ctx,
        ToolCall(
            id="c1",
            name="http_probe",
            arguments={
                "base": "https://acme.test",
                "paths": ["admin", "api/users", "x", "y", "z"],
            },
        ),
        wrapping=False,
    )
    assert out["probed"] == 5
    assert sorted(c["status"] for c in out["clusters"]) == [200, 401, 404]
    wall = next(c for c in out["clusters"] if c["status"] == 404)
    assert wall["count"] == 3
    # every hit is captured as traffic: a returned id pulls the body whole
    an_id = out["clusters"][0]["paths"][0]["id"]
    assert engine._traffic_get(an_id)["url"].startswith("https://acme.test/")


def test_http_probe_needs_base_and_paths(project):
    engine = make_engine(project, FakeLLM())
    ctx = WriteContext(store=engine.store, actor="worker#1", role="worker")
    out = engine._run_tool(
        ctx,
        ToolCall(id="c1", name="http_probe", arguments={"base": "https://acme.test"}),
        wrapping=False,
    )
    assert "error" in out and "paths" in out["error"]


def test_http_probe_closed_during_wrapup(project):
    engine = make_engine(project, FakeLLM())
    ctx = WriteContext(store=engine.store, actor="worker#1", role="worker")
    out = engine._run_tool(
        ctx,
        ToolCall(
            id="c1",
            name="http_probe",
            arguments={"base": "https://acme.test", "paths": ["a"]},
        ),
        wrapping=True,
    )
    assert "wrap-up" in out["error"]


def _planner_client(exc):
    class Client:
        def chat(self, messages, tools=None, **kw):
            raise exc

        def close(self):
            pass

    return Client()


def test_planner_transient_failure_defers_round(project):
    """A transient model error (a 524) abandons the round but returns False:
    the caller leaves the plan markers alone so the next tick retries, rather
    than losing the strategy until a full patrol interval elapses."""
    engine = make_engine(project, FakeLLM())
    engine.planner_llm = _planner_client(LLMError("524: origin timeout"))
    assert engine._planner_once() is False
    rows = engine.store.db.execute(
        "SELECT summary FROM activity WHERE kind='error'"
    ).fetchall()
    assert any("deferred" in r["summary"] for r in rows)


def test_planner_quiet_round_counts_as_done(project):
    """Silence is a valid plan: a round with nothing to add returns True."""
    engine = make_engine(project, FakeLLM(planner=[]))
    assert engine._planner_once() is True


def test_planner_broken_plan_does_not_spin(project):
    """A deterministic bug returns True - give up the round, do not retry-loop
    a crash every tick."""
    engine = make_engine(project, FakeLLM())
    engine.planner_llm = _planner_client(ValueError("deterministic bug"))
    assert engine._planner_once() is True
