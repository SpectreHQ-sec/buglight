"""Cold-digest compaction: store ops, folds, reconciliation, the read face.

The compactor folds cold nodes into digest conclusions (compactor.py).
What these tests pin down: the digest
round trip on the store, the ≥R aging feeding minor folds, major's
signature reconciliation (reuse / supersede / re-fold), the commit-time
liveness recheck, budget gating - and that the brief reads the folded
region as digests while node_read still reaches every member."""

import pytest

from buglight import queries
from buglight.coldgraph import ColdParams
from buglight.compactor import Compactor
from buglight.graph import Store
from buglight.llm import Reply, Usage


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


class FakeChat:
    """The compression LLM: one scripted body per call, everything shown
    is recorded. A callable body may act on the store mid-compression (to
    simulate a member reviving under the compactor)."""

    def __init__(self, *bodies):
        self.bodies = list(bodies) or ["consolidated conclusion"]
        self.seen: list[list[dict]] = []
        self.calls = 0

    def chat(self, messages, tools=None, **kw):
        self.seen.append([dict(m) for m in messages])
        self.calls += 1
        body = self.bodies.pop(0) if self.bodies else "consolidated conclusion"
        if callable(body):
            body = body()
        return Reply(content=body, usage=Usage(100, 20))


def make_compactor(store, chat, **kw):
    spent = []
    comp = Compactor(
        store,
        chat,
        spend=spent.append,
        params=ColdParams(R=1, K=2),
        cooldown=kw.pop("cooldown", 0.0),
        **kw,
    )
    return comp, spent


def seed_cold_chain(store):
    """A settled intent with two facts under it - a connected cold block."""
    i = store.add_node("intent", "done", {"summary": "test authz on /api"})
    f1 = store.record_fact(i, "ids are sequential", source="target_response")
    f2 = store.record_fact(i, "no rate limit on login", source="tool_output")
    return i, f1, f2


def age(comp, rounds=2):
    """Tick maintenance until R rounds of cold have passed (R=1 in tests)."""
    for _ in range(rounds):
        comp._maintain()


# ------------------------------------------------------------- the store ops


def test_digest_round_trip_and_supersede(store):
    i, f1, f2 = seed_cold_chain(store)
    did = store.add_digest(
        {
            "body": "conclusion",
            "member_ids": {"facts": [f1, f2], "intents": [i]},
            "anchor_ids": [],
            "generation": 1,
            "signature": "sig",
        },
        [i, f1, f2],
    )
    assert store.covered_members() == {i: did, f1: did, f2: did}
    assert store.digest_members(did) == sorted([i, f1, f2])
    assert [d["id"] for d in store.active_digests()] == [did]

    store.supersede_digests([did])
    # the fold bookkeeping moved; the node itself remains - nothing destroyed
    assert store.covered_members() == {}
    assert store.active_digests() == []
    row = store.db.execute("SELECT state FROM node WHERE id=?", (did,)).fetchone()
    assert row["state"] == "superseded"


def test_content_version_bumps_on_state_and_payload_writes(store):
    fid = store.record_fact(None, "a fact")
    row = store.db.execute(
        "SELECT content_version FROM node WHERE id=?", (fid,)
    ).fetchone()
    assert int(row["content_version"]) == 1
    store.db.execute(
        "UPDATE node SET payload='{}' WHERE id=?", (fid,)
    )  # the trigger does the rest
    store.db.execute("UPDATE node SET state='dismissed' WHERE id=?", (fid,))
    row = store.db.execute(
        "SELECT content_version FROM node WHERE id=?", (fid,)
    ).fetchone()
    assert int(row["content_version"]) == 3


def test_maintain_stamps_cold_nodes_and_counts_uncompressed(store):
    comp, _ = make_compactor(store, FakeChat())
    i, f1, f2 = seed_cold_chain(store)
    age(comp, rounds=1)  # stamps the round the block went cold
    stamps = store.cold_stamps()
    assert stamps[i] is not None and stamps[f1] is not None
    # not yet aged past R: nothing counts as foldable-uncompressed
    assert comp._maintain() == (3, 0)  # aged now: 3 members, 0 digests


# ------------------------------------------------------------------- folds


def test_minor_folds_an_aged_block(store):
    chat = FakeChat("this area established: sequential ids, no rate limit")
    comp, spent = make_compactor(store, chat)
    i, f1, f2 = seed_cold_chain(store)
    age(comp)

    comp.minor()

    digests = store.active_digests()
    assert len(digests) == 1
    d = digests[0]
    assert d["payload"]["body"].startswith("this area established")
    assert d["payload"]["generation"] == 1
    assert d["payload"]["member_ids"] == {"facts": [f1, f2], "intents": [i]}
    assert store.covered_members() == {i: d["id"], f1: d["id"], f2: d["id"]}
    # the compression call saw the system prompt, the member lines and usage
    # was counted like any other spend
    ((sysmsg, usermsg),) = chat.seen
    assert "consolidated conclusion" in sysmsg["content"]
    assert f"#{i} [intent/done]" in usermsg["content"]
    assert f"#{f1} [fact/confirmed]" in usermsg["content"]
    assert spent and spent[0].total == 120


def test_minor_writes_nothing_below_k(store):
    chat = FakeChat()
    comp, _ = make_compactor(store, chat)
    store.record_fact(None, "a lone fact with no siblings")
    age(comp)
    comp.minor()
    assert chat.calls == 0  # a true singleton is not worth a compression call
    assert store.active_digests() == []


def test_major_reuses_unchanged_blocks_and_supersedes_stale(store):
    chat = FakeChat("first conclusion", "second conclusion")
    comp, _ = make_compactor(store, chat)
    i, f1, f2 = seed_cold_chain(store)
    age(comp)
    comp.minor()
    assert chat.calls == 1
    first = store.active_digests()[0]

    # nothing changed: the signature matches, the stored body is reused
    comp.major()
    assert chat.calls == 1
    assert [d["id"] for d in store.active_digests()] == [first["id"]]

    # a member's content changed: the old digest goes stale and is superseded,
    # the block re-folds one generation up
    store.db.execute(
        "UPDATE node SET payload=? WHERE id=?", ('{"summary": "revised"}', f1)
    )
    comp.major()
    assert chat.calls == 2
    active = store.active_digests()
    assert len(active) == 1
    assert active[0]["id"] != first["id"]
    assert active[0]["payload"]["generation"] == 2
    old = store.db.execute(
        "SELECT state FROM node WHERE id=?", (first["id"],)
    ).fetchone()
    assert old["state"] == "superseded"


def test_major_refolds_bodies_written_under_an_old_contract(store, monkeypatch):
    """A body written before the output contract changed is written under a
    different standard: the signature salt must push it through the model
    again instead of reusing the essay."""
    chat = FakeChat("the old essay", "the new conclusion")
    comp, _ = make_compactor(store, chat)
    i, f1, f2 = seed_cold_chain(store)
    age(comp)
    comp.minor()
    assert chat.calls == 1

    monkeypatch.setattr("buglight.compactor.BODY_CONTRACT", "new-contract")
    comp.major()

    assert chat.calls == 2
    active = store.active_digests()
    assert len(active) == 1
    assert active[0]["payload"]["body"] == "the new conclusion"


def test_fold_drops_members_that_revived_mid_compress(store):
    def revive():
        # while the body is being written, a live intent grows out of f1:
        # f1 goes hot again and must not be covered by the digest
        nid = store.add_node("intent", "running", {"summary": "follow the ids"})
        store.add_edge(f1, nid, "spawns")
        return "conclusion"

    chat = FakeChat(revive)
    comp, _ = make_compactor(store, chat)
    i, f1, f2 = seed_cold_chain(store)
    age(comp)
    comp.minor()
    # f1 revived → the block dissolved below K → nothing was folded
    assert store.active_digests() == []
    assert store.covered_members() == {}


# -------------------------------------------------- entry point + budgets


def test_planner_round_maintains_always_but_folds_only_with_budget(store):
    chat = FakeChat()
    comp, _ = make_compactor(store, chat, minor_at=2)
    seed_cold_chain(store)

    # budget spent: the round still ticks (nodes age), but nothing folds
    comp.on_planner_round(budget_left=False)
    comp.on_planner_round(budget_left=False)
    assert chat.calls == 0
    assert store.cold_stamps()[1] is not None

    # budget holds: the aged block folds in the background
    comp.on_planner_round(budget_left=True)
    comp.join(5)
    assert chat.calls == 1
    assert store.active_digests()


def test_cooldown_holds_a_second_fold(store):
    chat = FakeChat()
    comp, _ = make_compactor(store, chat, minor_at=1, cooldown=3600.0)
    seed_cold_chain(store)
    comp.on_planner_round(budget_left=True)  # round 1: stamps the block cold
    comp.on_planner_round(budget_left=True)  # round 2: aged → folds
    comp.join(5)
    assert chat.calls == 1
    seed_cold_chain(store)  # more cold work appears
    comp.on_planner_round(budget_left=True)  # round 3: stamps
    comp.on_planner_round(budget_left=True)  # round 4: aged → wants to fold
    comp.join(5)
    assert chat.calls == 1  # held back: still cooling down


def test_no_llm_means_maintenance_only(store):
    comp = Compactor(store, None, params=ColdParams(R=1, K=2))
    seed_cold_chain(store)
    comp.on_planner_round(budget_left=True)  # safe no-op past bookkeeping
    comp.join(5)
    assert store.active_digests() == []


# ------------------------------------------------------------- the read face


def test_brief_reads_the_folded_region_as_digests(store):
    chat = FakeChat("THE CONCLUSION IS X (#1)")
    comp, _ = make_compactor(store, chat)
    i, f1, f2 = seed_cold_chain(store)
    age(comp)
    comp.minor()
    did = store.active_digests()[0]["id"]

    ov = queries.overview(store, brief=True)
    assert ov["last_facts"] == []  # folded facts are not loose rows any more
    assert ov["cold_digests"] == [
        {"id": did, "body": "THE CONCLUSION IS X (#1)", "member_count": 3}
    ]

    # the exit from the folded region: node_read on the digest
    detail = queries.node_detail(store, did)
    assert detail["body"] == "THE CONCLUSION IS X (#1)"
    assert [m["id"] for m in detail["members"]] == sorted([i, f1, f2])
    assert detail["members"][0]["text"]  # each member still reads whole

    # and a revived member reappears in the flat list - covered is not lost
    follow = store.add_node("intent", "running", {"summary": "follow the ids"})
    store.add_edge(f2, follow, "spawns")
    ov = queries.overview(store, brief=True)
    assert [f["id"] for f in ov["last_facts"]] == [f2]


def test_the_ui_face_never_hides_rows(store):
    chat = FakeChat()
    comp, _ = make_compactor(store, chat)
    i, f1, f2 = seed_cold_chain(store)
    age(comp)
    comp.minor()
    ov = queries.overview(store, brief=False)  # the human's window
    assert ov["counts"]["facts"] == 2
    assert "cold_digests" not in ov  # the fold is the agents' compression
