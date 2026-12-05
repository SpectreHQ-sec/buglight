"""Cold-digest algorithms: hot/cold, the aging debounce, block grouping.

Pure graph logic (coldgraph.py). These tests pin the rules down: what stays
hot, when cold is cold enough, how blocks form and what their anchors are."""

from buglight.coldgraph import (
    Block,
    CGEdge,
    CGNode,
    ColdGraph,
    ColdParams,
    apply_stamps,
    block_signature,
    compute_stamp_ops,
    foldable_kind,
    is_live_intent,
)


def graph(nodes, edges=()):
    return ColdGraph(
        [CGNode(*n) for n in nodes],
        [CGEdge(*e) for e in edges],
    )


# ---------------------------------------------------------------- hot / cold


def test_live_intent_keeps_its_whole_chain_hot():
    # goal#1 → intent#2 (running) → fact#3; intent#2 spawns intent#4 (done)
    # → fact#5. Live #2 keeps itself, its ancestors and its direct children
    # hot; #5 hangs off a settled intent and is cold-eligible.
    g = graph(
        [
            (1, "goal", "open"),
            (2, "intent", "running"),
            (3, "fact", "confirmed"),
            (4, "intent", "done"),
            (5, "fact", "confirmed"),
        ],
        [
            (1, "spawns", 2),
            (2, "yields", 3),
            (2, "spawns", 4),
            (4, "yields", 5),
        ],
    )
    assert g.hot_set() == {1, 2, 3, 4}
    # #4 is a direct child of the live intent — still hot. Only #5 (its fact,
    # hanging off a settled intent that is no child of live work) is cold.
    assert g.structural_cold(g.hot_set()) == {5}


def test_settled_chain_is_cold_but_findings_goals_hints_are_not_foldable():
    g = graph(
        [
            (1, "intent", "done"),
            (2, "fact", "confirmed"),
            (3, "finding", "confirmed"),
            (4, "goal", "open"),
            (5, "hint", "active"),
            (6, "intent", "deleted"),
        ],
        [(1, "yields", 2), (1, "yields", 3)],
    )
    # nothing is hot (no live intent), but only facts and settled intents fold
    assert g.structural_cold(g.hot_set()) == {1, 2}
    assert not foldable_kind(CGNode(3, "finding", "confirmed"))
    assert not foldable_kind(CGNode(6, "intent", "deleted"))
    assert is_live_intent(CGNode(7, "intent", "paused"))  # paused may resume


def test_paused_intent_still_keeps_the_chain_hot():
    g = graph(
        [(1, "intent", "paused"), (2, "fact", "confirmed")],
        [(1, "yields", 2)],
    )
    assert g.hot_set() == {1, 2}


# ----------------------------------------------------------- the ≥R debounce


def test_stamps_mark_the_round_cold_started_and_clear_on_revival():
    cold = {10, 11}
    stamps: dict[int, int | None] = {10: None, 11: None}
    ops = compute_stamp_ops(cold, stamps, round_no=4)
    assert [(o.id, o.set, o.round) for o in ops] == [(10, True, 4), (11, True, 4)]
    stamps = apply_stamps(stamps, ops)
    # still cold next round: never re-stamped — the age is preserved
    assert compute_stamp_ops(cold, stamps, round_no=5) == []
    # revived node loses its stamp
    ops = compute_stamp_ops({10}, stamps, round_no=5)
    assert [(o.id, o.set) for o in ops] == [(11, False)]
    stamps = apply_stamps(stamps, ops)
    assert stamps == {10: 4, 11: None}


def test_eligible_only_after_r_rounds_of_cold():
    params = ColdParams(R=6, K=2)
    g = graph([(1, "fact", "confirmed")])
    stamps = {1: 3}
    assert g.eligible_cold({1}, stamps, round_no=8, params=params) == set()
    assert g.eligible_cold({1}, stamps, round_no=9, params=params) == {1}
    # unstamped (never measured) is never eligible: conservative bias
    assert g.eligible_cold({1}, {1: None}, round_no=99, params=params) == set()


# ------------------------------------------------------------------- grouping


def test_group_unions_cold_neighbours_and_drops_true_singletons():
    # 1 → 2 → 3 is a cold chain (one block); 9 is a lone cold fact
    g = graph(
        [
            (1, "fact", "confirmed"),
            (2, "intent", "done"),
            (3, "fact", "confirmed"),
            (9, "fact", "confirmed"),
        ],
        [(1, "spawns", 2), (2, "yields", 3)],
    )
    blocks = g.group({1, 2, 3, 9}, ColdParams(K=2))
    assert blocks == [Block(members=(1, 2, 3), anchors=())]


def test_rule_two_rescues_singletons_sharing_a_parent():
    # a goal parents three settled intents with no edges between them:
    # rule ② joins the leftovers, the parent stays an anchor, not a member
    g = graph(
        [
            (1, "goal", "open"),
            (2, "intent", "done"),
            (3, "intent", "exhausted"),
            (4, "intent", "blocked"),
        ],
        [(1, "spawns", 2), (1, "spawns", 3), (1, "spawns", 4)],
    )
    blocks = g.group({2, 3, 4}, ColdParams(K=2))
    assert blocks == [Block(members=(2, 3, 4), anchors=(1,))]


def test_rule_two_never_rescues_a_lone_singleton():
    g = graph(
        [(1, "goal", "open"), (2, "intent", "done")],
        [(1, "spawns", 2)],
    )
    assert g.group({2}, ColdParams(K=2)) == []


def test_covers_edges_are_not_causality():
    # a covers edge (digest→member) must not union blocks or move anchors
    g = graph(
        [
            (1, "fact", "confirmed"),
            (2, "fact", "confirmed"),
            (3, "digest", "active"),
        ],
        [(3, "covers", 1), (3, "covers", 2)],
    )
    assert g.group({1, 2}, ColdParams(K=2)) == []
    assert g.hot_set() == set()


def test_digest_parents_are_not_anchors():
    g = graph(
        [
            (1, "digest", "active"),
            (2, "intent", "done"),
            (3, "fact", "confirmed"),
        ],
        [(1, "covers", 2), (2, "yields", 3)],
    )
    blocks = g.group({2, 3}, ColdParams(K=2))
    assert blocks == [Block(members=(2, 3), anchors=())]


def test_group_is_deterministically_ordered():
    g = graph(
        [
            (5, "intent", "done"),
            (6, "fact", "confirmed"),
            (1, "intent", "done"),
            (2, "fact", "confirmed"),
        ],
        [(5, "yields", 6), (1, "yields", 2)],
    )
    blocks = g.group({1, 2, 5, 6}, ColdParams(K=2))
    assert [b.members for b in blocks] == [(1, 2), (5, 6)]


# ----------------------------------------------------------------- signatures


def test_block_signature_tracks_members_and_anchors():
    b = Block(members=(1, 2), anchors=(7,))
    a = block_signature(b, {1: 1, 2: 1, 7: 1})
    assert a == block_signature(b, {1: 1, 2: 1, 7: 1})  # stable
    assert a != block_signature(b, {1: 2, 2: 1, 7: 1})  # member changed
    assert a != block_signature(b, {1: 1, 2: 1, 7: 2})  # anchor changed
    assert a != block_signature(Block(members=(1, 2), anchors=()), {1: 1, 2: 1, 7: 1})


def test_block_signature_salts_with_the_body_contract():
    """The signature decides which bodies a major fold reuses verbatim, so
    how a body must be written is part of the key: an essay written under
    an older contract must re-fold, not ride the briefs forever."""
    b = Block(members=(1, 2), anchors=(7,))
    v = {1: 1, 2: 1, 7: 1}
    assert block_signature(b, v, "contract-1") != block_signature(b, v, "contract-2")
    assert block_signature(b, v, "c") == block_signature(b, v, "c")
