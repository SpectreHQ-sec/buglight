"""Finding verification + retest semantics (METHOD.md §5).

Two axes kept apart on purpose: verification is the machine's (set only by
checked proof), triage is the human's. The retest run freezes what it tests,
accepts an identical retry, refuses a second verdict, and never demotes a
verified finding. Every test here is one sentence from the method."""

import json

import pytest

from buglight.graph import Store, StoreError
from buglight.tools import ToolRefused, WriteContext, call


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def mk_finding(store, **payload):
    p = {
        "title": "IDOR on /orders",
        "class": "idor",
        "detail": "",
        "cvss_vector": "",
        "cvss_score": None,
        "severity": None,
        "source": "target_response",
        "confidence": "observed",
        "verification": "unverified",
        "triage": "confirmed",
    }
    p.update(payload)
    return store.add_node("finding", "confirmed", p)


def finding_payload(store, fid):
    row = store.db.execute("SELECT payload FROM node WHERE id=?", (fid,)).fetchone()
    return json.loads(row["payload"])


# --------------------------------------------------------------- snapshot


def test_snapshot_freezes_what_is_retested(store):
    aid = store.asset_upsert("endpoint", "GET /orders/1024")
    fid = mk_finding(store)
    store.anchor(fid, [aid])
    rid = store.retest_start(fid, constraints={"auth": "user A"})
    # the finding changes after the retest opened
    store.update_finding(fid, detail_add="edited later")
    snap = json.loads(
        store.db.execute("SELECT snapshot FROM retest WHERE id=?", (rid,)).fetchone()[
            "snapshot"
        ]
    )
    assert snap["finding"]["detail"] == ""  # the pre-edit shape
    assert snap["assets"][0]["key"] == "GET /orders/1024"
    assert snap["constraints"] == {"auth": "user A"}
    assert snap["frozen_at"]


# --------------------------------------------------------- one active only


def test_one_active_retest_per_finding(store):
    fid = mk_finding(store)
    store.retest_start(fid)
    with pytest.raises(StoreError, match="already has an active"):
        store.retest_start(fid)


def test_a_new_retest_opens_after_a_verdict(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    store.retest_verdict(rid, "reproduced", "s", "e")
    assert store.retest_start(fid) > rid


# ------------------------------------------------------------- verdict gate


def test_verdict_needs_summary_and_evidence(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    with pytest.raises(StoreError, match="summary and evidence"):
        store.retest_verdict(rid, "inconclusive", "", "")
    with pytest.raises(StoreError, match="summary and evidence"):
        store.retest_verdict(rid, "inconclusive", "tried", "")


def test_verdict_vocabulary_is_closed(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    with pytest.raises(StoreError, match="reproduced, fixed or inconclusive"):
        store.retest_verdict(rid, "probably fine", "s", "e")


def test_second_verdict_is_refused_but_identical_retry_is_safe(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    store.retest_verdict(rid, "reproduced", "same summary", "same evidence")
    # identical retry: harmless
    out = store.retest_verdict(rid, "reproduced", "same summary", "same evidence")
    assert out["duplicate"] is True
    # a different verdict: refused
    with pytest.raises(StoreError, match="second verdict is refused"):
        store.retest_verdict(rid, "fixed", "changed my mind", "e")


def test_verification_level_is_0_to_4(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    with pytest.raises(StoreError, match="0-4"):
        store.retest_verdict(rid, "reproduced", "s", "e", verification_level=9)


# ------------------------------------------------------------ upgrade rules


def test_reproduced_upgrades_verification(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    out = store.retest_verdict(rid, "reproduced", "s", "e", verification_level=3)
    p = finding_payload(store, fid)
    assert p["verification"] == "verified"
    assert p["verification_level"] == 3
    assert p["triage"] == "confirmed"  # triage is not the machine's
    assert out["verification"] == "verified"


def test_verification_never_demotes(store):
    fid = mk_finding(store, verification="verified", verification_level=4)
    rid = store.retest_start(fid)
    store.retest_verdict(rid, "reproduced", "s", "e", verification_level=1)
    p = finding_payload(store, fid)
    assert p["verification"] == "verified"
    assert p["verification_level"] == 4  # the earlier, stronger proof stands


def test_false_positive_is_not_upgradeable_by_retest(store):
    fid = mk_finding(store, verification="false_positive")
    rid = store.retest_start(fid)
    store.retest_verdict(rid, "reproduced", "s", "e")
    p = finding_payload(store, fid)
    assert p["verification"] == "false_positive"


def test_fixed_verdict_leaves_triage_untouched(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    store.retest_verdict(rid, "fixed", "patched", "404 now")
    p = finding_payload(store, fid)
    assert p["triage"] == "confirmed"  # a retest never writes the human axis
    assert p["verification"] == "verified"  # it was real; that stands


def test_inconclusive_changes_nothing_but_itself(store):
    fid = mk_finding(store)
    rid = store.retest_start(fid)
    store.retest_verdict(
        rid,
        "inconclusive",
        "checked A and B",
        "auth wall on both",
        verification_level=2,
    )
    p = finding_payload(store, fid)
    assert p["verification"] == "unverified"
    assert p["triage"] == "confirmed"
    row = store.db.execute(
        "SELECT state, verification_level FROM retest WHERE id=?", (rid,)
    ).fetchone()
    assert row["state"] == "inconclusive" and row["verification_level"] == 2


# ------------------------------------------------------------ restart safety


def test_restart_seals_stale_retests(store):
    f1, f2 = mk_finding(store), mk_finding(store, title="XSS")
    store.retest_start(f1)
    r2 = store.retest_start(f2)
    store.db.execute("UPDATE retest SET state='running' WHERE id=?", (r2,))
    assert store.retest_seal_stale() == 2
    states = [
        r["state"] for r in store.db.execute("SELECT state FROM retest ORDER BY id")
    ]
    assert states == ["stopped", "stopped"]
    # and the finding is free to retest again
    store.retest_start(f1)


# --------------------------------------------------------------- the axes


def test_triage_is_the_humans_alone(store):
    fid = mk_finding(store)
    worker = WriteContext(store=store, actor="worker#1", role="worker")
    with pytest.raises(ToolRefused, match="may not call"):
        call(worker, "finding_triage", {"finding_id": fid, "triage": "dismissed"})
    harness = WriteContext(store=store, actor="harness", role="harness")
    with pytest.raises(ToolRefused, match="may not call"):
        call(harness, "finding_triage", {"finding_id": fid, "triage": "dismissed"})
    human = WriteContext(store=store, actor="human", role="operator")
    out = call(
        human,
        "finding_triage",
        {
            "finding_id": fid,
            "triage": "dismissed",
            "reason": "mitigated by gateway",
        },
    )
    assert out["triage"] == "dismissed"
    assert finding_payload(store, fid)["triage_reason"] == "mitigated by gateway"


def test_retest_tools_by_role(store):
    fid = mk_finding(store)
    worker = WriteContext(store=store, actor="worker#1", role="worker")
    # the worker may deliver a verdict (checked proof is not a human axis)…
    with pytest.raises(ToolRefused, match="may not call"):
        call(worker, "retest_start", {"finding_id": fid})
    operator = WriteContext(store=store, actor="human", role="operator")
    rid = call(operator, "retest_start", {"finding_id": fid})["id"]
    out = call(
        worker,
        "retest_verdict",
        {
            "retest_id": rid,
            "verdict": "reproduced",
            "summary": "same payload, same answer",
            "evidence": "traffic 12: 200 with other-tenant row",
            "verification_level": 2,
        },
    )
    assert out["state"] == "reproduced"


def test_retest_of_nothing_is_refused(store):
    human = WriteContext(store=store, actor="human", role="operator")
    with pytest.raises(ToolRefused, match="no finding"):
        call(human, "retest_start", {"finding_id": 42})
