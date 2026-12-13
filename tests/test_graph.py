"""The graph store enforces the write-back discipline. These tests are the proof."""

import threading

import pytest

from buglight.graph import Store, StoreError, project_store


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def test_asset_dedup_by_key(store):
    a = store.asset_upsert("endpoint", "GET /api/users", data={"status": 200})
    b = store.asset_upsert("endpoint", "GET /api/users", data={"param": "id"})
    assert a == b
    row = store.db.execute("SELECT data, last_seen FROM asset").fetchone()
    data = dict(__import__("json").loads(row["data"]))
    assert data == {"status": 200, "param": "id"}  # merged, not replaced


def test_intent_claim_single_winner(store):
    i = store.add_node("intent", "open", {"summary": "test authz on /api/users"})
    c1 = store.claim_intent("worker#1")
    c2 = store.claim_intent("worker#2")
    assert c1["id"] == i
    assert c2 is None  # one intent, one claimer


def test_claim_lease_fences_old_token(store):
    i = store.add_node("intent", "open", {"summary": "x"})
    c = store.claim_intent("worker#1")
    assert store.settle_intent(i, c["token"], "done")
    # the same token cannot settle twice, and a fresh claim is a fresh token
    assert not store.settle_intent(i, c["token"], "done")
    c2 = store.claim_intent("worker#2")  # done intents are not reclaimed
    assert c2 is None


def test_heartbeat_renews_and_stale_reclaims(store):
    i = store.add_node("intent", "open", {"summary": "x"})
    c = store.claim_intent("worker#1")
    assert store.heartbeat(i, c["token"])
    assert store.heartbeat(i, "wrong-token") is False
    # age the lease past the TTL: the sweeper takes it back
    store.db.execute(
        "UPDATE node SET heartbeat_at=datetime('now','-300 seconds') WHERE id=?", (i,)
    )
    assert store.reclaim_stale() == 1
    row = store.db.execute(
        "SELECT state, unclaim_token FROM node WHERE id=?", (i,)
    ).fetchone()
    assert row["state"] == "open" and row["unclaim_token"] is None


def test_fact_is_delta_only(store):
    i = store.add_node("intent", "open", {"summary": "x"})
    store.record_fact(i, "login form reflects input")
    with pytest.raises(StoreError, match="delta"):
        store.record_fact(i, "Login Form Reflects Input")  # same fact, new words
    store.record_fact(i, "auth cookie has no SameSite")  # a genuinely new one


def test_finding_needs_evidence(store):
    with pytest.raises(StoreError, match="evidence"):
        store.report_finding(None, "IDOR on /api/orders", "idor", evidence=[])


def traffic(store) -> int:
    """A captured exchange for evidence to cite: proof must point at what
    exists, so the fixtures need a real row behind every ref."""
    cur = store.db.execute(
        "INSERT INTO traffic (method, url, host, status) "
        "VALUES ('GET','https://acme.test/api/orders/1','acme.test',200)"
    )
    store.db.commit()
    return int(cur.lastrowid)


def test_finding_dedup_prefers_extension(store):
    i = store.add_node("intent", "open", {"summary": "x"})
    ev = [{"kind": "traffic", "ref": str(traffic(store)), "quote": "HTTP/1.1 200"}]
    store.report_finding(i, "IDOR on /api/orders", "idor", evidence=ev)
    with pytest.raises(StoreError, match="finding_update"):
        store.report_finding(None, "idor on  /api/orders ", "IDOR", evidence=ev)


def test_finding_score_is_computed_from_the_vector(store):
    ev = [{"kind": "text", "quote": "other-tenant rows returned"}]
    fid = store.report_finding(
        None,
        "IDOR",
        "idor",
        evidence=ev,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    )
    row = store.db.execute("SELECT payload FROM node WHERE id=?", (fid,)).fetchone()
    import json

    p = json.loads(row["payload"])
    assert p["cvss_score"] == 8.1 and p["severity"] == "high"  # derived, not claimed
    with pytest.raises(StoreError, match="vector refused"):
        store.report_finding(
            None, "x", "idor", evidence=ev, cvss_vector="CVSS:3.1/AV:N/AC:L"
        )


def test_negative_result_recorded(store):
    store.record_coverage(
        "/api/users", "sqli", "no_issue_found", evidence="traffic 40-45"
    )
    with pytest.raises(StoreError, match="evidence"):
        store.record_coverage("/api/users", "sqli", "no_issue_found")
    with pytest.raises(StoreError, match="reason"):
        store.record_coverage("/api/users", "sqli", "ruled_out")


def test_coverage_bad_outcome_is_a_named_refusal(store):
    # A value outside the enum is a refusal naming the choices, never a raw
    # "CHECK constraint failed" the model has to decode.
    with pytest.raises(StoreError, match="outcome must be one of"):
        store.record_coverage("/api/users", "sqli", "inconclusive")


def test_coverage_bad_reference_is_a_named_refusal(store):
    # A dangling intent/asset id is a refusal, not a foreign-key crash.
    with pytest.raises(StoreError, match="no intent #999"):
        store.record_coverage("/api/users", "xss", "needs_follow_up", intent_id=999)
    with pytest.raises(StoreError, match="no such asset"):
        store.record_coverage("/api/users", "xss", "needs_follow_up", asset_id=999)


def test_withdraw_only_an_unclaimed_intent(store):
    i = store.add_node("intent", "open", {"summary": "probe idor"})
    store.withdraw_intent(i)
    assert (
        store.db.execute("SELECT state FROM node WHERE id=?", (i,)).fetchone()["state"]
        == "deleted"
    )
    # a withdrawn intent is already gone - not withdrawable twice
    with pytest.raises(StoreError, match="already withdrawn"):
        store.withdraw_intent(i)


def test_lineage(store):
    f = store.record_fact(None, "site runs nginx")
    i = store.add_node("intent", "open", {"summary": "probe nginx misconfig"})
    store.add_edge(f, i, "derived_from")
    out = store.record_fact(i, "server_tokens on", parent_ids=[f])
    lin = store.lineage(i)
    assert lin["parents"] == [{"id": f, "rel": "derived_from"}]
    assert lin["yields"] == [{"id": out, "rel": "yields"}]


def test_project_store_layout(tmp_path):
    root = tmp_path / "acme"
    (root / "data").mkdir(parents=True)
    s = project_store(root)
    try:
        s.asset_upsert("root_domain", "acme.test")
    finally:
        s.close()
    assert (root / "data" / "db.sqlite").exists()


def test_concurrent_store_opens_do_not_race_the_schema(tmp_path):
    """project.store() builds a Store per call, so engine threads open the
    same file side by side. Schema init must not die on
    'view finding already exists' when they meet (issue #13)."""
    path = tmp_path / "db.sqlite"
    errors: list[Exception] = []
    barrier = threading.Barrier(16)

    def open_and_query() -> None:
        try:
            barrier.wait()
            s = Store(path)
            try:
                assert s.db.execute("SELECT COUNT(*) FROM finding").fetchone()[0] == 0
            finally:
                s.close()
        except Exception as exc:  # any failure is the point of this test
            errors.append(exc)

    threads = [threading.Thread(target=open_and_query) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def test_node_check_migration_keeps_rows_and_allows_abandoned(tmp_path):
    """A store from before hints could be abandoned carries its rows through
    the node-table rebuild, and the new state lands (issue #17)."""
    import sqlite3

    path = tmp_path / "db.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE node ("
        " id INTEGER PRIMARY KEY,"
        " kind TEXT NOT NULL CHECK (kind IN ('goal','intent','fact','finding','hint')),"
        " state TEXT NOT NULL,"
        " payload TEXT NOT NULL DEFAULT '{}',"
        " priority INTEGER NOT NULL DEFAULT 0,"
        " owner TEXT, unclaim_token TEXT, heartbeat_at TEXT, blocked_reason TEXT,"
        " created_at TEXT NOT NULL DEFAULT (datetime('now')),"
        " updated_at TEXT NOT NULL DEFAULT (datetime('now')),"
        " completed_at TEXT,"
        " CONSTRAINT ck_node_state CHECK ("
        "  (kind='hint' AND state IN ('active','consumed'))"
        " ));"
        "INSERT INTO node (id, kind, state, payload) VALUES"
        " (7, 'hint', 'active', '{\"text\": \"look at basket\"}');"
    )
    conn.commit()
    conn.close()

    s = Store(path)
    try:
        row = s.db.execute("SELECT state, payload FROM node WHERE id=7").fetchone()
        assert row["state"] == "active"  # carried over
        s.db.execute("UPDATE node SET state='abandoned' WHERE id=7")
        s.db.commit()
    finally:
        s.close()


def test_digest_migration_grows_old_stores_in_place(tmp_path):
    """A store from before the cold digest (no digest kind, no covers rel,
    no cold columns) is rebuilt in place: rows and edges survive, indexes
    and the content-version trigger exist, and the whole digest layer
    works against the old data."""
    import sqlite3

    path = tmp_path / "db.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE node ("
        " id INTEGER PRIMARY KEY,"
        " kind TEXT NOT NULL CHECK (kind IN ('goal','intent','fact','finding','hint')),"
        " state TEXT NOT NULL,"
        " payload TEXT NOT NULL DEFAULT '{}',"
        " priority INTEGER NOT NULL DEFAULT 0,"
        " owner TEXT, unclaim_token TEXT, heartbeat_at TEXT, blocked_reason TEXT,"
        " created_at TEXT NOT NULL DEFAULT (datetime('now')),"
        " updated_at TEXT NOT NULL DEFAULT (datetime('now')),"
        " completed_at TEXT,"
        " CONSTRAINT ck_node_state CHECK ("
        "  (kind='intent' AND state IN ('open','running','done'))"
        "  OR (kind='fact' AND state IN ('confirmed','dismissed'))"
        " ));"
        "CREATE TABLE edge ("
        " src_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,"
        " dst_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,"
        " rel TEXT NOT NULL CHECK (rel IN ('spawns','derived_from','yields','proves')),"
        " created_at TEXT NOT NULL DEFAULT (datetime('now')),"
        " PRIMARY KEY (src_id, rel, dst_id),"
        " CHECK (src_id <> dst_id));"
        "INSERT INTO node (id, kind, state, payload) VALUES"
        " (1, 'intent', 'done', '{\"summary\": \"old work\"}'),"
        " (2, 'fact', 'confirmed', '{\"summary\": \"old fact\"}');"
        "INSERT INTO edge (src_id, dst_id, rel) VALUES (1, 2, 'yields');"
    )
    conn.commit()
    conn.close()

    s = Store(path)
    try:
        # rows and edges carried over
        row = s.db.execute("SELECT state, payload FROM node WHERE id=2").fetchone()
        assert row["state"] == "confirmed"
        edge = s.db.execute("SELECT rel FROM edge WHERE src_id=1").fetchone()
        assert edge["rel"] == "yields"
        # the digest layer works against the old data
        did = s.add_digest(
            {"body": "b", "member_ids": {}, "generation": 1, "signature": "s"},
            [1, 2],
        )
        assert s.covered_members() == {1: did, 2: did}
        # rebuilt tables keep their indexes and gain the version trigger
        names = {
            r[0]
            for r in s.db.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('index','trigger')"
            )
        }
        assert {"idx_node_kind", "idx_edge_src", "node_content_touch"} <= names
    finally:
        s.close()


def test_asset_upsert_bad_type_refuses(store):
    """A type that is not an asset kind is a refusal the model can act on -
    the valid kinds are named - not a raw CHECK-constraint crash."""
    with pytest.raises(StoreError, match="not a kind"):
        store.asset_upsert("whatever", "x")


def test_asset_upsert_unknown_parent_refuses(store):
    """A parent_id that names no asset is a readable refusal, not a bare
    foreign-key IntegrityError."""
    with pytest.raises(StoreError, match="parent_id 999 names no asset"):
        store.asset_upsert("endpoint", "GET /x", parent_id=999)


def test_record_fact_unknown_intent_refuses(store):
    """A fact anchored to a node that does not exist is refused up front -
    the id is named - so no half-written orphan fact and no FK crash."""
    with pytest.raises(StoreError, match="no such node"):
        store.record_fact(999, "something observed")
