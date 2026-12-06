"""Quote-vs-proof and the discovery gate: two claims that must not read for
more than they prove. A quote that is not in the wire it cites marks the
finding unverified; a route space claimed exhausted owes its enumeration.
Both checks live in the store, at write time - the prompt only teaches."""

import hashlib
import json

import pytest

from buglight.graph import Store, StoreError
from buglight.queries import coverage, coverage_gaps
from buglight.report import render_engagement
from buglight.tools import ToolRefused, WriteContext, call


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def traffic_with_body(store, body: bytes, *, claimed_size: int | None = None) -> int:
    """A captured exchange with a stored response body - the artifact a
    quote must bind to. claimed_size simulates a body the blob store holds
    only in part (the pruning cap)."""
    base = store.path.parent / "blobs"
    base.mkdir(parents=True, exist_ok=True)
    sha = hashlib.sha256(body).hexdigest()
    rel = f"{sha[:2]}/{sha}"
    p = base / rel
    p.parent.mkdir(exist_ok=True)
    p.write_bytes(body)
    store.db.execute(
        "INSERT INTO blob (sha, size, mime, path) VALUES (?,?,?,?)",
        (
            sha,
            claimed_size if claimed_size is not None else len(body),
            "application/json",
            rel,
        ),
    )
    cur = store.db.execute(
        "INSERT INTO traffic (method, url, host, status, resp_body_sha) "
        "VALUES ('GET','https://acme.test/api/orders/1','acme.test',200,?)",
        (sha,),
    )
    store.db.commit()
    return int(cur.lastrowid)


def traffic_without_body(store) -> int:
    cur = store.db.execute(
        "INSERT INTO traffic (method, url, host, status) "
        "VALUES ('GET','https://acme.test/api/orders/1','acme.test',200)"
    )
    store.db.commit()
    return int(cur.lastrowid)


def payload_of(store, nid):
    row = store.db.execute("SELECT payload FROM node WHERE id=?", (nid,)).fetchone()
    return json.loads(row["payload"])


# --------------------------------------------------------- quote-vs-proof


def test_quote_present_in_the_cited_body_verifies(store):
    tid = traffic_with_body(store, b'{"orders": [{"id": 1, "owner": "victim"}]}')
    fid = store.report_finding(
        None,
        "IDOR on /api/orders",
        "idor",
        evidence=[
            {
                "kind": "traffic",
                "ref": str(tid),
                "quote": '{"orders": [{"id": 1, "owner": "victim"}]}',
            }
        ],
    )
    p = payload_of(store, fid)
    assert p["verification"] == "verified"
    assert "verification_note" not in p


def test_whitespace_still_verifies(store):
    tid = traffic_with_body(store, b'{"a":   1,\n  "b": 2}')
    fid = store.report_finding(
        None,
        "x",
        "idor",
        evidence=[{"kind": "traffic", "ref": str(tid), "quote": '{"a": 1, "b": 2}'}],
    )
    assert payload_of(store, fid)["verification"] == "verified"


def test_quote_absent_from_a_complete_body_is_unverified(store):
    tid = traffic_with_body(store, b'{"orders": []}')
    fid = store.report_finding(
        None,
        "IDOR on /api/orders",
        "idor",
        evidence=[
            {"kind": "traffic", "ref": str(tid), "quote": "other-tenant rows returned"}
        ],
    )
    p = payload_of(store, fid)
    assert p["verification"] == "unverified"
    assert "not found in the cited exchange" in p["verification_note"]


def test_no_bound_body_is_not_assessed(store):
    tid = traffic_without_body(store)
    fid = store.report_finding(
        None,
        "IDOR on /api/orders",
        "idor",
        evidence=[{"kind": "traffic", "ref": str(tid), "quote": "some long quote"}],
    )
    p = payload_of(store, fid)
    assert p["verification"] == "not_assessed"
    assert "no captured body" in p["verification_note"]


def test_short_quotes_cannot_bind_a_proof(store):
    tid = traffic_with_body(store, b'{"ok": true}')
    fid = store.report_finding(
        None,
        "x",
        "idor",
        evidence=[{"kind": "traffic", "ref": str(tid), "quote": "200 OK"}],
    )
    assert payload_of(store, fid)["verification"] == "not_assessed"


def test_truncated_body_hides_the_answer(store):
    # the stored file is a fragment; the blob row says the body was 10 MB -
    # a quote missing from the fragment is unknown, not absent
    tid = traffic_with_body(store, b'{"partial": true}', claimed_size=10_000_000)
    fid = store.report_finding(
        None,
        "x",
        "idor",
        evidence=[{"kind": "traffic", "ref": str(tid), "quote": "the missing tail"}],
    )
    p = payload_of(store, fid)
    assert p["verification"] == "not_assessed"
    assert "could not be checked" in p["verification_note"]


def test_fabricated_quote_is_never_laundered_by_new_evidence(store):
    tid = traffic_with_body(store, b'{"real": "wire"}')
    fid = store.report_finding(
        None,
        "x",
        "idor",
        evidence=[
            {"kind": "traffic", "ref": str(tid), "quote": "fabricated words here"}
        ],
    )
    assert payload_of(store, fid)["verification"] == "unverified"
    store.update_finding(
        fid,
        evidence=[{"kind": "traffic", "ref": str(tid), "quote": '{"real": "wire"}'}],
    )
    # the honest quote verifies, but the fabricated one is still on the
    # record: the finding does not upgrade past its worst quote
    assert payload_of(store, fid)["verification"] == "unverified"


def test_update_upgrades_when_new_evidence_binds(store):
    tid = traffic_with_body(store, b'{"leak": "tenant-b rows"}')
    fid = store.report_finding(
        None,
        "x",
        "idor",
        evidence=[{"kind": "text", "quote": "saw other tenant rows in the page"}],
    )
    assert payload_of(store, fid)["verification"] == "not_assessed"
    store.update_finding(
        fid,
        evidence=[
            {"kind": "traffic", "ref": str(tid), "quote": '"leak": "tenant-b rows"'}
        ],
    )
    assert payload_of(store, fid)["verification"] == "verified"


# ---------------------------------------------------------- discovery gate


def test_exhaustion_claim_needs_a_discovery_artifact(store):
    with pytest.raises(StoreError, match="discovery artifact"):
        store.record_coverage(
            "/api/*",
            "authz",
            "no_issue_found",
            evidence="probes 1-40",
            exhausted=True,
        )


def test_exhaustion_with_artifact_lands(store):
    cid = store.record_coverage(
        "/api/*",
        "authz",
        "no_issue_found",
        evidence="probes 1-40",
        exhausted=True,
        discovery={"artifact": ["wordlist raft-small on /api", "method matrix"]},
    )
    rows = coverage(store)
    assert rows[0]["id"] == cid and rows[0]["exhausted"] is True
    assert rows[0]["discovery"]["artifact"][0].startswith("wordlist")


def test_exhaustion_only_for_clean_outcomes(store):
    with pytest.raises(StoreError, match="clean outcomes"):
        store.record_coverage(
            "/api/*",
            "authz",
            "needs_follow_up",
            exhausted=True,
            discovery={"artifact": ["wordlist"]},
        )


def test_exhausted_is_surfaces_in_the_report(store):
    store.add_node("goal", "open", {"text": "assess authz", "risk_classes": ["authz"]})
    store.record_coverage(
        "/api/*",
        "authz",
        "no_issue_found",
        evidence="probes 1-40",
        exhausted=True,
        discovery={"artifact": ["wordlist raft-small", "nested paths"]},
    )
    text = render_engagement(store, "demo")
    assert (
        "route space exhausted (enumerated: wordlist raft-small; nested paths)" in text
    )
    assert "route space unenumerated" not in text


def test_clean_rows_without_enumeration_are_a_gap(store):
    g = store.add_node(
        "goal", "open", {"text": "assess authz", "risk_classes": ["authz"]}
    )
    store.record_coverage(
        "/api/orders", "authz", "no_issue_found", evidence="probes 1-9"
    )
    gaps = coverage_gaps(store)
    assert any(q["kind"] == "enumeration_unproven" and q["goal_id"] == g for q in gaps)
    # the exhaustion claim closes it
    store.record_coverage(
        "/api/*",
        "authz",
        "ruled_out",
        reason="role matrix checked",
        exhausted=True,
        discovery={"artifact": ["role matrix on every route"]},
    )
    assert not any(q["kind"] == "enumeration_unproven" for q in coverage_gaps(store))


def test_tools_face_carries_the_gate(store):
    ctx = WriteContext(store=store, actor="w", role="worker", intent_id=None)
    with pytest.raises(ToolRefused, match="discovery artifact"):
        call(
            ctx,
            "coverage_record",
            {
                "surface": "/api/*",
                "risk_area": "authz",
                "outcome": "no_issue_found",
                "evidence": "probes",
                "exhausted": True,
            },
        )
    out = call(
        ctx,
        "coverage_record",
        {
            "surface": "/api/*",
            "risk_area": "authz",
            "outcome": "no_issue_found",
            "evidence": "probes",
            "exhausted": True,
            "discovery": {"artifact": ["wordlist raft-small"]},
        },
    )
    assert out["id"] > 0
