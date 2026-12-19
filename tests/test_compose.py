"""Composite findings: a proven chain is a finding, not a planner's guess.

A chain of already-recorded findings/facts composes into one higher-impact
finding - but only through the finding gate: at least two confirmed links,
the composite's own end-to-end evidence, and a CVSS that is the chained end
state, never a sum of the parts. These tests pin that gate; if one flips,
the workbench starts stamping speculation as impact."""

import hashlib
import json

import pytest

from buglight import cvss
from buglight.graph import Store
from buglight.report import render_engagement, render_finding
from buglight.tools import ToolRefused, WriteContext, call


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def ctx(store, role="worker"):
    return WriteContext(store=store, actor=role, role=role)


def traffic_with_body(store, body: bytes) -> int:
    """A captured exchange whose body a quote can bind to."""
    base = store.path.parent / "blobs"
    base.mkdir(parents=True, exist_ok=True)
    sha = hashlib.sha256(body).hexdigest()
    rel = f"{sha[:2]}/{sha}"
    (base / rel).parent.mkdir(exist_ok=True)
    (base / rel).write_bytes(body)
    store.db.execute(
        "INSERT INTO blob (sha, size, mime, path) VALUES (?,?,?,?)",
        (sha, len(body), "application/json", rel),
    )
    cur = store.db.execute(
        "INSERT INTO traffic (method, url, host, status, resp_body_sha) "
        "VALUES ('GET','https://acme.test/a','acme.test',200,?)",
        (sha,),
    )
    store.db.commit()
    return int(cur.lastrowid)


def payload_of(store, nid):
    row = store.db.execute("SELECT payload FROM node WHERE id=?", (nid,)).fetchone()
    return json.loads(row["payload"])


def _ssrf_and_leak(store):
    """Two independent confirmed findings that a chain can compose."""
    tid = traffic_with_body(store, b'{"url":"http://169.254.169.254/","role":"admin"}')
    ev = [{"kind": "traffic", "ref": str(tid), "quote": "http://169.254.169.254/"}]
    a = call(
        ctx(store),
        "finding_report",
        {"title": "SSRF reachable", "class": "ssrf", "evidence": ev},
    )["id"]
    ev2 = [{"kind": "traffic", "ref": str(tid), "quote": '"role":"admin"'}]
    b = call(
        ctx(store),
        "finding_report",
        {"title": "Metadata endpoint exposed", "class": "infodisc", "evidence": ev2},
    )["id"]
    return tid, a, b


# ----------------------------------------------------------- the gate


def test_a_chain_needs_two_links(store):
    tid, a, _ = _ssrf_and_leak(store)
    ev = [{"kind": "traffic", "ref": str(tid), "quote": '"role":"admin"'}]
    with pytest.raises(ToolRefused, match="at least two"):
        call(
            ctx(store),
            "finding_compose",
            {"title": "x", "class": "chain", "chain_of": [a], "evidence": ev},
        )


def test_chain_links_must_be_confirmed_findings_or_facts(store):
    tid, a, _ = _ssrf_and_leak(store)
    ev = [{"kind": "traffic", "ref": str(tid), "quote": '"role":"admin"'}]
    # an intent is not a proven link
    iid = store.add_node("intent", "open", {"summary": "probe"})
    with pytest.raises(ToolRefused, match="confirmed finding or fact"):
        call(
            ctx(store),
            "finding_compose",
            {"title": "x", "class": "chain", "chain_of": [a, iid], "evidence": ev},
        )


def test_a_composite_still_needs_its_own_evidence(store):
    _, a, b = _ssrf_and_leak(store)
    with pytest.raises(ToolRefused, match="missing required: evidence"):
        call(
            ctx(store),
            "finding_compose",
            {"title": "x", "class": "chain", "chain_of": [a, b]},
        )


def test_a_confirmed_fact_is_a_valid_link(store):
    tid, a, _ = _ssrf_and_leak(store)
    fact = call(
        ctx(store),
        "fact_record",
        {"summary": "token rides the redirect URL", "source": "target_response"},
    )["id"]
    ev = [{"kind": "traffic", "ref": str(tid), "quote": "http://169.254.169.254/"}]
    out = call(
        ctx(store),
        "finding_compose",
        {
            "title": "SSRF via leaked token",
            "class": "chain",
            "chain_of": [a, fact],
            "evidence": ev,
        },
    )
    assert payload_of(store, out["id"])["composite"] is True


# -------------------------------------------------- marker + lineage


def test_composite_marks_payload_and_links_its_chain(store):
    tid, a, b = _ssrf_and_leak(store)
    ev = [{"kind": "traffic", "ref": str(tid), "quote": "http://169.254.169.254/"}]
    fid = call(
        ctx(store),
        "finding_compose",
        {
            "title": "SSRF to credential theft",
            "class": "chain",
            "chain_of": [a, b],
            "evidence": ev,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
        },
    )["id"]
    p = payload_of(store, fid)
    assert p["composite"] is True
    assert p["chain"] == [a, b]
    # each link is lineage: a derived_from edge from the link to the composite
    links = {
        int(r["src_id"])
        for r in store.db.execute(
            "SELECT src_id FROM edge WHERE dst_id=? AND rel='derived_from'", (fid,)
        )
    }
    assert links == {a, b}


def test_composite_earns_verification_from_its_own_evidence(store):
    """The crux: a chain is a hypothesis until its own end-to-end proof is
    checked - its verification comes from the composite's evidence, exactly
    as a standalone finding's does from the same quote."""
    tid, a, b = _ssrf_and_leak(store)
    ev = [{"kind": "traffic", "ref": str(tid), "quote": "http://169.254.169.254/"}]
    comp = call(
        ctx(store),
        "finding_compose",
        {
            "title": "SSRF to credential theft",
            "class": "chain",
            "chain_of": [a, b],
            "evidence": ev,
        },
    )["id"]
    plain = call(
        ctx(store),
        "finding_report",
        {"title": "same quote standalone", "class": "other", "evidence": ev},
    )["id"]
    assert (
        payload_of(store, comp)["verification"]
        == payload_of(store, plain)["verification"]
    )


def test_composite_cvss_is_the_end_state_not_a_sum(store):
    tid, a, b = _ssrf_and_leak(store)
    ev = [{"kind": "traffic", "ref": str(tid), "quote": "http://169.254.169.254/"}]
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N"
    fid = call(
        ctx(store),
        "finding_compose",
        {
            "title": "SSRF to credential theft",
            "class": "chain",
            "chain_of": [a, b],
            "evidence": ev,
            "cvss_vector": vector,
        },
    )["id"]
    p = payload_of(store, fid)
    assert p["cvss_score"] == cvss.evaluate(vector).score
    assert p["severity"] == cvss.evaluate(vector).severity


# -------------------------------------------------- dedup identity


def test_two_distinct_chains_do_not_collide_but_the_same_chain_extends(store):
    tid, a, b = _ssrf_and_leak(store)
    # a third proven link to build a different chain with
    ev_c = [{"kind": "traffic", "ref": str(tid), "quote": '{"url"'}]
    c = call(
        ctx(store),
        "finding_report",
        {"title": "Third defect", "class": "csrf", "evidence": ev_c},
    )["id"]
    ev = [{"kind": "traffic", "ref": str(tid), "quote": "http://169.254.169.254/"}]
    args = {"title": "Account takeover", "class": "chain", "evidence": ev}
    call(ctx(store), "finding_compose", {**args, "chain_of": [a, b]})
    # a different chain under the same title is a different defect - accepted
    call(ctx(store), "finding_compose", {**args, "chain_of": [a, c]})
    # the same chain again is a duplicate - extend it instead
    with pytest.raises(ToolRefused, match="already recorded"):
        call(ctx(store), "finding_compose", {**args, "chain_of": [a, b]})


# ------------------------------------------------------- rendering


def test_render_marks_a_composite_chain_in_order(store):
    tid, a, b = _ssrf_and_leak(store)
    ev = [{"kind": "traffic", "ref": str(tid), "quote": "http://169.254.169.254/"}]
    fid = call(
        ctx(store),
        "finding_compose",
        {
            "title": "SSRF to credential theft",
            "class": "chain",
            "chain_of": [b, a],
            "evidence": ev,
        },
    )["id"]
    body = render_finding(store, fid)
    assert "## Composite chain" in body
    # the links appear in the order the chain declared them
    assert f"#{b} ->" in body or f"#{b} -> #{a}" in body
    # the engagement list tags it as a chain
    eng = render_engagement(store, "demo")
    assert "chain of" in eng
