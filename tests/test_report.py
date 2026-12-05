"""Reports are generated views (METHOD.md / DESIGN.md).

What is tested here is the discipline around the body: the CVSS score comes
from the vector and nothing else, there is no remediation section (the fix
is the vendor's job), the redaction linter reports kind + line and never a
value, and export versions the snapshot and writes the submission file."""

import json

import pytest

from buglight import cvss, report
from buglight.graph import Store, StoreError


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "db.sqlite")
    yield s
    s.close()


def mk_finding(store, **payload):
    p = {
        "title": "IDOR on /orders/{id}",
        "class": "idor",
        "detail": "Sequential ids return other tenants' orders.",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 9.9,  # a stale/lying column — the vector must win
        "severity": "critical",  # ...and so must the vector's band
        "impact": "3 of 20 sampled ids returned other-tenant rows.",
        "verification": "verified",
        "verification_level": 3,
        "triage": "confirmed",
    }
    p.update(payload)
    return store.add_node("finding", "confirmed", p)


# ----------------------------------------------------------------- content


def test_score_comes_from_the_vector_not_the_column(store):
    fid = mk_finding(store)
    body = report.render_finding(store, fid)
    s = cvss.evaluate("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N")
    assert f"CVSS {s.score:.1f}" in body  # 6.5, not the 9.9 column
    assert "9.9" not in body
    assert f"**severity** {s.severity}" in body  # medium, not critical
    assert "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" in body


def test_report_carries_no_remediation(store):
    fid = mk_finding(store)
    body = report.render_finding(store, fid)
    assert "remediation" in body.lower()  # the disclaimer says why
    for word in ("how to fix", "you should", "recommend", "patch by"):
        assert word not in body.lower()


def test_body_has_the_proof_and_the_axes(store):
    fid = mk_finding(store)
    store.db.execute(
        "INSERT INTO evidence (node_id, kind, ref, quote) "
        "VALUES (?, 'traffic', '12', 'other-tenant row')",
        (fid,),
    )
    body = report.render_finding(store, fid)
    assert "other-tenant row" in body and "traffic 12" in body
    assert "**verification** verified (level 3/4) — machine axis" in body
    assert "**triage** confirmed — human axis" in body
    assert "3 of 20 sampled ids" in body  # measured impact
    assert "Sequential ids return" in body  # what is broken


def test_unscored_finding_is_honest(store):
    fid = mk_finding(store, cvss_vector="", cvss_score=None, severity=None)
    body = report.render_finding(store, fid)
    assert "not scored (no vector)" in body


def test_unparseable_vector_scores_nothing(store):
    fid = mk_finding(store, cvss_vector="AV:N/whatever")
    body = report.render_finding(store, fid)
    assert "unparseable — no score" in body
    assert "9.9" not in body


def test_export_of_nothing_is_refused(store):
    with pytest.raises(StoreError, match="no finding"):
        report.render_finding(store, 42)


# -------------------------------------------------------------------- lint


def test_linter_flags_kind_and_line_never_values(store):
    body = "\n".join(
        [
            "clean line",
            "Authorization: Bearer sk-supersecretvalue",
            "Set-Cookie: session=abc123def",
            "api_key=live-KEY-42",
            "password=hunter2",
            "another clean line",
        ]
    )
    flags = report.lint(body)
    kinds = {(f["kind"], f["line"]) for f in flags}
    assert ("authorization", 2) in kinds
    assert ("cookie", 3) in kinds
    assert ("api_key", 4) in kinds
    assert ("password", 5) in kinds
    # the values never leave the linter
    flat = json.dumps(flags)
    for secret in ("sk-supersecretvalue", "abc123def", "live-KEY-42", "hunter2"):
        assert secret not in flat


def test_linter_is_quiet_on_clean_text():
    assert report.lint("the request returned 200 with a reflected marker") == []


# ------------------------------------------------------------------ export


def test_export_writes_versions_and_snapshots(store, tmp_path):
    fid = mk_finding(store)
    out1 = report.export(
        store, tmp_path / "reports", fid, report.render_finding(store, fid)
    )
    out2 = report.export(
        store, tmp_path / "reports", fid, report.render_finding(store, fid)
    )
    assert out1["version"] == 1 and out2["version"] == 2
    p1 = tmp_path / "reports" / "idor-on-orders-id-v1.md"
    p2 = tmp_path / "reports" / "idor-on-orders-id-v2.md"
    assert p1.read_text().startswith("# IDOR on /orders/{id}")
    assert p2.exists()
    rows = store.db.execute(
        "SELECT version, state, flags FROM report WHERE node_id=? ORDER BY version",
        (fid,),
    ).fetchall()
    assert [dict(r)["state"] for r in rows] == ["exported", "exported"]


def test_export_flags_travel_with_the_row(store, tmp_path):
    fid = mk_finding(store)
    body = report.render_finding(store, fid) + "\nAuthorization: Bearer sk-1"
    out = report.export(store, tmp_path / "reports", fid, body)
    assert any(f["kind"] == "authorization" for f in out["flags"])
    row = store.db.execute(
        "SELECT flags FROM report WHERE id=?", (out["id"],)
    ).fetchone()
    assert "sk-1" not in row["flags"]  # never the value
    assert "authorization" in row["flags"]


def test_engagement_summary_lists_findings(store):
    f1 = mk_finding(store)
    f2 = mk_finding(
        store,
        title="Reflected XSS in search",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    )
    body = report.render_engagement(store, "lab")
    assert f"**#{f1}** IDOR on /orders/{{id}}" in body
    assert f"**#{f2}** Reflected XSS in search" in body
    assert "remediation" in body.lower()  # disclaimer present


# ------------------------------------------- engagement export + shelf


def test_engagement_export_versions_on_its_own_line(store, tmp_path):
    fid = mk_finding(store)
    body = report.render_engagement(store, "lab")
    out = report.export(
        store, tmp_path / "reports", None, body, title="lab engagement summary"
    )
    f_out = report.export(
        store, tmp_path / "reports", fid, report.render_finding(store, fid)
    )
    assert out["node_id"] is None and out["version"] == 1
    assert f_out["version"] == 1  # its own version line
    again = report.export(
        store, tmp_path / "reports", None, body, title="lab engagement summary"
    )
    assert again["version"] == 2
    assert (tmp_path / "reports" / "lab-engagement-summary-v2.md").exists()


def test_export_shelf_lists_both_kinds(store, tmp_path):
    fid = mk_finding(store)
    report.export(store, tmp_path / "reports", fid, report.render_finding(store, fid))
    report.export(
        store,
        tmp_path / "reports",
        None,
        report.render_engagement(store, "lab"),
        title="lab engagement summary",
    )
    rows = report.list_exports(store)
    assert len(rows) == 2
    kinds = {r["kind"] for r in rows}
    assert kinds == {"finding", "engagement"}
    eng = next(r for r in rows if r["kind"] == "engagement")
    assert eng["title"] == "lab — engagement report"
    assert eng["node_id"] is None


def test_migration_carries_old_report_rows(tmp_path):
    # a store made before engagement exports: report.node_id NOT NULL
    import sqlite3

    from buglight.graph import SCHEMA, Store

    db = sqlite3.connect(tmp_path / "db.sqlite")
    db.executescript(SCHEMA.read_text())  # as it stands today…
    db.execute("DROP TABLE report")  # …then downgrade report
    db.executescript(
        "CREATE TABLE report ("
        " id INTEGER PRIMARY KEY,"
        " node_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,"
        " version INTEGER NOT NULL,"
        " body TEXT NOT NULL,"
        " state TEXT NOT NULL DEFAULT 'draft'"
        "  CHECK (state IN ('draft','exported')),"
        " flags TEXT NOT NULL DEFAULT '[]',"
        " created_at TEXT NOT NULL DEFAULT (datetime('now')),"
        " UNIQUE (node_id, version));"
    )
    node_id = db.execute(
        "INSERT INTO node (kind, state, payload) VALUES ('finding', 'confirmed', '{}')"
    ).lastrowid
    db.execute(
        "INSERT INTO report (node_id, version, body, state)"
        " VALUES (?, 1, 'old body', 'exported')",
        (node_id,),
    )
    db.commit()
    db.close()
    s = Store(tmp_path / "db.sqlite")
    try:
        rows = s.db.execute("SELECT node_id, version, body FROM report").fetchall()
        assert [(r["node_id"], r["version"], r["body"]) for r in rows] == [
            (node_id, 1, "old body")
        ]
        # and an engagement export now fits
        s.db.execute(
            "INSERT INTO report (node_id, version, body, state)"
            " VALUES (NULL, 1, 'engagement', 'exported')"
        )
        s.db.commit()
    finally:
        s.close()
