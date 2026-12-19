"""Reports are generated views.

A report says what is broken and what it is worth - the fix is the vendor's
job, so there is no remediation section and never will be. The body is
rendered from the store every time (Markdown is a view of db.sqlite, never
edited in place), the CVSS score comes from the vector and nothing else,
and a redaction linter marks any line that smells like a secret by kind and
line number - never by value.

Exporting writes ``reports/<slug>-v<N>.md`` into the project folder and
takes a versioned snapshot of the body in the ``report`` table.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import cvss
from .graph import Store, StoreError
from .queries import coverage_gaps

# --------------------------------------------------------------- redaction

# kind -> pattern. The linter reports (kind, line); a match never carries
# the value out of the function.
_SECRET_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("authorization", re.compile(r"authorization\s*:", re.I)),
    ("cookie", re.compile(r"\b(?:set-)?cookie\s*:", re.I)),
    ("bearer", re.compile(r"\bbearer\s+\S", re.I)),
    (
        "token",
        re.compile(
            r"\b(?:access_token|refresh_token|id_token|csrf_token"
            r"|session(?:id)?|token)\s*[=:]\s*\S",
            re.I,
        ),
    ),
    ("password", re.compile(r"\b(?:password|passwd|pwd|secret)\s*[=:]\s*\S", re.I)),
    ("api_key", re.compile(r"\b(?:api[_-]?key|x-api-key|apikey)\s*[=:]\s*\S", re.I)),
]


def lint(body: str) -> list[dict]:
    """Scan a rendered report for secret-looking lines.

    Returns one flag per hit: ``{"kind": ..., "line": n}`` - what kind of
    secret it looks like and where, never the value itself. Flags are a
    checklist for the human before submission, not a scrubber: the body is
    a generated view and stays as the store recorded it."""
    flags: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for n, line in enumerate(body.splitlines(), start=1):
        for kind, pat in _SECRET_PATTERNS:
            if pat.search(line) and (kind, n) not in seen:
                seen.add((kind, n))
                flags.append({"kind": kind, "line": n})
    return flags


# ----------------------------------------------------------------- render

_FOOTER = (
    "The CVSS score above is computed from the vector alone. This report "
    "deliberately carries no remediation advice: the fix is the vendor's job."
)


def _slug(title: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (title or "finding").lower()).strip("-")
    return s[:60] or "finding"


def render_finding(store: Store, finding_id: int) -> str:
    """One finding as a submission body, straight from the store."""
    row = store.db.execute(
        "SELECT id, state, payload, created_at, completed_at FROM node "
        "WHERE id=? AND kind='finding'",
        (finding_id,),
    ).fetchone()
    if row is None:
        raise StoreError(f"no finding #{finding_id}")
    p = json.loads(row["payload"])
    lines: list[str] = []

    title = p.get("title") or f"Finding #{finding_id}"
    lines.append(f"# {title}")
    lines.append("")

    # -- identity + worth. The score comes from the vector, never a column.
    lines.append(f"- **finding** #{finding_id} · {p.get('class') or 'unclassified'}")
    vector = (p.get("cvss_vector") or "").strip()
    if vector:
        try:
            s = cvss.evaluate(vector)
            lines.append(f"- **severity** {s.severity} - CVSS {s.score:.1f}")
            lines.append(f"- **vector** `{s.vector}`")
        except cvss.CvssError:
            lines.append(f"- **vector** `{vector}` (unparseable - no score)")
    else:
        lines.append("- **severity** not scored (no vector)")
    lines.append(
        f"- **verification** {p.get('verification', 'unverified')}"
        + (
            f" (level {p['verification_level']}/4)"
            if p.get("verification_level") is not None
            else ""
        )
        + " - machine axis"
    )
    if p.get("verification_note"):
        lines.append(f"  - {p['verification_note']}")
    lines.append(f"- **triage** {p.get('triage', 'confirmed')} - human axis")
    lines.append(f"- **recorded** {row['created_at']}")

    assets = store.db.execute(
        "SELECT a.type, a.key FROM asset a JOIN anchor n ON n.asset_id=a.id "
        "WHERE n.node_id=? ORDER BY a.id",
        (finding_id,),
    ).fetchall()
    if assets:
        targets = ", ".join(f"`{a['key']}`" for a in assets)
        lines.append(f"- **target** {targets}")
    lines.append("")

    # -- what is broken: the mechanism, as the store recorded it.
    lines.append("## What is broken")
    lines.append("")
    lines.append(p.get("detail") or "(no detail recorded)")
    lines.append("")

    # -- proof: evidence quotes with their traffic references.
    evidence = store.db.execute(
        "SELECT kind, ref, quote FROM evidence WHERE node_id=? ORDER BY id",
        (finding_id,),
    ).fetchall()
    if evidence:
        lines.append("## Proof")
        lines.append("")
        for e in evidence:
            ref = f" (traffic {e['ref']})" if e["ref"] else ""
            if e["quote"]:
                lines.append(f"- [{e['kind']}]{ref} “{e['quote']}”")
            else:
                lines.append(f"- [{e['kind']}]{ref}")
        lines.append("")

    # -- measured impact and how the proof was established. Both come from
    # the fields the writer set; the proof basis separates "I triggered it
    # and quoted the wire" from "I reasoned it out".
    impact = p.get("impact")
    if impact:
        lines.append("## Measured impact")
        lines.append("")
        lines.append(impact)
        lines.append("")
    basis = p.get("proof_basis")
    if basis:
        lines.append(f"- **proof basis** {basis}")
        lines.append("")

    # -- the chain: how this finding came to be. A composite says so up front
    # and prints its links in chain order; an ordinary finding lists its
    # lineage. Either way the score above is the end state, not a sum.
    parents = store.db.execute(
        "SELECT n.id, n.kind, n.payload FROM node n JOIN edge e ON e.src_id=n.id "
        "WHERE e.dst_id=? ORDER BY n.id",
        (finding_id,),
    ).fetchall()
    chain_order = p.get("chain") or []
    if parents or chain_order:
        by_id = {int(par["id"]): par for par in parents}
        ordered = [by_id[i] for i in chain_order if i in by_id]
        ordered += [par for par in parents if int(par["id"]) not in set(chain_order)]
        if p.get("composite"):
            lines.append("## Composite chain")
            lines.append("")
            links = " -> ".join(f"#{i}" for i in chain_order) or "(links)"
            lines.append(
                f"This finding is a chain: {links} compose into the impact above."
            )
            lines.append("")
        else:
            lines.append("## Chain")
            lines.append("")
        for par in ordered:
            pp = json.loads(par["payload"])
            text = pp.get("summary") or pp.get("title") or pp.get("text") or ""
            lines.append(
                f"- {par['kind']} #{par['id']}" + (f" - {text}" if text else "")
            )
        lines.append("")

    # -- honest negatives around the finding.
    cov = store.db.execute(
        "SELECT surface, risk_area, outcome, reason FROM coverage "
        "WHERE intent_id IN (SELECT src_id FROM edge WHERE dst_id=?) "
        "ORDER BY id",
        (finding_id,),
    ).fetchall()
    if cov:
        lines.append("## Coverage notes")
        lines.append("")
        for c in cov:
            note = f" ({c['reason']})" if c["reason"] else ""
            lines.append(
                f"- {c['risk_area']} on `{c['surface']}`: {c['outcome']}{note}"
            )
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(_FOOTER)
    return "\n".join(lines)


def render_engagement(store: Store, project_name: str) -> str:
    """The whole engagement as one document: scope, goals, findings,
    coverage. Generated view - same rules as a single finding."""
    lines = [f"# {project_name} - engagement report", ""]

    goals = store.db.execute(
        "SELECT payload, state FROM node WHERE kind='goal' ORDER BY id"
    ).fetchall()
    if goals:
        lines.append("## Goals")
        lines.append("")
        for g in goals:
            gp = json.loads(g["payload"])
            lines.append(f"- [{g['state']}] {gp.get('text', '')}")
        lines.append("")

    findings = store.db.execute(
        "SELECT id, payload FROM node WHERE kind='finding' ORDER BY id"
    ).fetchall()
    lines.append(f"## Findings ({len(findings)})")
    lines.append("")
    if not findings:
        lines.append("No findings recorded.")
        lines.append("")
    for f in findings:
        fp = json.loads(f["payload"])
        vector = (fp.get("cvss_vector") or "").strip()
        score = ""
        if vector:
            try:
                s = cvss.evaluate(vector)
                score = f" - CVSS {s.score:.1f} ({s.severity})"
            except cvss.CvssError:
                score = " - vector unparseable"
        chain = fp.get("chain") or []
        tag = (
            " - chain of " + "+".join(f"#{i}" for i in chain)
            if fp.get("composite") and chain
            else ""
        )
        lines.append(
            f"- **#{f['id']}** {fp.get('title', '')}{score} "
            f"[{fp.get('verification', 'unverified')}]{tag}"
        )
    lines.append("")

    cov = store.db.execute(
        "SELECT surface, risk_area, outcome, discovery FROM coverage ORDER BY id"
    ).fetchall()
    if cov:
        lines.append("## Coverage ledger")
        lines.append("")
        for c in cov:
            line = f"- {c['risk_area']} on `{c['surface']}`: {c['outcome']}"
            try:
                disc = json.loads(c["discovery"]) if c["discovery"] else {}
            except (json.JSONDecodeError, TypeError):
                disc = {}
            if disc.get("exhausted"):
                steps = [str(x) for x in disc.get("artifact") or []]
                line += (
                    " - route space exhausted (enumerated: "
                    + "; ".join(steps[:3])
                    + ")"
                )
            lines.append(line)
        lines.append("")

    # -- completeness: the negative space of the ledger. An honest gap is
    # printed, never silently dropped: an incomplete hunt must not render
    # as a complete one.
    lines.append("## Completeness")
    lines.append("")
    last_run = store.db.execute(
        "SELECT state, started_at, ended_at FROM run ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if last_run is not None:
        lines.append(
            f"- last tour: {last_run['state']} (started {last_run['started_at']}, "
            f"ended {last_run['ended_at'] or '-'})"
        )
        if last_run["state"] != "done":
            lines.append(
                f"- this engagement ended by {last_run['state']}: the ledger above "
                "lists what was examined before it ended, never what is safe"
            )
    gaps = coverage_gaps(store)
    if gaps:
        lines.append("- open gaps:")
        for g in gaps:
            if g["kind"] == "needs_follow_up":
                lines.append(
                    f"  - needs follow-up: {g['risk_area']} on `{g['surface']}` "
                    f"(coverage #{g['coverage_id']})"
                )
            elif g["kind"] == "enumeration_unproven":
                lines.append(
                    f"  - route space unenumerated: {g['risk_class']} - clean "
                    f"results recorded, but no enumeration of what was searched "
                    f"(declared on goal #{g['goal_id']})"
                )
            else:
                lines.append(
                    f"  - unexamined risk class: {g['risk_class']} "
                    f"(declared on goal #{g['goal_id']})"
                )
    else:
        lines.append(
            "- every risk class declared on an open goal has at least one "
            "coverage entry (examined - not necessarily clean)"
        )
    lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(_FOOTER)
    return "\n".join(lines)


# ------------------------------------------------------------------ export


def export(
    store: Store,
    reports_dir: Path,
    node_id: int | None,
    body: str,
    actor: str = "human",
    title: str = "",
) -> dict:
    """Snapshot the body, lint it, write the submission file.

    ``node_id=None`` is the engagement summary - its own version line. The
    table row is the versioned source of the export; the .md file is
    its generated view in ``reports/``. Flags travel with the row so a
    later reader sees what was flagged at export time."""
    flags = lint(body)
    where = "node_id IS NULL" if node_id is None else "node_id=?"
    params: tuple = () if node_id is None else (node_id,)
    cur = store.db.execute(
        f"SELECT COALESCE(MAX(version), 0) FROM report WHERE {where}", params
    )
    version = int(cur.fetchone()[0]) + 1
    cur = store.db.execute(
        "INSERT INTO report (node_id, version, body, state, flags) "
        "VALUES (?, ?, ?, 'exported', ?)",
        (node_id, version, body, json.dumps(flags)),
    )
    store.db.commit()

    if node_id is not None:
        node = store.db.execute(
            "SELECT payload FROM node WHERE id=?", (node_id,)
        ).fetchone()
        title = (
            json.loads(node["payload"]).get("title") if node else None
        ) or f"node-{node_id}"
    slug = title or "engagement-summary"
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"{_slug(slug)}-v{version}.md"
    path.write_text(body + "\n", encoding="utf-8")
    return {
        "id": int(cur.lastrowid),
        "node_id": node_id,
        "version": version,
        "path": str(path),
        "flags": flags,
        "state": "exported",
    }


def list_exports(store: Store) -> list[dict]:
    """Every exported submission, newest first - the reports shelf."""
    rows = store.db.execute(
        "SELECT r.id, r.node_id, r.version, r.state, r.flags, r.created_at, "
        "r.body, n.kind, n.payload FROM report r "
        "LEFT JOIN node n ON n.id=r.node_id "
        "ORDER BY r.id DESC"
    ).fetchall()
    out: list[dict] = []
    for r in rows:
        payload = json.loads(r["payload"]) if r["payload"] else {}
        title = payload.get("title")
        if not title:
            # the engagement document names itself in its first heading
            first = next(
                (ln for ln in (r["body"] or "").splitlines() if ln.startswith("# ")), ""
            )
            title = first[2:].strip() or "engagement summary"
        out.append(
            {
                "id": r["id"],
                "node_id": r["node_id"],
                "version": r["version"],
                "state": r["state"],
                "flags": json.loads(r["flags"]),
                "created_at": r["created_at"],
                "kind": r["kind"] or "engagement",
                "title": title,
            }
        )
    return out
