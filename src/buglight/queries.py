"""Read-side of the store: one query layer, two faces (MCP tools, REST).

Every function takes an open Store and returns plain dicts/lists - the same
shapes the MCP tools and the HTTP API hand out, so the UI, the agents and the
CLI all see one contract. Reads never write; the engine's write tools are a
separate layer.
"""

from __future__ import annotations

import json

from .coldgraph import CGEdge, CGNode, ColdGraph
from .graph import Store, _norm
from .tools import wire_chars


def _payload(row) -> dict:
    try:
        return json.loads(row["payload"] or "{}")
    except (json.JSONDecodeError, KeyError, TypeError):
        return {}


def _summary(payload: dict) -> str:
    for k in ("summary", "title", "text"):
        if payload.get(k):
            return str(payload[k])
    return ""


def _localts(ts):
    """The store stamps local time (the process timezone - a project's
    [project] tz, else the system), so a timestamp is already the wall clock
    the UI, the logs and the agent read. This is the single boundary that
    would reshape it, kept as a no-op guard so the one clock stays one clock."""
    return ts


BRIEF_TEXT = 160  # one direction told apart from the others at a glance

# what the agents' brief drops from a row: clocks (the model has none to
# weigh them against) and todos (the planner's own notes - node_read has them)
_BRIEF_DROP = ("todos", "updated_at", "created_at", "heartbeat_at")


def _gist(text: str, node_id: int) -> str:
    """Agent-written row text, capped, with the cut marked: the store is the
    record and node_read #id holds the whole text. A direction needs to be
    tellable from its neighbours, not read in full - 160 is enough to."""
    text = str(text or "")
    if len(text) <= BRIEF_TEXT:
        return text
    return text[:BRIEF_TEXT].rstrip() + f" …[truncated: node #{node_id}]"


def _as_brief(rows: list[dict]) -> list[dict]:
    """The agents' face of a row list: _BRIEF_DROP keys out, text gisted.
    Human steering (hints) never comes through here - the operator's words
    ride whole."""
    return [
        {
            k: (_gist(v, r["id"]) if k == "text" else v)
            for k, v in r.items()
            if k not in _BRIEF_DROP
        }
        for r in rows
    ]


def _collapse(rows: list[dict], seen: list[dict]) -> tuple[list[dict], list[int]]:
    """A reader already briefed on these rows gets only what changed; the
    rest collapses to ids. What is missing here is not lost - it is still
    standing in the brief it was given."""
    was = {r.get("id"): r for r in seen}
    changed: list[dict] = []
    same: list[int] = []
    for r in rows:
        if was.get(r.get("id")) == r:
            same.append(r["id"])
        else:
            changed.append(r)
    return changed, same


# ------------------------------------------------------- cold digests (read)

# How many digest bodies the brief carries; older ones come back as bare ids
# (read any of them via node_read) so the cold region's exit stays bounded.
COLD_DIGESTS_CAP = 15


def cold_graph(store: Store) -> ColdGraph:
    """The cold-digest view of the exploration graph (see coldgraph.py):
    kinds, states and causality edges, nothing else."""
    nodes = [
        CGNode(int(r["id"]), r["kind"], r["state"])
        for r in store.db.execute("SELECT id, kind, state FROM node")
    ]
    edges = [
        CGEdge(int(r["src_id"]), r["rel"], int(r["dst_id"]))
        for r in store.db.execute("SELECT src_id, rel, dst_id FROM edge")
    ]
    return ColdGraph(nodes, edges)


def folded_cold(store: Store) -> set[int]:
    """Node ids hidden inside an active digest AND still cold. The render-
    time revival check: a covered member that became hot again (a live intent
    derived from it) must reappear - so a member folds out of the flat lists
    only when it is covered and cold."""
    covered = store.covered_members()
    if not covered:
        return set()
    hot = cold_graph(store).hot_set()
    return {nid for nid in covered if nid not in hot}


def cold_digests(
    store: Store, cap: int = COLD_DIGESTS_CAP
) -> tuple[list[dict], list[int]]:
    """The folded cold region's digest bodies, newest-member first, capped at
    `cap`; older digests are returned as bare ids (expandable via node_read).
    Returns (shown, more_ids)."""
    rows = store.db.execute(
        "SELECT n.id, n.payload, MAX(e.dst_id) AS newest FROM node n "
        "JOIN edge e ON e.src_id = n.id AND e.rel='covers' "
        "WHERE n.kind='digest' AND n.state='active' "
        "GROUP BY n.id ORDER BY newest DESC"
    ).fetchall()
    shown: list[dict] = []
    more: list[int] = []
    for r in rows:
        p = _payload(r)
        ids = p.get("member_ids") or {}
        item = {
            "id": int(r["id"]),
            "body": p.get("body", ""),
            "member_count": len(ids.get("facts", [])) + len(ids.get("intents", [])),
        }
        if len(shown) < cap:
            shown.append(item)
        else:
            more.append(int(r["id"]))
    return shown, more


# ---------------------------------------------------------------- overviews


def overview(
    store: Store, name: str = "", brief: bool = False, baseline: dict | None = None
) -> dict:
    """The one call that replaces a page of reads.

    brief=True is the planner/worker shape: goals, live work, the last facts
    and findings, open hypotheses - enough to act without reading traces.
    Agent-written rows read as gists (the cut is marked; node_read holds the
    whole text) and clocks stay out - the model has no clock. baseline = the
    situation a reader was already briefed with: goals and hints it already
    holds collapse to as_briefed ids, and only what changed is resent.
    """
    db = store.db
    out: dict = {"project": name}

    def scalar(sql: str, params=()) -> int:
        return int(db.execute(sql, params).fetchone()[0])

    out["counts"] = {
        "assets": _counts(db, "SELECT type, COUNT(*) FROM asset GROUP BY type"),
        "intents": _counts(
            db, "SELECT state, COUNT(*) FROM node WHERE kind='intent' GROUP BY state"
        ),
        "findings": _counts(
            db, "SELECT state, COUNT(*) FROM node WHERE kind='finding' GROUP BY state"
        ),
        "facts": scalar("SELECT COUNT(*) FROM node WHERE kind='fact'"),
        "coverage": _counts(
            db, "SELECT outcome, COUNT(*) FROM coverage GROUP BY outcome"
        ),
        "traffic": scalar("SELECT COUNT(*) FROM traffic"),
    }

    out["goals"] = [
        {
            "id": int(r["id"]),
            "state": r["state"],
            "text": _summary(_payload(r)),
            "todos": _payload(r).get("todos", []),
            "updated_at": r["updated_at"],
        }
        for r in db.execute(
            "SELECT id, state, payload, updated_at FROM node WHERE kind='goal' "
            "ORDER BY id"
        )
    ]

    # Hints steer as long as they are active. The planner/worker brief (and
    # anything else calling brief=True) only ever sees active hints - a
    # closed one is history for the human, not steering. The full view
    # (the UI) keeps them all, like goals.
    out["hints"] = [
        {
            "id": int(r["id"]),
            "state": r["state"],
            "text": _payload(r).get("text", ""),
            "context": _payload(r).get("context", ""),
            "created_at": _localts(r["created_at"]),
        }
        for r in db.execute(
            "SELECT id, state, payload, created_at FROM node WHERE kind='hint' "
            + ("AND state='active' " if brief else "")
            + "ORDER BY CASE state WHEN 'active' THEN 0 ELSE 1 END, id DESC "
            "LIMIT 20"
        )
    ]

    out["frontier"] = [
        {
            "id": int(r["id"]),
            "text": _summary(_payload(r)),
            "priority": int(r["priority"]),
            "created_at": _localts(r["created_at"]),
        }
        for r in db.execute(
            "SELECT id, payload, priority, created_at FROM node "
            "WHERE kind='intent' AND state='open' "
            "ORDER BY priority DESC, id LIMIT 20"
        )
    ]

    out["running"] = [
        {
            "id": int(r["id"]),
            "text": _summary(_payload(r)),
            "owner": r["owner"],
            "heartbeat_at": _localts(r["heartbeat_at"]),
        }
        for r in db.execute(
            "SELECT id, payload, owner, heartbeat_at FROM node "
            "WHERE kind='intent' AND state='running' ORDER BY id"
        )
    ]

    # The brief is the agents' face: what is folded into a cold digest and
    # still cold shows through cold_digests below, not as loose rows. The
    # full (UI) view keeps every row - the human's window never hides one.
    folded = folded_cold(store) if brief else set()

    out["open_hypotheses"] = [
        {"id": int(r["id"]), **_payload(r)}
        for r in db.execute(
            "SELECT id, payload FROM node WHERE kind='fact' "
            "AND json_extract(payload, '$.subtype')='hypothesis' "
            "AND json_extract(payload, '$.status')='open' "
            "ORDER BY id DESC LIMIT 20"
        )
        if int(r["id"]) not in folded
    ]

    if brief:
        out["goals"] = _as_brief(out["goals"])
        out["hints"] = [
            {k: v for k, v in h.items() if k != "created_at"} for h in out["hints"]
        ]
        out["frontier"] = _as_brief(out["frontier"])
        out["running"] = _as_brief(out["running"])
        out["open_hypotheses"] = [
            {"id": h["id"], "text": _gist(_summary(h), h["id"])}
            for h in out["open_hypotheses"]
        ]
        if not out["open_hypotheses"]:
            del out["open_hypotheses"]  # an empty section is not a section
        out["last_findings"] = _as_brief(_node_summaries(db, "finding", 5))
        out["last_facts"] = _as_brief(
            [f for f in _node_summaries(db, "fact", 20) if f["id"] not in folded][:5]
        )
        # cold-digest: the folded cold region reads as digest bodies here,
        # not as a pile of rows (the rows are still one node_read away)
        shown, more = cold_digests(store)
        if shown:
            out["cold_digests"] = shown
        if more:
            out["cold_digests_more"] = more
        # the negative space of the ledger: what is still unexamined. The
        # planner cannot close a gap it cannot see.
        gaps = coverage_gaps(store)
        if gaps:
            out["coverage_gaps"] = gaps[:10]
        if baseline is not None:
            # the reader holds the standing rows already; the surface area
            # of a refresh is what moved, not the world entire
            out["goals"], gone = _collapse(out["goals"], baseline.get("goals") or [])
            out["hints"], gone_h = _collapse(out["hints"], baseline.get("hints") or [])
            out["as_briefed"] = {"goals": gone, "hints": gone_h}
        return out

    out["findings"] = [
        {
            "id": int(r["id"]),
            "title": r["title"],
            "class": r["class"],
            "severity": r["severity"],
            "cvss_score": r["cvss_score"],
            "verification": r["verification"] or "unverified",
            "triage": r["triage"] or "confirmed",
            "composite": bool(r["composite"]),
            "state": r["state"],
            "created_at": _localts(r["created_at"]),
        }
        for r in db.execute(
            "SELECT id, title, class, severity, cvss_score, verification, "
            "triage, composite, state, created_at FROM finding ORDER BY "
            "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
            "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id"
        )
    ]
    out["coverage_gaps"] = coverage_gaps(store)
    out["recent_activity"] = activity(store, limit=15)
    return out


def _counts(db, sql: str) -> dict:
    return {str(k): int(v) for k, v in db.execute(sql).fetchall()}


def _node_summaries(db, kind: str, limit: int) -> list[dict]:
    return [
        {
            "id": int(r["id"]),
            "state": r["state"],
            "text": _summary(_payload(r)),
            "created_at": _localts(r["created_at"]),
        }
        for r in db.execute(
            "SELECT id, state, payload, created_at FROM node WHERE kind=? "
            "ORDER BY id DESC LIMIT ?",
            (kind, limit),
        )
    ]


# ------------------------------------------------------------------- detail


def node_detail(store: Store, node_id: int) -> dict:
    """One node with its lineage: parents (what it derived from), yields (what
    it produced), anchored assets, evidence and coverage rows."""
    db = store.db
    row = db.execute("SELECT * FROM node WHERE id=?", (node_id,)).fetchone()
    if row is None:
        raise LookupError(f"no node {node_id}")
    out = {
        "id": int(row["id"]),
        "kind": row["kind"],
        "state": row["state"],
        "payload": _payload(row),
        "priority": int(row["priority"]),
        "owner": row["owner"],
        "blocked_reason": row["blocked_reason"],
        "created_at": _localts(row["created_at"]),
        "updated_at": row["updated_at"],
        "completed_at": row["completed_at"],
    }

    def neighbor(nid: int) -> dict:
        n = db.execute(
            "SELECT id, kind, state, payload FROM node WHERE id=?", (nid,)
        ).fetchone()
        return {
            "id": nid,
            "kind": n["kind"] if n else "?",
            "state": n["state"] if n else "?",
            "text": _summary(_payload(n)) if n else "",
        }

    out["parents"] = [
        {"rel": r["rel"], **neighbor(int(r["src_id"]))}
        for r in db.execute(
            "SELECT src_id, rel FROM edge WHERE dst_id=? AND rel<>'covers'",
            (node_id,),
        )
    ]
    out["yields"] = [
        {"rel": r["rel"], **neighbor(int(r["dst_id"]))}
        for r in db.execute(
            "SELECT dst_id, rel FROM edge WHERE src_id=? AND rel<>'covers'",
            (node_id,),
        )
    ]
    if row["kind"] == "digest":
        # the exit from the folded cold region: the digest body plus its
        # members - each one still readable whole, nothing was destroyed
        p = _payload(row)
        out["body"] = p.get("body", "")
        out["generation"] = p.get("generation", 1)
        out["members"] = [neighbor(m) for m in store.digest_members(node_id)]
        out["anchors"] = [neighbor(a) for a in (p.get("anchor_ids") or [])]
    out["assets"] = [
        {"id": int(r["id"]), "type": r["type"], "key": r["key"]}
        for r in db.execute(
            "SELECT a.id, a.type, a.key FROM asset a "
            "JOIN anchor n ON n.asset_id=a.id WHERE n.node_id=?",
            (node_id,),
        )
    ]
    out["evidence"] = [
        {
            "id": int(r["id"]),
            "kind": r["kind"],
            "ref": r["ref"],
            "quote": r["quote"],
            "created_at": _localts(r["created_at"]),
        }
        for r in db.execute("SELECT * FROM evidence WHERE node_id=?", (node_id,))
    ]
    out["coverage"] = [
        {
            "id": int(r["id"]),
            "surface": r["surface"],
            "risk_area": r["risk_area"],
            "outcome": r["outcome"],
            "evidence": r["evidence"],
            "reason": r["reason"],
        }
        for r in db.execute("SELECT * FROM coverage WHERE intent_id=?", (node_id,))
    ]
    out["retests"] = [
        {
            "id": int(r["id"]),
            "state": r["state"],
            "summary": r["summary"],
            "evidence": r["evidence"],
            "verification_level": r["verification_level"],
            "created_by": r["created_by"],
            "created_at": _localts(r["created_at"]),
            "verdict_set_at": r["verdict_set_at"],
        }
        for r in db.execute(
            "SELECT * FROM retest WHERE finding_id=? ORDER BY id", (node_id,)
        )
    ]
    return out


def findings(store: Store, state: str = "") -> list[dict]:
    sql = (
        "SELECT id, title, class, severity, cvss_vector, cvss_score, "
        "confidence, proof_basis, verification, verification_level, "
        "triage, composite, chain, state, created_at FROM finding"
    )
    params: tuple = ()
    if state:
        sql += " WHERE state=?"
        params = (state,)
    sql += (
        " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
        "WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id"
    )
    return [
        {
            "id": int(r["id"]),
            "title": r["title"],
            "class": r["class"],
            "severity": r["severity"],
            "cvss_vector": r["cvss_vector"],
            "cvss_score": r["cvss_score"],
            "confidence": r["confidence"],
            "proof_basis": r["proof_basis"],
            "verification": r["verification"] or "unverified",
            "verification_level": r["verification_level"],
            "triage": r["triage"] or "confirmed",
            "composite": bool(r["composite"]),
            "chain": json.loads(r["chain"]) if r["chain"] else [],
            "state": r["state"],
            "created_at": _localts(r["created_at"]),
        }
        for r in store.db.execute(sql, params)
    ]


def assets(store: Store, type: str = "") -> list[dict]:
    sql = "SELECT * FROM asset"
    params: tuple = ()
    if type:
        sql += " WHERE type=?"
        params = (type,)
    sql += " ORDER BY id"
    return [
        {
            "id": int(r["id"]),
            "type": r["type"],
            "key": r["key"],
            "parent_id": int(r["parent_id"]) if r["parent_id"] else None,
            "data": json.loads(r["data"] or "{}"),
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
        }
        for r in store.db.execute(sql, params)
    ]


def coverage(store: Store, surface: str = "") -> list[dict]:
    sql = "SELECT * FROM coverage"
    params: tuple = ()
    if surface:
        sql += " WHERE surface LIKE ?"
        params = (f"%{surface}%",)
    sql += " ORDER BY id DESC LIMIT 200"
    out = []
    for r in store.db.execute(sql, params):
        try:
            discovery = json.loads(r["discovery"]) if r["discovery"] else None
        except (json.JSONDecodeError, TypeError):
            discovery = None
        out.append(
            {
                "id": int(r["id"]),
                "surface": r["surface"],
                "risk_area": r["risk_area"],
                "outcome": r["outcome"],
                "evidence": r["evidence"],
                "reason": r["reason"],
                "intent_id": r["intent_id"],
                "created_at": _localts(r["created_at"]),
                "exhausted": bool((discovery or {}).get("exhausted")),
                "discovery": discovery,
            }
        )
    return out


def coverage_gaps(store: Store) -> list[dict]:
    """What the ledger knows it has NOT examined.

    A coverage row records a class that was tested; this derives the
    negative space around them: risk classes a live goal obliges us to
    examine with no entry at all (an unexamined class is never a clean
    class), rows the workers themselves left at needs_follow_up, and
    classes whose rows are all clean but whose route space was never
    enumerated (the discovery gate: clean results without an exhaustion
    claim prove less than they read). The report prints these so an
    incomplete hunt can never render as a complete one."""
    gaps: list[dict] = []
    for r in store.db.execute(
        "SELECT id, surface, risk_area FROM coverage "
        "WHERE outcome='needs_follow_up' ORDER BY id"
    ):
        gaps.append(
            {
                "kind": "needs_follow_up",
                "coverage_id": int(r["id"]),
                "surface": r["surface"],
                "risk_area": r["risk_area"],
            }
        )
    recorded: dict[str, list] = {
        _norm(str(r["risk_area"])): []
        for r in store.db.execute("SELECT DISTINCT risk_area FROM coverage")
    }
    for r in store.db.execute("SELECT risk_area, outcome, discovery FROM coverage"):
        recorded[_norm(str(r["risk_area"]))].append(r)
    clean = ("no_issue_found", "ruled_out")
    for g in store.db.execute(
        "SELECT id, payload FROM node WHERE kind='goal' AND state='open' ORDER BY id"
    ):
        for rc in _payload(g).get("risk_classes") or []:
            rows = recorded.get(_norm(str(rc)))
            if not rows:
                gaps.append(
                    {
                        "kind": "unrecorded_risk_class",
                        "risk_class": rc,
                        "goal_id": int(g["id"]),
                    }
                )
                continue
            # a class whose rows are all clean still owes its route space:
            # without an enumeration claim (the discovery gate) the surface
            # must not read as done
            exhausted = False
            for r in rows:
                try:
                    exhausted = exhausted or bool(
                        (json.loads(r["discovery"] or "{}")).get("exhausted")
                    )
                except (json.JSONDecodeError, TypeError):
                    pass
            if all(r["outcome"] in clean for r in rows) and not exhausted:
                gaps.append(
                    {
                        "kind": "enumeration_unproven",
                        "risk_class": rc,
                        "goal_id": int(g["id"]),
                    }
                )
    return gaps


def traffic_search(
    store: Store, url: str = "", host: str = "", limit: int = 20
) -> list[dict]:
    limit = max(1, min(int(limit), 200))
    sql = (
        "SELECT id, asset_id, intent_id, actor, method, url, host, status, "
        "resp_len, mime, duration_ms, created_at FROM traffic"
    )
    where, params = [], []
    if url:
        where.append("url LIKE ?")
        params.append(f"%{url}%")
    if host:
        where.append("host=?")
        params.append(host)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return [
        {
            "id": int(r["id"]),
            "asset_id": r["asset_id"],
            "intent_id": r["intent_id"],
            "actor": r["actor"],
            "method": r["method"],
            "url": r["url"],
            "host": r["host"],
            "status": r["status"],
            "resp_len": r["resp_len"],
            "mime": r["mime"],
            "duration_ms": r["duration_ms"],
            "created_at": _localts(r["created_at"]),
        }
        for r in store.db.execute(sql, tuple(params))
    ]


def traffic_exchange(store: Store, tid: int, body_limit: int = 100_000) -> dict | None:
    """One captured exchange in full - headers and bodies on both sides.
    The operator's eye on the wire (UI expand row); the bodies come from the
    blob store, each capped at body_limit with a truncation flag."""
    row = store.db.execute("SELECT * FROM traffic WHERE id=?", (tid,)).fetchone()
    if row is None:
        return None
    out = dict(row)
    out["created_at"] = _localts(out["created_at"])
    base = store.path.parent / "blobs"
    for side in ("req", "resp"):
        try:
            out[f"{side}_headers"] = json.loads(out.get(f"{side}_headers") or "{}")
        except (json.JSONDecodeError, TypeError):
            out[f"{side}_headers"] = {}
        body, truncated = "", False
        sha = out.get(f"{side}_body_sha")
        blob = (
            store.db.execute("SELECT path FROM blob WHERE sha=?", (sha,)).fetchone()
            if sha
            else None
        )
        if blob is not None:
            try:
                data = (base / blob["path"]).read_bytes()
            except OSError:
                data = b""
            truncated = len(data) > body_limit
            body = data[:body_limit].decode("utf-8", "replace")
        out[f"{side}_body"] = body
        out[f"{side}_truncated"] = truncated
    return out


def facts(store: Store, q: str = "", limit: int = 50) -> list[dict]:
    """The tour's consolidated observations, newest first - the human's
    view of what the run has learned. q matches summary/detail; the full
    node (lineage, evidence, anchored assets) is one node_detail away."""
    limit = max(1, min(int(limit), 500))
    sql = (
        "SELECT n.id, n.payload, n.created_at, e.src_id AS intent_id "
        "FROM node n "
        "LEFT JOIN edge e ON e.dst_id = n.id AND e.rel = 'yields' "
        "WHERE n.kind = 'fact'"
    )
    params: list = []
    if q:
        sql += " AND n.payload LIKE ?"
        params.append(f"%{q}%")
    sql += " ORDER BY n.id DESC LIMIT ?"
    params.append(limit)
    out = []
    for r in store.db.execute(sql, tuple(params)):
        p = _payload(r)
        out.append(
            {
                "id": int(r["id"]),
                "summary": p.get("summary", ""),
                "detail": p.get("detail", ""),
                "source": p.get("source", ""),
                "confidence": p.get("confidence", ""),
                "intent_id": r["intent_id"],
                "created_at": _localts(r["created_at"]),
            }
        )
    return out


def graph_map(store: Store) -> dict:
    """The whole graph as nodes and edges for the map view - kind, label and
    state per node, rel per edge, asset anchors as edges. The physics is the
    UI's problem; this hands over the shape and nothing else."""
    nodes = []
    for r in store.db.execute("SELECT id, kind, state, payload FROM node"):
        nodes.append(
            {
                "key": f"n{r['id']}",
                "id": int(r["id"]),
                "kind": r["kind"],
                "state": r["state"],
                "label": _summary(_payload(r)),
            }
        )
    for r in store.db.execute("SELECT id, type, key FROM asset"):
        nodes.append(
            {
                "key": f"a{r['id']}",
                "id": int(r["id"]),
                "kind": "asset",
                "state": r["type"],
                "label": r["key"],
            }
        )
    edges = [
        {"src": f"n{r['src_id']}", "dst": f"n{r['dst_id']}", "rel": r["rel"]}
        for r in store.db.execute("SELECT src_id, dst_id, rel FROM edge")
    ]
    edges += [
        {"src": f"n{r['node_id']}", "dst": f"a{r['asset_id']}", "rel": "anchors"}
        for r in store.db.execute("SELECT node_id, asset_id FROM anchor")
    ]
    return {"nodes": nodes, "edges": edges}


def activity(store: Store, limit: int = 20) -> list[dict]:
    limit = max(1, min(int(limit), 200))
    return [
        {
            "id": int(r["id"]),
            "run_id": r["run_id"],
            "node_id": r["node_id"],
            "actor": r["actor"],
            "kind": r["kind"],
            "summary": r["summary"],
            "created_at": _localts(r["created_at"]),
        }
        for r in store.db.execute(
            "SELECT id, run_id, node_id, actor, kind, summary, created_at "
            "FROM activity ORDER BY id DESC LIMIT ?",
            (limit,),
        )
    ]


def llm_calls(store: Store, limit: int = 50) -> list[dict]:
    """What the model was shown and what it did, newest first. Metering
    always records the shape of every call (latency, tokens, status); the
    exchange text itself is kept only when the tour ran with llm trace."""
    limit = max(1, min(int(limit), 200))
    return [
        {
            "id": int(r["id"]),
            "run_id": r["run_id"],
            "actor": r["actor"],
            "intent_id": r["intent_id"],
            "model": r["model"],
            "latency_ms": r["latency_ms"],
            "prompt_tokens": int(r["prompt_tokens"] or 0),
            "completion_tokens": int(r["completion_tokens"] or 0),
            "cached_tokens": int(r["cached_tokens"] or 0),
            "status": r["status"],
            "error": r["error"],
            "trace": r["trace"],
            "created_at": _localts(r["created_at"]),
        }
        for r in store.db.execute(
            "SELECT id, run_id, actor, intent_id, model, latency_ms, "
            "prompt_tokens, completion_tokens, cached_tokens, status, error, "
            "trace, created_at "
            "FROM llm_call ORDER BY id DESC LIMIT ?",
            (limit,),
        )
    ]


# ------------------------------------------------------------- llm stats

# Trace anatomy buckets: where a prompt's characters live. The question the
# stats answer is 'what is the model being fed, and which part of it grows' -
# static instructions, live history, tool output, or its own past words.
ANATOMY_BUCKETS = ("system", "user", "assistant", "tool", "schemas")


def llm_stats(store: Store, run_id: int | None = None) -> dict:
    """Spend and its anatomy, for optimization that is not blind.

    Metering alone says how much; the traces (when the tour kept them) say
    what for: per-actor spend, where prompt characters live, which tools
    return the most text, how a prompt grows turn by turn within an intent,
    and what the spend bought (records per 1k tokens). Everything degrades
    gracefully to metering-only when no trace was kept."""
    where, params = "", ()
    if run_id is not None:
        where, params = "WHERE run_id=?", (run_id,)
    rows = list(
        store.db.execute(
            f"SELECT actor, intent_id, prompt_tokens, completion_tokens, "
            f"cached_tokens, latency_ms, status, trace FROM llm_call {where}"
            f" ORDER BY id",
            params,
        )
    )

    totals = {
        "calls": len(rows),
        "prompt_tokens": sum(int(r["prompt_tokens"] or 0) for r in rows),
        "completion_tokens": sum(int(r["completion_tokens"] or 0) for r in rows),
        "cached_tokens": sum(int(r["cached_tokens"] or 0) for r in rows),
        "errors": sum(1 for r in rows if r["status"] != "ok"),
        "traced": sum(1 for r in rows if r["trace"]),
        "latency_ms_avg": 0,
    }
    lat = [int(r["latency_ms"] or 0) for r in rows if r["latency_ms"] is not None]
    totals["latency_ms_avg"] = sum(lat) // len(lat) if lat else 0

    actors: dict[str, dict] = {}
    anatomy = dict.fromkeys(ANATOMY_BUCKETS, 0)
    tools: dict[str, dict] = {}
    growth: dict[tuple, dict] = {}
    traced_prompt_tokens = 0
    for r in rows:
        a = actors.setdefault(
            r["actor"],
            {
                "actor": r["actor"],
                "calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "cached_tokens": 0,
                "latency_ms_avg": 0,
                "_lat": [],
            },
        )
        a["calls"] += 1
        a["prompt_tokens"] += int(r["prompt_tokens"] or 0)
        a["completion_tokens"] += int(r["completion_tokens"] or 0)
        a["cached_tokens"] += int(r["cached_tokens"] or 0)
        if r["latency_ms"] is not None:
            a["_lat"].append(int(r["latency_ms"]))
        g = growth.setdefault(
            (r["actor"], r["intent_id"]),
            {
                "actor": r["actor"],
                "intent_id": r["intent_id"],
                "turns": 0,
                "first_prompt_tokens": None,
                "last_prompt_tokens": 0,
            },
        )
        pt = int(r["prompt_tokens"] or 0)
        g["turns"] += 1
        if g["first_prompt_tokens"] is None:
            g["first_prompt_tokens"] = pt
        g["last_prompt_tokens"] = pt
        if not r["trace"]:
            continue
        traced_prompt_tokens += pt
        # schemas ride in every prompt but never in a trace: counted from
        # the roster the role is sent, not guessed from a remainder
        anatomy["schemas"] += wire_chars(
            "planner" if str(r["actor"]).startswith("planner") else "worker"
        )
        for role, chars in _trace_anatomy(r["trace"]).items():
            anatomy[role] += chars
        for name, (n, chars) in _trace_tools(r["trace"]).items():
            t = tools.setdefault(name, {"name": name, "calls": 0, "result_chars": 0})
            t["calls"] += n
            t["result_chars"] += chars

    for a in actors.values():
        lat_list = a.pop("_lat")
        a["latency_ms_avg"] = sum(lat_list) // len(lat_list) if lat_list else 0

    # the anatomy is measured in characters, the bill comes in tokens:
    # calibrate the conversion on this project's own traced calls instead
    # of assuming a ratio (4 chars/token over-counted schemas by ~40%)
    measured_chars = sum(anatomy.values())
    chars_per_token = (
        round(measured_chars / traced_prompt_tokens, 2) if traced_prompt_tokens else 3.0
    )

    # what the spend bought: the store's records against the tokens paid
    n_records = store.db.execute(
        "SELECT count(*) n FROM node WHERE kind IN ('fact','finding') "
        "AND state != 'deleted'"
    ).fetchone()["n"]
    n_coverage = store.db.execute("SELECT count(*) n FROM coverage").fetchone()["n"]
    spent = totals["prompt_tokens"] + totals["completion_tokens"]
    return {
        "totals": totals,
        "chars_per_token": chars_per_token,
        "actors": sorted(actors.values(), key=lambda a: -a["prompt_tokens"]),
        "anatomy": anatomy,
        "tools": sorted(tools.values(), key=lambda t: -t["result_chars"]),
        "growth": sorted(
            growth.values(), key=lambda g: (g["intent_id"] or 0, g["actor"])
        ),
        "yield": {
            "findings_facts": int(n_records),
            "coverage": int(n_coverage),
            "tokens_per_record": spent // n_records if n_records else None,
        },
    }


def _trace_anatomy(trace: str) -> dict[str, int]:
    """Characters per message role in one traced prompt, serialized the way
    they are billed. Schemas are not in the trace - llm_stats counts them
    from the roster the role was sent."""
    try:
        msgs = json.loads(trace).get("messages") or []
    except (json.JSONDecodeError, AttributeError, TypeError):
        return {}
    out = dict.fromkeys(ANATOMY_BUCKETS, 0)
    for m in msgs:
        role = m.get("role", "user")
        out[role if role in out else "user"] += len(json.dumps(m, default=str))
    return out


def _trace_tools(trace: str) -> dict[str, tuple[int, int]]:
    """Tool result size per tool name in one traced prompt: which tool's
    output is the one flooding the conversation."""
    try:
        msgs = json.loads(trace).get("messages") or []
    except (json.JSONDecodeError, AttributeError, TypeError):
        return {}
    names: dict[str, str] = {}
    out: dict[str, tuple[int, int]] = {}
    for m in msgs:
        if m.get("role") == "assistant":
            for tc in m.get("tool_calls") or []:
                fn = tc.get("function") or {}
                names[tc.get("id", "")] = fn.get("name", "?")
        elif m.get("role") == "tool":
            name = names.get(m.get("tool_call_id", ""), "?")
            n, chars = out.get(name, (0, 0))
            out[name] = (n + 1, chars + len(m.get("content") or ""))
    return out
