"""The two graphs: assets (what exists) and exploration (what was tried).

Everything here is plain SQLite over the project's own file. The write-back
discipline from docs/DESIGN.md is enforced in these functions, not in a prompt:
a duplicate finding is refused here, a finding without evidence is refused here.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path

SCHEMA = Path(__file__).with_name("schema.sql")

# The schema script runs on every connection open, and a project meets many
# Stores in its life (project.store() builds one per call). The per-instance
# conn lock cannot serialize two instances running the script at once - and
# the script drops and recreates the finding view - so schema init is
# serialized process-wide. Two processes sharing one store file are still
# on their own, hence the view's IF NOT EXISTS in the script itself.
_SCHEMA_INIT = threading.Lock()


def _wal(conn: sqlite3.Connection) -> None:
    """A journal-mode change ignores the busy handler - a concurrent opener
    or reader makes it fail outright. Retry until the conversion lands; the
    mode is a property of the file, so this happens once per store."""
    for _ in range(500):
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError:
            time.sleep(0.01)
    conn.execute("PRAGMA journal_mode=WAL")  # give up: let the error stand


# How long an intent claim survives without a heartbeat. A worker that dies
# mid-intent does not wedge the direction: the sweeper reopens it.
CLAIM_TTL_SECONDS = 90

# The outcomes coverage may carry - mirrors the CHECK in schema.sql. Kept here
# so a bad value is a named refusal the model can correct from, not a raw
# "CHECK constraint failed" that costs it a turn to decode.
COVERAGE_OUTCOMES = (
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_follow_up",
)


class StoreError(RuntimeError):
    """A write refused by the store's discipline."""


def _now() -> str:
    # local wall clock, matching sqlite's datetime('now','localtime'); the
    # process timezone (set from a project's [project] tz, else the system)
    # decides the zone, so the store, the UI and the agent all read one clock.
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class Store:
    """One project's graphs. Open the folder's data/db.sqlite.

    Threads share the store but not the connection: each thread gets its
    own connection to the file (WAL serializes the writes), because one
    connection driven by several threads races its implicit transactions."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._local = threading.local()
        self._conns: list[sqlite3.Connection] = []
        self._conn_lock = threading.Lock()
        _ = self.db  # open the first connection now: the schema exists on return

    @property
    def db(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            return conn
        with self._conn_lock:
            conn = sqlite3.connect(self.path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=10000")  # writers wait, never fail
            with _SCHEMA_INIT:
                _wal(conn)
                conn.execute("PRAGMA foreign_keys=ON")
                self._migrate(conn)
                conn.executescript(SCHEMA.read_text())
                conn.commit()
            self._local.conn = conn
            self._conns.append(conn)
            return conn

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """Bring an older store up to the current shape, before the schema
        script adds what is missing. An engagement summary has no node, so
        report.node_id became nullable - SQLite cannot loosen a column, the
        table is rebuilt and the rows carried over. Hints gained 'abandoned'
        and the cold digest added a node kind plus two columns - a state CHECK
        is a table constraint and a kind CHECK a column one, so node is
        rebuilt the same way; edge gained the 'covers' relation and is
        rebuilt too. Old rows pass every new CHECK: they are supersets."""
        info = conn.execute("PRAGMA table_info(report)").fetchall()
        node_id = next((c for c in info if c["name"] == "node_id"), None)
        if node_id is not None and node_id["notnull"]:
            conn.executescript(
                "ALTER TABLE report RENAME TO report_pre_migration;"
                "CREATE TABLE report ("
                " id INTEGER PRIMARY KEY,"
                " node_id INTEGER REFERENCES node(id) ON DELETE CASCADE,"
                " version INTEGER NOT NULL,"
                " body TEXT NOT NULL,"
                " state TEXT NOT NULL DEFAULT 'draft'"
                "  CHECK (state IN ('draft','exported')),"
                " flags TEXT NOT NULL DEFAULT '[]',"
                " created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')));"
                "INSERT INTO report (id, node_id, version, body, state, flags,"
                " created_at)"
                " SELECT id, node_id, version, body, state, flags, created_at"
                " FROM report_pre_migration;"
                "DROP TABLE report_pre_migration;"
            )
            conn.commit()
        node = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='node'"
        ).fetchone()
        if node is not None and "'digest'" not in (node["sql"] or ""):
            # The copy names its columns: old shapes differ in column order
            # from the fresh schema (the cold-digest columns land at the end
            # here), and a SELECT * would misalign them.
            conn.executescript(
                "PRAGMA foreign_keys=OFF;"
                "PRAGMA legacy_alter_table=ON;"
                "ALTER TABLE node RENAME TO node_pre_migration;"
                "CREATE TABLE node ("
                " id INTEGER PRIMARY KEY,"
                " kind TEXT NOT NULL CHECK"
                "  (kind IN ('goal','intent','fact','finding','hint','digest')),"
                " state TEXT NOT NULL,"
                " payload TEXT NOT NULL DEFAULT '{}',"
                " priority INTEGER NOT NULL DEFAULT 0,"
                " cold_since_round INTEGER,"
                " content_version INTEGER NOT NULL DEFAULT 1,"
                " owner TEXT,"
                " unclaim_token TEXT,"
                " heartbeat_at TEXT,"
                " blocked_reason TEXT,"
                " created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),"
                " updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),"
                " completed_at TEXT,"
                " CONSTRAINT ck_node_state CHECK ("
                "  (kind='intent'  AND state IN"
                "   ('open','running','paused','done','blocked','exhausted',"
                "    'stopped','deleted')) OR"
                "  (kind='goal'    AND state IN ('open','met','abandoned')) OR"
                "  (kind='fact'    AND state IN ('confirmed','dismissed')) OR"
                "  (kind='finding' AND state IN ('confirmed','dismissed')) OR"
                "  (kind='hint'    AND state IN"
                "   ('active','consumed','abandoned')) OR"
                "  (kind='digest'  AND state IN ('active','superseded'))"
                " ));"
                "INSERT INTO node (id, kind, state, payload, priority,"
                " owner, unclaim_token, heartbeat_at, blocked_reason,"
                " created_at, updated_at, completed_at)"
                " SELECT id, kind, state, payload, priority,"
                " owner, unclaim_token, heartbeat_at, blocked_reason,"
                " created_at, updated_at, completed_at"
                " FROM node_pre_migration;"
                "DROP TABLE node_pre_migration;"
                "PRAGMA legacy_alter_table=OFF;"
                "PRAGMA foreign_keys=ON;"
            )
            conn.commit()
        # llm_call gained cached_tokens - a fresh column, so a plain ADD
        # COLUMN carries the old rows (all zeros: nothing was measured).
        llm_cols = {
            c["name"] for c in conn.execute("PRAGMA table_info(llm_call)").fetchall()
        }
        if llm_cols and "cached_tokens" not in llm_cols:
            conn.execute(
                "ALTER TABLE llm_call ADD COLUMN cached_tokens"
                " INTEGER NOT NULL DEFAULT 0"
            )
            conn.commit()
        edge = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='edge'"
        ).fetchone()
        if edge is not None and "'covers'" not in (edge["sql"] or ""):
            conn.executescript(
                "PRAGMA foreign_keys=OFF;"
                "PRAGMA legacy_alter_table=ON;"
                "ALTER TABLE edge RENAME TO edge_pre_migration;"
                "CREATE TABLE edge ("
                " src_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,"
                " dst_id INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,"
                " rel TEXT NOT NULL CHECK"
                "  (rel IN ('spawns','derived_from','yields','proves','covers')),"
                " created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),"
                " PRIMARY KEY (src_id, rel, dst_id),"
                " CHECK (src_id <> dst_id));"
                "INSERT INTO edge (src_id, dst_id, rel, created_at)"
                " SELECT src_id, dst_id, rel, created_at"
                " FROM edge_pre_migration;"
                "DROP TABLE edge_pre_migration;"
                "PRAGMA legacy_alter_table=OFF;"
                "PRAGMA foreign_keys=ON;"
            )
            conn.commit()

    def close(self) -> None:
        with self._conn_lock:
            for conn in self._conns:
                conn.close()
            self._conns.clear()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ---------------------------------------------------------------- assets

    def asset_upsert(
        self,
        type: str,
        key: str,
        parent_id: int | None = None,
        data: dict | None = None,
    ) -> int:
        """Register an asset observation. Dedup by (type, key); data merges.

        A bad ``type`` (not an asset kind) or a ``parent_id`` that names no
        asset is a refusal the model can act on, not a raw integrity crash."""
        try:
            row = self.db.execute(
                "SELECT id, data FROM asset WHERE type=? AND key=?", (type, key)
            ).fetchone()
            if row:
                merged = {**json.loads(row["data"]), **(data or {})}
                self.db.execute(
                    "UPDATE asset SET data=?, last_seen=?, "
                    "parent_id=COALESCE(?, parent_id) WHERE id=?",
                    (json.dumps(merged), _now(), parent_id, row["id"]),
                )
                self.db.commit()
                return int(row["id"])
            cur = self.db.execute(
                "INSERT INTO asset (type, key, parent_id, data, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (type, key, parent_id, json.dumps(data or {}), _now(), _now()),
            )
            self.db.commit()
            return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            msg = str(exc)
            if "CHECK" in msg:
                raise StoreError(
                    f"asset type {type!r} is not a kind: use one of "
                    "root_domain, subdomain, ip, service, app, endpoint"
                ) from exc
            raise StoreError(
                f"parent_id {parent_id} names no asset" if parent_id else msg
            ) from exc

    # ---------------------------------------------------------- exploration

    def add_node(
        self, kind: str, state: str, payload: dict, *, priority: int = 0
    ) -> int:
        cur = self.db.execute(
            "INSERT INTO node (kind, state, payload, priority, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (kind, state, json.dumps(payload), priority, _now(), _now()),
        )
        self.db.commit()
        return int(cur.lastrowid)

    def add_edge(self, src_id: int, dst_id: int, rel: str) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO edge (src_id, dst_id, rel, created_at) "
            "VALUES (?, ?, ?, ?)",
            (src_id, dst_id, rel, _now()),
        )
        self.db.commit()

    def anchor(self, node_id: int, asset_ids: list[int]) -> None:
        for aid in asset_ids:
            self.db.execute(
                "INSERT OR IGNORE INTO anchor (node_id, asset_id) VALUES (?, ?)",
                (node_id, aid),
            )
        self.db.commit()

    # -------------------------------------------------------- intent claims

    def claim_intent(self, owner: str) -> dict | None:
        """Claim the highest-priority open intent. Atomic: one winner."""
        token = secrets.token_hex(8)
        row = self.db.execute(
            "SELECT id, payload FROM node WHERE kind='intent' AND state='open' "
            "ORDER BY priority DESC, id LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        cur = self.db.execute(
            "UPDATE node SET state='running', owner=?, unclaim_token=?, "
            "heartbeat_at=?, updated_at=? WHERE id=? AND state='open'",
            (owner, token, _now(), _now(), row["id"]),
        )
        self.db.commit()
        if cur.rowcount != 1:
            return None  # lost the race; caller retries
        return {
            "id": int(row["id"]),
            "token": token,
            "payload": json.loads(row["payload"]),
        }

    def heartbeat(self, node_id: int, token: str) -> bool:
        cur = self.db.execute(
            "UPDATE node SET heartbeat_at=? WHERE id=? AND unclaim_token=? "
            "AND state='running'",
            (_now(), node_id, token),
        )
        self.db.commit()
        return cur.rowcount == 1

    def settle_intent(
        self, node_id: int, token: str, state: str, reason: str = ""
    ) -> bool:
        """Finish a claimed intent. The fence: only the current token may settle."""
        cur = self.db.execute(
            "UPDATE node SET state=?, unclaim_token=NULL, owner=NULL, "
            "blocked_reason=?, completed_at=?, updated_at=? "
            "WHERE id=? AND unclaim_token=? AND state='running'",
            (state, reason or None, _now(), _now(), node_id, token),
        )
        self.db.commit()
        return cur.rowcount == 1

    def withdraw_intent(self, node_id: int) -> None:
        """Retract an intent created in error, moving it to the 'deleted' state
        the frontier and cold-digest already filter out. Only an unclaimed
        (open) intent withdraws: once a worker holds the lease the story is the
        worker's to settle, and a closed intent is already closed. The guard on
        state in the UPDATE makes it atomic against a claim landing
        mid-withdraw - the same fence settle and claim share."""
        row = self.db.execute(
            "SELECT state FROM node WHERE id=? AND kind='intent'", (node_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"no intent #{node_id}")
        if row["state"] == "running":
            raise StoreError(
                f"intent #{node_id} is claimed by a worker; only an unclaimed "
                "intent can be withdrawn"
            )
        if row["state"] == "deleted":
            raise StoreError(f"intent #{node_id} was already withdrawn")
        if row["state"] != "open":
            raise StoreError(f"intent #{node_id} is already settled ({row['state']})")
        cur = self.db.execute(
            "UPDATE node SET state='deleted', updated_at=? "
            "WHERE id=? AND kind='intent' AND state='open'",
            (_now(), node_id),
        )
        self.db.commit()
        if cur.rowcount != 1:
            raise StoreError(
                f"intent #{node_id} was just claimed; only an unclaimed intent "
                "can be withdrawn"
            )

    def reclaim_stale(self) -> int:
        """Reopen intents whose claim expired. The sweeper half of the lease."""
        cur = self.db.execute(
            "UPDATE node SET state='open', owner=NULL, unclaim_token=NULL, "
            "heartbeat_at=NULL, updated_at=? "
            "WHERE kind='intent' AND state='running' "
            "AND (heartbeat_at IS NULL "
            "OR heartbeat_at < datetime('now','localtime', ?))",
            (_now(), f"-{CLAIM_TTL_SECONDS} seconds"),
        )
        self.db.commit()
        return cur.rowcount

    def claim_alive(self, node_id: int, token: str) -> bool:
        """The fence for every write-back, not just settle: a write carrying
        a stale token is a zombie write - the claim was taken over and the
        new holder owns this intent's story now."""
        row = self.db.execute(
            "SELECT 1 FROM node WHERE id=? AND unclaim_token=? AND state='running'",
            (node_id, token),
        ).fetchone()
        return row is not None

    # ------------------------------------------------------ write-back rules

    def record_fact(
        self,
        intent_id: int | None,
        summary: str,
        detail: str = "",
        source: str = "inference",
        confidence: str = "inferred",
        asset_ids: list[int] | None = None,
        parent_ids: list[int] | None = None,
    ) -> int:
        """One consolidated observation. Delta only - checked against siblings."""
        if intent_id is not None:
            self._refuse_duplicate_fact(intent_id, summary)
        missing = self._missing_nodes(
            [i for i in (intent_id, *(parent_ids or [])) if i is not None]
        )
        if missing:
            raise StoreError(
                f"no such node: {missing} - check intent_id and parent_ids"
            )
        fid = self.add_node(
            "fact",
            "confirmed",
            {
                "summary": summary,
                "detail": detail,
                "source": source,
                "confidence": confidence,
            },
        )
        if intent_id is not None:
            self.add_edge(intent_id, fid, "yields")
        for pid in parent_ids or []:
            self.add_edge(pid, fid, "derived_from")
        if asset_ids:
            try:
                self.anchor(fid, asset_ids)
            except sqlite3.IntegrityError as exc:
                raise StoreError(f"asset_ids {asset_ids}: no such asset") from exc
        self.db.commit()
        return fid

    def _missing_nodes(self, ids: list[int]) -> list[int]:
        """Node ids with no row - checked before an edge references them so a
        bad id is a refusal, not a foreign-key crash mid-write."""
        missing = []
        for nid in ids:
            row = self.db.execute("SELECT 1 FROM node WHERE id=?", (nid,)).fetchone()
            if row is None:
                missing.append(nid)
        return missing

    def _refuse_duplicate_fact(self, intent_id: int, summary: str) -> None:
        rows = self.db.execute(
            "SELECT n.payload FROM node n JOIN edge e ON e.dst_id=n.id "
            "WHERE e.src_id=? AND e.rel='yields' AND n.kind='fact'",
            (intent_id,),
        ).fetchall()
        norm = _norm(summary)
        for r in rows:
            if _norm(json.loads(r["payload"]).get("summary", "")) == norm:
                raise StoreError(
                    "this intent already has that fact; record only the delta"
                )

    def report_finding(
        self,
        intent_id: int | None,
        title: str,
        vuln_class: str,
        evidence: list[dict],
        cvss_vector: str = "",
        detail: str = "",
        impact: str = "",
        proof_basis: str = "",
        asset_ids: list[int] | None = None,
        parent_ids: list[int] | None = None,
        force_register: bool = False,
        chain_of: list[int] | None = None,
    ) -> int:
        """A triggered, evidenced vulnerability. Refuses duplicates and blanks.

        ``chain_of`` turns the finding into a composite: a proven chain whose
        links (two or more already-recorded findings/facts) compose into one
        higher-impact defect. A chain is composed of proven links, not
        invented, so each link must be a confirmed finding or fact; and the
        composite still earns its verification the same way any finding does -
        from its own end-to-end evidence, checked quote by quote. The CVSS
        vector is the chained end state, never a sum of the parts. The chain
        set folds into the dedup fingerprint, so two distinct chains do not
        collide while the same chain re-reported extends instead of forking.

        The score is computed from the vector, never taken from the caller: a
        vector and a score that disagree is worse than no score. Duplicate
        detection has two stages - the structured fingerprint (class +
        endpoint + parameter + anchored assets, so a paraphrased title does
        not slip past) and the exact-title rule - and ``force_register`` is
        the documented escape hatch for a genuinely distinct defect that
        collides with an existing one. Evidence refs must point at rows that
        exist: proof citing a phantom exchange is not proof. And the quotes
        themselves are checked against the cited bodies at write time - a
        quote that is not in the wire it cites leaves the finding unverified,
        with the note saying so."""
        from . import cvss as cvss_mod

        if not evidence:
            raise StoreError(
                "a finding needs evidence; suspicion without a trigger is a fact "
                "with source=inference"
            )
        chain_ids = [int(x) for x in (chain_of or [])]
        if chain_of is not None:
            if len(chain_ids) < 2:
                raise StoreError(
                    "a chain needs at least two proven links in chain_of; one link "
                    "is just that finding"
                )
            for cid in chain_ids:
                row = self.db.execute(
                    "SELECT kind, state FROM node WHERE id=?", (cid,)
                ).fetchone()
                if (
                    row is None
                    or row["kind"] not in ("finding", "fact")
                    or row["state"] != "confirmed"
                ):
                    raise StoreError(
                        f"chain link #{cid} must be a confirmed finding or fact: a "
                        "chain composes proven links, it does not invent them"
                    )
        _check_evidence(self.db, evidence)
        verification, vnote = verify_quotes(
            self.db, evidence, self.path.parent / "blobs"
        )
        if proof_basis and proof_basis not in ("executed", "static"):
            raise StoreError("proof_basis must be executed (triggered now) or static")
        severity = None
        score = None
        if cvss_vector:
            try:
                scored = cvss_mod.evaluate(cvss_vector)
            except cvss_mod.CvssError as exc:
                raise StoreError(f"cvss vector refused: {exc}") from exc
            cvss_vector = scored.vector
            severity = scored.severity
            score = scored.score
        fingerprint = self._finding_fingerprint(vuln_class, title, detail, asset_ids)
        if chain_ids:
            # the identity of a composite is its chain, not its title or route:
            # two distinct chains must not read as the same defect.
            fingerprint += "|chain:" + ",".join(str(x) for x in sorted(chain_ids))
        if not force_register:
            # a composite dedups on its chain fingerprint alone - a shared title
            # or anchor across two different chains is not the same defect.
            dup = self._fingerprint_duplicate(fingerprint)
            if not chain_ids:
                dup = self._duplicate_finding(title, vuln_class, asset_ids) or dup
            if dup:
                raise StoreError(
                    f"same defect already recorded as finding {dup}; extend its "
                    "evidence with finding_update instead (force_register is the "
                    "documented escape hatch for a genuinely distinct defect)"
                )
        payload = {
            "title": title,
            "class": vuln_class,
            "detail": detail,
            "cvss_vector": cvss_vector,
            "cvss_score": score,
            "severity": severity,
            "source": "target_response",
            "confidence": "observed",
            "fingerprint": fingerprint,
            # the two axes: machine verification, human triage
            "verification": verification,
            "triage": "confirmed",
        }
        if vnote:
            payload["verification_note"] = vnote
        if impact:
            payload["impact"] = impact
        if proof_basis:
            payload["proof_basis"] = proof_basis
        if chain_ids:
            payload["composite"] = True
            payload["chain"] = chain_ids
        fid = self.add_node("finding", "confirmed", payload)
        if intent_id is not None:
            self.add_edge(intent_id, fid, "yields")
        # chain links are lineage too: a composite is derived from each link.
        for pid in list(parent_ids or []) + chain_ids:
            self.add_edge(pid, fid, "derived_from")
        if asset_ids:
            self.anchor(fid, asset_ids)
        for ev in evidence:
            self.db.execute(
                "INSERT INTO evidence (node_id, kind, ref, quote, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (fid, _ev_kind(ev.get("kind")), ev.get("ref"), ev.get("quote"), _now()),
            )
        self.db.commit()
        return fid

    def update_finding(
        self,
        finding_id: int,
        evidence: list[dict] | None = None,
        detail_add: str = "",
        impact: str = "",
        proof_basis: str = "",
    ) -> dict:
        """Extend an existing finding: more evidence, more detail. This is how
        a rediscovery lands - never a second row for the same defect."""
        row = self.db.execute(
            "SELECT id, payload FROM node WHERE id=? AND kind='finding'", (finding_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"no finding #{finding_id}")
        _check_evidence(self.db, evidence or [])
        if proof_basis and proof_basis not in ("executed", "static"):
            raise StoreError("proof_basis must be executed (triggered now) or static")
        for ev in evidence or []:
            self.db.execute(
                "INSERT INTO evidence (node_id, kind, ref, quote, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    finding_id,
                    _ev_kind(ev.get("kind")),
                    ev.get("ref"),
                    ev.get("quote"),
                    _now(),
                ),
            )
        payload = json.loads(row["payload"])
        if detail_add:
            payload["detail"] = (payload.get("detail", "") + "\n" + detail_add).strip()
        if impact:
            payload["impact"] = impact
        if proof_basis:
            payload["proof_basis"] = proof_basis
        # quote-vs-proof over everything the finding now holds. Upgrade-only,
        # like a retest verdict: new evidence can prove a quote, never unprove
        # one that was verified against the wire.
        all_ev = [
            dict(r)
            for r in self.db.execute(
                "SELECT kind, ref, quote FROM evidence WHERE node_id=?", (finding_id,)
            ).fetchall()
        ]
        verification, vnote = verify_quotes(self.db, all_ev, self.path.parent / "blobs")
        if _VERIFY_RANK.get(verification, 0) > _VERIFY_RANK.get(
            payload.get("verification"), 0
        ):
            payload["verification"] = verification
            if vnote:
                payload["verification_note"] = vnote
            else:
                payload.pop("verification_note", None)
        self.db.execute(
            "UPDATE node SET payload=?, updated_at=? WHERE id=?",
            (json.dumps(payload), _now(), finding_id),
        )
        self.db.commit()
        return {"id": finding_id, "evidence_added": len(evidence or [])}

    def _duplicate_finding(
        self, title: str, vuln_class: str, asset_ids: list[int] | None
    ) -> int | None:
        """Same root cause + endpoint + parameter again is an extension, not a new
        finding. Matching is by class + normalized title + shared anchor."""
        rows = self.db.execute(
            "SELECT id, payload FROM node WHERE kind='finding' AND state='confirmed'"
        ).fetchall()
        for r in rows:
            p = json.loads(r["payload"])
            if _norm(p.get("class", "")) != _norm(vuln_class):
                continue
            if _norm(p.get("title", "")) != _norm(title):
                continue
            if asset_ids and not self._shares_anchor(int(r["id"]), asset_ids):
                continue
            return int(r["id"])
        return None

    def _shares_anchor(self, node_id: int, asset_ids: list[int]) -> bool:
        q = ",".join("?" * len(asset_ids))
        row = self.db.execute(
            f"SELECT 1 FROM anchor WHERE node_id=? AND asset_id IN ({q}) LIMIT 1",
            [node_id, *asset_ids],
        ).fetchone()
        return row is not None

    def _finding_fingerprint(
        self,
        vuln_class: str,
        title: str,
        detail: str,
        asset_ids: list[int] | None,
    ) -> str:
        """The structured identity of a defect: class + endpoint + parameter
        + anchored assets. A paraphrased title changes the words, not this -
        which is exactly the case the exact-title rule misses."""
        anchor_keys: list[str] = []
        if asset_ids:
            q = ",".join("?" * len(asset_ids))
            anchor_keys = sorted(
                r["key"]
                for r in self.db.execute(
                    f"SELECT key FROM asset WHERE id IN ({q})", asset_ids
                ).fetchall()
            )
        text = f"{title}\n{detail}"
        parts = [
            _norm(vuln_class),
            _norm(_endpoint_hint(text)),
            _norm(_param_hint(text)),
            *(_norm(k) for k in anchor_keys),
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()

    def _fingerprint_duplicate(self, fingerprint: str) -> int | None:
        rows = self.db.execute(
            "SELECT id, payload FROM node WHERE kind='finding' AND state='confirmed'"
        ).fetchall()
        for r in rows:
            if json.loads(r["payload"]).get("fingerprint") == fingerprint:
                return int(r["id"])
        return None

    # ------------------------------------------------------------- coverage

    def record_coverage(
        self,
        surface: str,
        risk_area: str,
        outcome: str,
        evidence: str = "",
        reason: str = "",
        asset_id: int | None = None,
        intent_id: int | None = None,
        discovery: dict | None = None,
        exhausted: bool = False,
    ) -> int:
        """A negative result is real work. Absent finding != clean target.

        The discovery gate: ``exhausted`` claims a route space has nothing
        left in it - the claim that most reads as 'clean' - so it must name
        how the space was enumerated. The ``discovery`` artifact lists the
        enumeration itself (wordlist run, method matrix, parameter sources,
        nested paths, docs/JS review); without one the claim is refused.
        An un-enumerated space is never exhausted."""
        if outcome not in COVERAGE_OUTCOMES:
            raise StoreError(
                f"outcome must be one of {'|'.join(COVERAGE_OUTCOMES)}; got {outcome!r}"
            )
        if intent_id is not None and self._missing_nodes([intent_id]):
            raise StoreError(f"no intent #{intent_id}")
        if outcome == "no_issue_found" and not evidence:
            raise StoreError("no_issue_found needs evidence: what was tested")
        if outcome in ("ruled_out", "not_applicable") and not reason:
            raise StoreError(f"{outcome} needs a reason")
        if exhausted:
            if outcome not in ("no_issue_found", "ruled_out"):
                raise StoreError("exhausted is claimed only for clean outcomes")
            steps = [
                str(x).strip()
                for x in (discovery or {}).get("artifact") or []
                if str(x).strip()
            ]
            if not steps:
                raise StoreError(
                    "a route-space exhaustion claim needs a discovery artifact: "
                    "what enumerated the space (wordlist run, method matrix, "
                    "parameter sources, nested paths, docs/JS review)"
                )
            discovery = {**(discovery or {}), "artifact": steps, "exhausted": True}
        try:
            cur = self.db.execute(
                "INSERT INTO coverage (surface, asset_id, risk_area, outcome, "
                "evidence, reason, discovery, intent_id, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    surface,
                    asset_id,
                    risk_area,
                    outcome,
                    evidence or None,
                    reason or None,
                    json.dumps(discovery) if discovery else None,
                    intent_id,
                    _now(),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise StoreError(f"asset_id {asset_id}: no such asset") from exc
        self.db.commit()
        return int(cur.lastrowid)

    # ------------------------------------------------------------- retests

    def retest_start(
        self,
        finding_id: int,
        created_by: str = "human",
        constraints: dict | None = None,
    ) -> int:
        """Begin a retest. The snapshot freezes what is being retested - a
        later edit of the finding cannot rewrite what was tested. One active
        retest per finding; the partial unique index is the lock."""
        row = self.db.execute(
            "SELECT id, payload FROM node WHERE id=? AND kind='finding'", (finding_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"no finding #{finding_id}")
        assets = [
            dict(r)
            for r in self.db.execute(
                "SELECT a.id, a.type, a.key FROM asset a "
                "JOIN anchor n ON n.asset_id=a.id WHERE n.node_id=?",
                (finding_id,),
            ).fetchall()
        ]
        snapshot = json.dumps(
            {
                "finding": json.loads(row["payload"]),
                "assets": assets,
                "constraints": constraints or {},
                "frozen_at": _now(),
            }
        )
        try:
            cur = self.db.execute(
                "INSERT INTO retest (finding_id, state, snapshot, created_by,"
                " created_at, updated_at) VALUES (?, 'pending', ?, ?, ?, ?)",
                (finding_id, snapshot, created_by, _now(), _now()),
            )
        except sqlite3.IntegrityError as exc:
            raise StoreError(
                f"finding #{finding_id} already has an active retest"
            ) from exc
        self.db.commit()
        return int(cur.lastrowid)

    def retest_verdict(
        self,
        retest_id: int,
        verdict: str,
        summary: str,
        evidence: str,
        verification_level: int | None = None,
    ) -> dict:
        """Conclude a retest. Verdicts: reproduced / fixed / inconclusive.

        An identical retry of an existing result is safe (idempotent); a
        second, different verdict is refused. reproduced/fixed upgrade
        verification only from unverified/not_assessed/blocked - never demote
        an already-verified finding. inconclusive changes nothing but
        itself."""
        if verdict not in ("reproduced", "fixed", "inconclusive"):
            raise StoreError("verdict must be reproduced, fixed or inconclusive")
        if not summary or not evidence:
            raise StoreError(
                "a verdict needs a summary and evidence; an inconclusive must "
                "describe the checks it made and what blocked it"
            )
        if verification_level is not None and not 0 <= int(verification_level) <= 4:
            raise StoreError("verification_level is 0-4")
        row = self.db.execute(
            "SELECT * FROM retest WHERE id=?", (retest_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"no retest #{retest_id}")
        if row["state"] not in ("pending", "running"):
            if (
                row["state"] == verdict
                and row["summary"] == summary
                and row["evidence"] == evidence
            ):
                return {"id": retest_id, "state": row["state"], "duplicate": True}
            raise StoreError(
                f"retest #{retest_id} already concluded: {row['state']} - "
                "a second verdict is refused"
            )

        cur = self.db.execute(
            "UPDATE retest SET state=?, summary=?, evidence=?,"
            " verification_level=?, verdict_set_at=?, updated_at=? WHERE id=?",
            (verdict, summary, evidence, verification_level, _now(), _now(), retest_id),
        )
        if cur.rowcount != 1:
            raise StoreError(f"retest #{retest_id} changed underfoot")

        finding_id = int(row["finding_id"])
        frow = self.db.execute(
            "SELECT payload FROM node WHERE id=?", (finding_id,)
        ).fetchone()
        payload = json.loads(frow["payload"])
        if verdict in ("reproduced", "fixed"):
            if payload.get("verification", "unverified") in (
                "unverified",
                "not_assessed",
                "blocked",
            ):
                payload["verification"] = "verified"
                if verification_level is not None:
                    payload["verification_level"] = int(verification_level)
        self.db.execute(
            "UPDATE node SET payload=?, updated_at=? WHERE id=?",
            (json.dumps(payload), _now(), finding_id),
        )
        self.db.commit()
        return {
            "id": retest_id,
            "state": verdict,
            "finding_id": finding_id,
            "verification": payload.get("verification"),
            "triage": payload.get("triage"),
        }

    def retest_list(self, finding_id: int) -> list[dict]:
        rows = self.db.execute(
            "SELECT * FROM retest WHERE finding_id=? ORDER BY id", (finding_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def retest_seal_stale(self) -> int:
        """Restart recovery: no pending/running retest survives the process
        that started it - a retest left wedged forever is worse than none."""
        cur = self.db.execute(
            "UPDATE retest SET state='stopped', updated_at=? "
            "WHERE state IN ('pending','running')",
            (_now(),),
        )
        self.db.commit()
        return cur.rowcount

    def set_triage(self, finding_id: int, triage: str, reason: str = "") -> dict:
        """The human's axis. Agents never call this - the tool layer refuses
        them before they reach it."""
        if triage not in ("confirmed", "dismissed"):
            raise StoreError("triage must be confirmed or dismissed")
        row = self.db.execute(
            "SELECT payload FROM node WHERE id=? AND kind='finding'", (finding_id,)
        ).fetchone()
        if row is None:
            raise StoreError(f"no finding #{finding_id}")
        payload = json.loads(row["payload"])
        payload["triage"] = triage
        if reason:
            payload["triage_reason"] = reason
        self.db.execute(
            "UPDATE node SET payload=?, updated_at=? WHERE id=?",
            (json.dumps(payload), _now(), finding_id),
        )
        self.db.commit()
        return {"id": finding_id, "triage": triage}

    # ---------------------------------------------------------------- reads

    def frontier(self) -> list[dict]:
        rows = self.db.execute(
            "SELECT id, payload, priority FROM node "
            "WHERE kind='intent' AND state='open' "
            "ORDER BY priority DESC, id"
        ).fetchall()
        return [
            {
                "id": int(r["id"]),
                **json.loads(r["payload"]),
                "priority": int(r["priority"]),
            }
            for r in rows
        ]

    def lineage(self, node_id: int) -> dict:
        """Parents (what this derived from) and yields (what it produced).
        The covers edges of a digest are the fold layer, not causality - the
        members come back through digest_members instead."""
        parents = self.db.execute(
            "SELECT src_id, rel FROM edge WHERE dst_id=? AND rel<>'covers'",
            (node_id,),
        ).fetchall()
        yields = self.db.execute(
            "SELECT dst_id, rel FROM edge WHERE src_id=? AND rel<>'covers'",
            (node_id,),
        ).fetchall()
        return {
            "parents": [{"id": int(r["src_id"]), "rel": r["rel"]} for r in parents],
            "yields": [{"id": int(r["dst_id"]), "rel": r["rel"]} for r in yields],
        }

    # ---------------------------------------------------------- cold digests
    # Persistence for cold-node compression: the round counter,
    # cold_since_round stamps, content versions,
    # digest nodes and the covers edges that are the source of truth for
    # "which digest folds node X". The digest node stays even when superseded -
    # the store destroys nothing; only the covers bookkeeping moves.

    def bump_round(self) -> int:
        """Advance the planner-round counter and return the new value. Called
        once per planner wake-up - the debounce in coldgraph.py measures a
        node's age in these rounds."""
        self.db.execute(
            "INSERT INTO meta (key, value) VALUES ('round_no', '1') "
            "ON CONFLICT(key) DO UPDATE SET value = value + 1"
        )
        self.db.commit()
        return self.round_no()

    def round_no(self) -> int:
        row = self.db.execute("SELECT value FROM meta WHERE key='round_no'").fetchone()
        return int(row["value"]) if row else 0

    def cold_stamps(self) -> dict[int, int | None]:
        """cold_since_round for every foldable node: id → round it went cold
        (None when hot or not yet measured)."""
        rows = self.db.execute(
            "SELECT id, cold_since_round FROM node WHERE kind IN ('intent','fact')"
        ).fetchall()
        return {
            int(r["id"]): (
                int(r["cold_since_round"])
                if r["cold_since_round"] is not None
                else None
            )
            for r in rows
        }

    def apply_stamp_ops(self, ops) -> None:
        """Write a batch of cold_since_round changes in one transaction."""
        if not ops:
            return
        for o in ops:
            if o.set:
                self.db.execute(
                    "UPDATE node SET cold_since_round=? WHERE id=?", (o.round, o.id)
                )
            else:
                self.db.execute(
                    "UPDATE node SET cold_since_round=NULL WHERE id=?", (o.id,)
                )
        self.db.commit()

    def content_versions(self) -> dict[int, int]:
        """id → content_version for all nodes - the digest signature's
        change-detection key (see the node_content_touch trigger)."""
        return {
            int(r["id"]): int(r["content_version"])
            for r in self.db.execute("SELECT id, content_version FROM node")
        }

    def active_digests(self) -> list[dict]:
        """The live digest nodes (state='active'), oldest first:
        [{id, payload}]."""
        rows = self.db.execute(
            "SELECT id, payload FROM node WHERE kind='digest' AND state='active' "
            "ORDER BY id"
        ).fetchall()
        return [
            {"id": int(r["id"]), "payload": json.loads(r["payload"] or "{}")}
            for r in rows
        ]

    def add_digest(self, payload: dict, member_ids: list[int]) -> int:
        """One digest node and its covers edges (digest→member) in a single
        transaction. Returns the new digest id."""
        cur = self.db.execute(
            "INSERT INTO node (kind, state, payload, created_at, updated_at)"
            " VALUES ('digest', 'active', ?, ?, ?)",
            (json.dumps(payload), _now(), _now()),
        )
        did = int(cur.lastrowid)
        for m in member_ids:
            if m == did:
                continue
            self.db.execute(
                "INSERT OR IGNORE INTO edge (src_id, dst_id, rel, created_at)"
                " VALUES (?, ?, 'covers', ?)",
                (did, int(m), _now()),
            )
        self.db.commit()
        return did

    def covered_members(self) -> dict[int, int]:
        """member id → covering digest id, for ACTIVE digests only. A node
        with no entry is not currently folded. Should a member carry covers
        edges from two digests (a torn major write), the lowest digest id
        wins deterministically."""
        rows = self.db.execute(
            "SELECT e.dst_id AS member, e.src_id AS digest FROM edge e "
            "JOIN node d ON d.id = e.src_id "
            "WHERE e.rel='covers' AND d.kind='digest' AND d.state='active' "
            "ORDER BY e.src_id"
        ).fetchall()
        out: dict[int, int] = {}
        for r in rows:
            out.setdefault(int(r["member"]), int(r["digest"]))
        return out

    def digest_members(self, digest_id: int) -> list[int]:
        """The member ids a digest covers (covers edges), sorted."""
        return sorted(
            int(r["dst_id"])
            for r in self.db.execute(
                "SELECT dst_id FROM edge WHERE src_id=? AND rel='covers'",
                (digest_id,),
            )
        )

    def supersede_digests(self, ids: list[int]) -> None:
        """Retire digest nodes (state→superseded) AND drop their covers
        edges, atomically, so the active-coverage set never covers a member
        twice (one member, one active digest). The digest node itself
        remains - superseded is history, not destruction."""
        if not ids:
            return
        marks = ",".join("?" * len(ids))
        args = [int(i) for i in ids]
        self.db.execute(
            f"DELETE FROM edge WHERE rel='covers' AND src_id IN ({marks})", args
        )
        self.db.execute(
            f"UPDATE node SET state='superseded', updated_at=? "
            f"WHERE kind='digest' AND id IN ({marks})",
            [_now(), *args],
        )
        self.db.commit()


def _norm(s: str) -> str:
    return " ".join((s or "").lower().split())


QUOTE_MIN_RUNES = 8  # shorter quotes cannot bind a proof to a body
BODY_VERIFY_CAP = 4_000_000  # bodies beyond this are not read whole

# verification is monotone: later evidence can prove a quote, never unprove
_VERIFY_RANK = {"not_assessed": 0, "unverified": 1, "verified": 2}


def _norm_ws(s: str) -> str:
    return " ".join((s or "").split())


def _blob_texts(db: sqlite3.Connection, base: Path, sha: str) -> tuple[list[str], bool]:
    """The stored body as text, and whether it was cut - a missing quote in
    a truncated body is unprovable either way, not absent."""
    row = db.execute("SELECT size, path FROM blob WHERE sha=?", (sha,)).fetchone()
    if row is None:
        return [], True
    truncated = int(row["size"] or 0) > BODY_VERIFY_CAP
    try:
        data = (base / row["path"]).read_bytes()[:BODY_VERIFY_CAP]
    except OSError:
        return [], True
    return [data.decode("utf-8", "replace")], truncated


def verify_quotes(
    db: sqlite3.Connection, evidence: list[dict], blob_base: Path
) -> tuple[str, str]:
    """Quote-vs-proof, at write time: every quote long enough to bind must
    appear, verbatim (whitespace-normalized), in the captured bodies of the
    exchange it cites. A quote that is not in the cited body is a paraphrase
    or a fabrication - the finding is marked unverified, never silently
    trusted. A body that is missing or truncated is not_assessed: silence is
    not proof against the quote either. Returns (verification, note)."""
    checked = 0
    missing: list[str] = []
    partial = False
    for ev in evidence:
        kind = _ev_kind(ev.get("kind"))
        quote = (ev.get("quote") or "").strip()
        if kind != "traffic" or len(quote) < QUOTE_MIN_RUNES:
            continue  # short or text-bound quotes cannot bind a wire proof
        try:
            tid = int(str(ev.get("ref")).strip())
        except (TypeError, ValueError):
            partial = True
            continue
        row = db.execute(
            "SELECT req_body_sha, resp_body_sha FROM traffic WHERE id=?", (tid,)
        ).fetchone()
        if row is None:
            partial = True
            continue
        texts: list[str] = []
        cut = False
        for sha in (row["req_body_sha"], row["resp_body_sha"]):
            if not sha:
                continue
            body_texts, truncated = _blob_texts(db, blob_base, sha)
            texts.extend(body_texts)
            cut = cut or truncated
        if not texts:
            partial = True  # no captured body: nothing to check against
            continue
        checked += 1
        needle = _norm_ws(quote)
        if not any(needle in _norm_ws(t) for t in texts):
            if cut:
                partial = True
            else:
                missing.append(quote[:60])
    if missing:
        return (
            "unverified",
            "quote not found in the cited exchange: " + "; ".join(missing[:3]),
        )
    if checked == 0:
        return ("not_assessed", "no captured body bound any quote")
    if partial:
        return (
            "not_assessed",
            "a cited body is missing or truncated: the quote could not be checked",
        )
    return ("verified", "")


_ENDPOINT_RE = re.compile(r"(?:https?://[^\s\"'<>]+)?(/[A-Za-z0-9._~\-/%{}]{2,})")
_PARAM_RE = re.compile(r"\bparam(?:eter)?\s*[\"'`:=]?\s*([A-Za-z0-9_\-\[\]]{2,})", re.I)


def _endpoint_hint(text: str) -> str:
    """The route a defect lives on, pulled from free text. First path-like
    token wins: heuristic identity, deliberately cheap - the fingerprint
    only needs to be stable, not clever."""
    m = _ENDPOINT_RE.search(text or "")
    return m.group(1) if m else ""


def _param_hint(text: str) -> str:
    m = _PARAM_RE.search(text or "")
    return m.group(1) if m else ""


def _check_evidence(db: sqlite3.Connection, evidence: list[dict]) -> None:
    """Evidence must point at what exists: a quote against a phantom
    exchange is not proof. The ref is checked here, at write time, so the
    report never renders a citation nobody can open."""
    for ev in evidence:
        kind = _ev_kind(ev.get("kind"))
        ref = ev.get("ref")
        if kind == "traffic":
            try:
                tid = int(str(ref).strip())
            except (TypeError, ValueError):
                raise StoreError(
                    f"evidence ref {ref!r} is not a traffic id; cite the captured "
                    "exchange the quote came from"
                ) from None
            row = db.execute("SELECT 1 FROM traffic WHERE id=?", (tid,)).fetchone()
            if row is None:
                raise StoreError(
                    f"evidence cites traffic {tid}, which does not exist - the "
                    "proof must point at a captured exchange"
                )
        elif kind == "blob":
            row = db.execute("SELECT 1 FROM blob WHERE sha=?", (ref,)).fetchone()
            if row is None:
                raise StoreError(
                    f"evidence cites blob {ref!r}, which does not exist - the "
                    "proof must point at a stored body"
                )


def _ev_kind(kind) -> str:
    """Evidence kinds the store knows: traffic, blob, text. A model inventing
    a label ('response', 'http', ...) loses nothing - the quote is what
    matters, so an unknown kind degrades to text instead of refusing the
    whole finding."""
    k = (kind or "text").strip().lower()
    return k if k in ("traffic", "blob", "text") else "text"


def project_store(root: Path) -> Store:
    """Open (and apply schema to) the store of a project folder."""
    return Store(Path(root) / "data" / "db.sqlite")
