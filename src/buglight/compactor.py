"""Cold-digest compaction: fold old settled exploration into digest nodes.

The pure graph algorithms live in coldgraph.py; this module wires them to the
engine and store.

The exploration graph is the record and never shrinks — but the planner's
situation must not drown in it. So: nodes that have been cold (settled,
blood-inactive) for several planner rounds get folded into a digest node —
one consolidated conclusion for "what this area already established", with
covers edges back to every member and member ids signed inline in the body.
Nothing is destroyed or rewritten: a digest is one more node, and any member
can be read whole through node_read.

Two modes:

- minor folds the not-yet-covered cold set into new digests (tiered append);
  existing digests are untouched. Triggered when ≥MINOR_AT uncovered cold
  nodes have aged in.
- major re-derives the whole grouping and reconciles by signature: unchanged
  blocks keep their digest (no LLM call), stale digests are superseded, and
  new/changed blocks are compressed afresh. Triggered when ≥MAJOR_AT active
  digests exist.

Concurrency: one compaction at a time, ≥COOLDOWN_S between runs, off the
planner's hot path (a background thread), and a commit-time liveness recheck
drops any member that revived while the body was being generated — a digest
never covers a hot node.

Budgets: maintenance (round bookkeeping) is free and always runs; folding is
an LLM call and only runs while the tour budget holds. Its tokens are
counted like any other spend — the budget is the budget.
"""

from __future__ import annotations

import hashlib
import threading
import time

from . import prompts, queries, untrusted
from .coldgraph import (
    Block,
    ColdGraph,
    ColdParams,
    apply_stamps,
    block_signature,
    compute_stamp_ops,
)

MINOR_AT = 20  # uncovered cold nodes that trigger a minor fold
MAJOR_AT = 8  # active digests that trigger a major re-group
COOLDOWN_S = 60.0  # min gap between compactions
COMPRESS_MAX_TOKENS = 1500  # the digest body is a conclusion, not a transcript

# bodies are written under prompts.COMPRESSION: its hash salts every block
# signature, so editing the output contract re-derives existing bodies
# instead of reusing ones written before the change
BODY_CONTRACT = hashlib.sha256(prompts.COMPRESSION.encode()).hexdigest()[:16]


class Compactor:
    """One per engine. A None llm is a safe no-op past maintenance."""

    def __init__(
        self,
        store,
        llm=None,
        *,
        spend=None,
        log=None,
        record=None,
        params: ColdParams | None = None,
        minor_at: int = MINOR_AT,
        major_at: int = MAJOR_AT,
        cooldown: float = COOLDOWN_S,
    ):
        self.store = store
        self.llm = llm
        self._spend = spend or (lambda usage: None)
        self._log = log or (lambda summary: None)
        self._record = record or (lambda *a, **kw: None)
        self.params = params or ColdParams()
        self.minor_at = minor_at
        self.major_at = major_at
        self.cooldown = cooldown
        self._lock = threading.Lock()
        self._running = False
        self._last_run: float | None = None
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------- plumbing

    def join(self, timeout: float | None = None) -> None:
        t = self._thread
        if t is not None:
            t.join(timeout)

    def _try_start(self) -> bool:
        with self._lock:
            if self._running:
                return False
            if (
                self._last_run is not None
                and time.monotonic() - self._last_run < self.cooldown
            ):
                return False
            self._running = True
            return True

    def _finish(self) -> None:
        with self._lock:
            self._running = False
            self._last_run = time.monotonic()

    # --------------------------------------------------------------- public

    def on_planner_round(self, *, budget_left: bool = True) -> None:
        """The single entry the planner calls each wake-up: bump the round,
        maintain the cold stamps synchronously, then (if a threshold is hit,
        no compaction is running, and the budget allows) fold in the
        background. Maintenance never calls the LLM; the derived state is
        eventually consistent — fold a later round if this one is skipped."""
        uncompressed, active = self._maintain()
        if not budget_left or self.llm is None:
            return
        need_minor = uncompressed >= self.minor_at
        need_major = active >= self.major_at
        if not (need_minor or need_major):
            return
        if not self._try_start():
            return
        t = threading.Thread(
            target=self._run, args=(need_major,), name="compactor", daemon=True
        )
        self._thread = t
        t.start()

    def _run(self, need_major: bool) -> None:
        try:
            if need_major:
                self.major()
            else:
                self.minor()
        except Exception as exc:  # a broken fold must not kill the engine
            self._log(f"compactor failed: {exc}")
        finally:
            self._finish()

    # ----------------------------------------------------------- maintenance

    def _maintain(self) -> tuple[int, int]:
        """Bump round_no, recompute hot/cold over the whole graph, apply the
        cold_since_round stamps (§2.3). Returns the counts that drive the
        trigger: how many eligible-cold nodes are not yet covered (minor) and
        how many active digests exist (major)."""
        round_no = self.store.bump_round()
        g = queries.cold_graph(self.store)
        stamps = self.store.cold_stamps()
        hot = g.hot_set()
        structural = g.structural_cold(hot)
        ops = compute_stamp_ops(structural, stamps, round_no)
        self.store.apply_stamp_ops(ops)
        stamps = apply_stamps(stamps, ops)
        elig = g.eligible_cold(structural, stamps, round_no, self.params)
        covered = self.store.covered_members()
        uncompressed = sum(1 for nid in elig if nid not in covered)
        active = len(self.store.active_digests())
        return uncompressed, active

    # ----------------------------------------------------------------- folds

    def minor(self) -> None:
        """Fold the not-yet-covered eligible-cold set into new digests
        (tiered append). Existing digests are untouched. A minor may push the
        digest count over MAJOR_AT → merge in the same run."""
        round_no = self.store.round_no()
        g, by_id = self._load()
        stamps = self.store.cold_stamps()
        cvers = self.store.content_versions()
        covered = self.store.covered_members()
        hot = g.hot_set()
        elig = g.eligible_cold(g.structural_cold(hot), stamps, round_no, self.params)
        uncovered = {nid for nid in elig if nid not in covered}
        blocks = g.group(uncovered, self.params)
        if not blocks:
            return  # this batch has no ≥2 connected/shared-parent block
        for b in blocks:
            self._fold_block(g, b, by_id, cvers, self._generation(b, []))
        if len(self.store.active_digests()) >= self.major_at:
            self.major()

    def major(self) -> None:
        """Re-derive the grouping from source over ALL eligible-cold nodes,
        then reconcile against the active digests by signature: unchanged
        blocks keep their digest (no LLM), stale digests are superseded, and
        new/changed blocks are compressed afresh. This is where tiered
        fragments of one direction merge."""
        round_no = self.store.round_no()
        g, by_id = self._load()
        stamps = self.store.cold_stamps()
        cvers = self.store.content_versions()
        active = self.store.active_digests()
        hot = g.hot_set()
        elig = g.eligible_cold(g.structural_cold(hot), stamps, round_no, self.params)
        blocks = g.group(elig, self.params)

        by_sig = {d["payload"].get("signature"): d for d in active}
        desired: set[str] = set()
        to_create: list[Block] = []
        for b in blocks:
            sig = block_signature(b, cvers, BODY_CONTRACT)
            desired.add(sig)
            if sig not in by_sig:
                to_create.append(b)
        # supersede stale digests FIRST (their covers edges go in the same
        # transaction) so a member is never covered by an old and a new digest
        stale = [
            d["id"] for d in active if d["payload"].get("signature") not in desired
        ]
        self.store.supersede_digests([int(i) for i in stale])
        for b in to_create:
            self._fold_block(g, b, by_id, cvers, self._generation(b, active))

    def _fold_block(
        self,
        g: ColdGraph,
        block: Block,
        by_id: dict,
        cvers: dict[int, int],
        generation: int,
    ) -> None:
        """Compress one block and write its digest — with a commit-time
        liveness recheck: between grouping and write the graph may have
        changed, so any member that has gone hot (revived) is dropped from
        the covers set. If the block dissolves below K it is skipped."""
        body = self._compress(g, block, by_id)
        if not body:
            return
        # re-read fresh state and drop any member that revived while we compressed
        fresh = queries.cold_graph(self.store)
        fresh_hot = fresh.hot_set()
        members = [m for m in block.members if m not in fresh_hot]
        if len(members) < self.params.K:
            return  # block revived out from under us — leave those nodes hot
        final = Block(members=tuple(members), anchors=block.anchors)
        payload = {
            "body": body,
            "member_ids": {
                "facts": [m for m in members if by_id[m]["kind"] == "fact"],
                "intents": [m for m in members if by_id[m]["kind"] == "intent"],
            },
            "anchor_ids": list(block.anchors),
            "generation": generation,
            "signature": block_signature(final, cvers, BODY_CONTRACT),
        }
        self.store.add_digest(payload, members)
        self._log(f"compactor folded {len(members)} nodes into a digest")

    def _generation(self, block: Block, active: list[dict]) -> int:
        """A digest's re-digestion generation: 1 for a fresh fold; for a
        major merge, max(generation) over the active digests that overlap
        this block's members, +1."""
        if not active:
            return 1
        member_set = set(block.members)
        best = 0
        for d in active:
            p = d["payload"]
            ids = (p.get("member_ids") or {}).get("facts", []) + (
                p.get("member_ids") or {}
            ).get("intents", [])
            if member_set & set(ids):
                best = max(best, int(p.get("generation") or 0))
        return best + 1

    # ------------------------------------------------------------ the LLM call

    def _compress(self, g: ColdGraph, block: Block, by_id: dict) -> str:
        """The §4 body LLM call on one block. Empty output counts as a
        failed fold — nothing is written, the nodes stay cold-uncovered and
        a later round tries again."""
        t0 = time.monotonic()
        try:
            reply = self.llm.chat(
                [
                    {"role": "system", "content": prompts.COMPRESSION},
                    {
                        "role": "user",
                        # member text is target-derived: framed as data,
                        # like every other block that carries it
                        "content": untrusted.wrap(
                            _build_compression_input(g, block, by_id)
                        ),
                    },
                ],
                max_tokens=COMPRESS_MAX_TOKENS,
            )
        except Exception as exc:
            self._record(
                "compactor", None, time.monotonic() - t0, None, "error", str(exc)[:300]
            )
            self._log(f"compactor compress failed: {exc}")
            return ""
        self._spend(reply.usage)
        self._record(
            "compactor",
            None,
            time.monotonic() - t0,
            reply.usage,
            "ok",
            "",
            via=getattr(reply, "via", ""),
        )
        body = (reply.content or "").strip()
        if not body:
            self._log("compactor compress failed: empty body from model")
        return body

    def _load(self) -> tuple[ColdGraph, dict]:
        g = queries.cold_graph(self.store)
        by_id = {
            int(r["id"]): {
                "kind": r["kind"],
                "state": r["state"],
                "payload": queries._payload(r),
            }
            for r in self.store.db.execute("SELECT id, kind, state, payload FROM node")
        }
        return g, by_id


def _node_summary(by_id: dict, nid: int) -> str:
    return queries._summary(by_id.get(nid, {}).get("payload", {}))


def _build_compression_input(g: ColdGraph, block: Block, by_id: dict) -> str:
    """Render the connected sub-graph for the compression prompt: member
    nodes (summary + id + kind + state + confidence + source), the internal
    lineage edges among members, and — for a shared-parent group — the
    anchor parents as context ("common parent #p"), NOT members."""
    member_set = set(block.members)
    lines = ["[Member nodes (to be compressed)]:"]
    for m in block.members:
        n = by_id.get(m, {})
        payload = n.get("payload", {})
        desc = f"[{n.get('kind', '?')}/{n.get('state', '?')}]"
        line = f"- #{m} {desc} {_node_summary(by_id, m)}"
        attrs = []
        if payload.get("confidence"):
            attrs.append(f"confidence={payload['confidence']}")
        if payload.get("source"):
            attrs.append(f"source={payload['source']}")
        if attrs:
            line += " (" + ", ".join(attrs) + ")"
        lines.append(line)
    edge_lines = sorted(
        f"- #{m} yields/derives→ #{dst}"
        for m in block.members
        for dst in g.children.get(m, ())
        if dst in member_set
    )
    if edge_lines:
        lines.append("")
        lines.append("[Lineage edges between members (parent→child)]:")
        lines.extend(edge_lines)
    if block.anchors:
        lines.append("")
        lines.append(
            "[Common parents / context anchors (not members; only used to "
            "understand which intent these results were explored from)]:"
        )
        for a in block.anchors:
            n = by_id.get(a, {})
            lines.append(f"- #{a} [{n.get('state', '?')}] {_node_summary(by_id, a)}")
    return "\n".join(lines) + "\n"
