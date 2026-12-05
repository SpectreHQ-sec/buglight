"""Cold-digest: pure graph algorithms for cold-node compression.

The exploration graph ages: fresh work is hot (the planner must see it whole),
old settled work is cold (it matters as a conclusion, not as rows). This
module decides which is which and how cold nodes fold into digest blocks —
and nothing else. It is deliberately free of any DB or LLM dependency so the
hot/cold judgment, the connectivity grouping and the singleton rescue can be
unit-tested in isolation; callers translate store rows into the light
CGNode/CGEdge views and feed the per-node bookkeeping (cold_since stamps,
content versions) alongside.

One deliberate rule: deleted intents are not foldable — a deleted line of
inquiry must not survive inside a digest.

Edge direction convention (matches graph.Store): every edge src→dst means
src is the parent/upstream and dst is the child/downstream, for ALL
relations. "Downstream" therefore follows src→dst. The 'covers' relation
(digest→member) is a derived view layer, not exploration causality, and is
never part of the cold graph.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

COLD_SINCE_ROUNDS = 6  # a node must be cold this many rounds before it folds
MIN_BLOCK = 2  # blocks smaller than this stay unfolded (a true singleton)


@dataclass(frozen=True)
class ColdParams:
    """The tunable thresholds (R=6 cold rounds, K=2 minimum block)."""

    R: int = COLD_SINCE_ROUNDS
    K: int = MIN_BLOCK


@dataclass(frozen=True)
class CGNode:
    id: int
    kind: str
    state: str


@dataclass(frozen=True)
class CGEdge:
    src: int
    rel: str
    dst: int


@dataclass(frozen=True)
class StampOp:
    """One cold_since_round change: set=True stamps `round`; set=False
    clears the stamp (the node revived / turned hot again)."""

    id: int
    set: bool
    round: int = 0


@dataclass(frozen=True)
class Block:
    """A group of cold nodes to fold into one digest, plus the external
    parent nodes that anchor them (§3.1 "parents are anchors, not members"):
    anchors are fed to the compressor as context but never become members,
    never get a covers edge."""

    members: tuple[int, ...]  # sorted; the nodes this digest covers
    anchors: tuple[int, ...]  # sorted; external (non-member) parents


def is_live_intent(n: CGNode) -> bool:
    """A not-yet-settled intent — the frontier that keeps its ancestors hot.
    paused counts as live (it may still resume); settled = done/blocked/
    exhausted/stopped/deleted."""
    return n.kind == "intent" and n.state in ("open", "running", "paused")


def foldable_kind(n: CGNode) -> bool:
    """Only facts and settled intents fold; finding/goal/hint/digest never
    do. A deleted intent does not fold either — a deleted line of inquiry
    must not be resurrected inside a digest body."""
    if n.kind == "fact":
        return True
    return n.kind == "intent" and n.state != "deleted"


class ColdGraph:
    def __init__(self, nodes: list[CGNode], edges: list[CGEdge]):
        self.nodes: dict[int, CGNode] = {n.id: n for n in nodes}
        self.children: dict[int, list[int]] = {}
        self.parents: dict[int, list[int]] = {}
        for e in edges:
            if e.rel == "covers":  # derived view layer, not causality
                continue
            if e.src not in self.nodes or e.dst not in self.nodes:
                continue
            self.children.setdefault(e.src, []).append(e.dst)
            self.parents.setdefault(e.dst, []).append(e.src)

    def hot_set(self) -> set[int]:
        """Hot = a live intent, an ancestor of a live intent (following
        edges upstream), or a direct child of a live intent (its fresh facts
        stay hot while the intent runs). Everything else is cold-eligible.
        "Any live branch keeps the whole chain hot" falls out of ancestor
        marking. Iterative, so deep chains are fine."""
        hot: set[int] = set()
        stack = [n.id for n in self.nodes.values() if is_live_intent(n)]
        while stack:
            nid = stack.pop()
            if nid in hot:
                continue
            hot.add(nid)
            stack.extend(self.parents.get(nid, ()))
        # a live intent's direct children (its fresh facts) stay hot (rule 1)
        for n in self.nodes.values():
            if is_live_intent(n):
                hot.update(self.children.get(n.id, ()))
        return hot

    def structural_cold(self, hot: set[int]) -> set[int]:
        """Foldable nodes that are not hot — settled + blood-inactive,
        before the ≥R debounce is applied."""
        return {
            n.id for n in self.nodes.values() if foldable_kind(n) and n.id not in hot
        }

    def eligible_cold(
        self,
        structural_cold: set[int],
        cold_since: dict[int, int | None],
        round_no: int,
        params: ColdParams,
    ) -> set[int]:
        """Structural cold narrowed to nodes continuously cold for ≥R rounds
        (§2.3). A node with no stamp, or one that has not aged R rounds yet,
        is held in the hot region a while longer (bias to conservative)."""
        out: set[int] = set()
        for nid in structural_cold:
            cs = cold_since.get(nid)
            if cs is not None and round_no - cs >= params.R:
                out.add(nid)
        return out

    def group(self, nodes: set[int], params: ColdParams) -> list[Block]:
        """Partition `nodes` into foldable blocks (§3 + §3.1). Two passes of
        union-find:

        rule ①  connect cold nodes joined by a real exploration edge;
        rule ②  connect the LEFTOVER singletons that share a common direct
                parent (§3.1 — rescues the "hot hub + flat dead leaves"
                fan-out), without disturbing any already-formed ≥2 block.

        Only components of size ≥K survive (§3① skips degenerate singletons).
        """
        uf = _UnionFind(nodes)
        # rule ①: real cold↔cold edges
        for src in nodes:
            for dst in self.children.get(src, ()):
                if dst in nodes:
                    uf.union(src, dst)
        # rule ②: leftover singletons sharing a common parent
        by_parent: dict[int, list[int]] = {}
        for comp in uf.components().values():
            if len(comp) != 1:
                continue  # only rescue singletons; never re-shuffle ≥2 blocks
            s = comp[0]
            for par in self.parents.get(s, ()):
                if self.nodes[par].kind == "digest":
                    continue  # anchor must be a real node, not a digest
                by_parent.setdefault(par, []).append(s)
        for sibs in by_parent.values():
            if len(sibs) < 2:
                continue  # a lone cold child under a parent stays a singleton
            for s in sibs[1:]:
                uf.union(sibs[0], s)
        # emit surviving components as blocks, each with its anchors
        blocks: list[Block] = []
        for comp in uf.components().values():
            if len(comp) < params.K:
                continue
            members = tuple(sorted(comp))
            member_set = set(members)
            anchor_set: set[int] = set()
            for m in members:
                for par in self.parents.get(m, ()):
                    if par in member_set:
                        continue
                    pn = self.nodes.get(par)
                    if pn is None or pn.kind == "digest":
                        continue
                    anchor_set.add(par)
            blocks.append(Block(members=members, anchors=tuple(sorted(anchor_set))))
        # deterministic order: by smallest member id
        blocks.sort(key=lambda b: b.members[0])
        return blocks


def compute_stamp_ops(
    structural_cold: set[int],
    cold_since: dict[int, int | None],
    round_no: int,
) -> list[StampOp]:
    """The cold_since_round bookkeeping for this round (§2.3): stamp a node
    the round it FIRST goes cold (empty→round_no) and clear the stamp when it
    is no longer cold. Never re-stamp an already-stamped cold node — that is
    what preserves "how long it has been cold" (measure the round it turned
    cold, not the round it last turned hot)."""
    ops: list[StampOp] = []
    for nid in sorted(structural_cold):
        if cold_since.get(nid) is None:
            ops.append(StampOp(id=nid, set=True, round=round_no))
    for nid, cs in sorted(cold_since.items()):
        if cs is not None and nid not in structural_cold:
            ops.append(StampOp(id=nid, set=False))
    return ops


def apply_stamps(
    cold_since: dict[int, int | None], ops: list[StampOp]
) -> dict[int, int | None]:
    """Fold just-applied ops into the stamp map so eligibility can be
    computed without a re-read. Returns a new map."""
    out = dict(cold_since)
    for o in ops:
        out[o.id] = o.round if o.set else None
    return out


def block_signature(
    block: Block, content_versions: dict[int, int], contract: str = ""
) -> str:
    """The change-detection key (§5.3): a hash over the sorted member ids +
    each member's content_version, plus the anchor ids + versions (so an
    anchor's summary/state change also invalidates a cached body), plus the
    body contract salt. A re-compaction whose block matches an existing
    active digest's signature reuses the stored body and skips the LLM
    entirely — so a change in how a body must be written is a change in the
    key, and bodies written under an older contract re-fold instead of
    being reused."""
    h = hashlib.sha256()
    h.update(f"c:{contract};".encode())
    for m in block.members:
        h.update(f"m:{m}:{content_versions.get(m, 0)};".encode())
    for a in block.anchors:
        h.update(f"a:{a}:{content_versions.get(a, 0)};".encode())
    return h.hexdigest()


class _UnionFind:
    def __init__(self, nodes: set[int]):
        self.parent = {n: n for n in nodes}

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[ra] = rb

    def components(self) -> dict[int, list[int]]:
        out: dict[int, list[int]] = {}
        for nid in self.parent:
            out.setdefault(self.find(nid), []).append(nid)
        return out
