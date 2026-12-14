"""The engine: the built-in planner/worker loop.

One engine per project, living inside `buglight serve` (or `buglight run` for
a foreground tour). The planner is the only source of intent; workers claim
one intent at a time on a lease, probe through Egress (scope + pacing +
capture), and write back through buglight.tools - the same dispatch MCP uses.

Budgets are hierarchical and honest: a tour budget in tokens, a turn budget
per intent. When the turn budget runs low the worker is forced into wrap-up:
exploration stops, write-back never does. A zero-finding tour is a valid
outcome; lost work is not.

Context compaction keeps the conversation flat: old tool results become
one-line pointers back to the store (traffic_get, node_read), so a long tour
pays per-turn cost for the work at hand, not for everything it has ever seen.
Cold-digest compaction does the same for the graph: old settled work folds
into digest conclusions (compactor.py), so the planner's situation reads as
"what this area established" instead of a pile of rows.

The lease is kept alive by a sweeper thread (reclaims the dead, heartbeats
the living) so a slow LLM call never loses a claim silently.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from . import crypto, ct, prompts, queries, sandbox, untrusted
from .compactor import Compactor
from .egress import BODY_LIMIT, Egress, IdentityUnknown, ScopeViolation, exchange_digest
from .graph import Store
from .llm import LLMClient, LLMError, Usage
from .project import Project
from .scope import decide
from .tool_filter import ToolFilter
from .tools import (
    EXTRA_WORKER_TOOLS,
    SANDBOX_TOOLS,
    ToolRefused,
    WriteContext,
    call,
    specs_for,
)

if TYPE_CHECKING:
    from .oast import OASTPool

# What the model sees in the conversation: any tool result clipped here.
# Bodies ride whole at birth - the semantic filter cuts, this valve only
# exists so a fail-open filter can never flood the conversation.
RESULT_LIMIT = 10_000

# dns_resolve: a batch is the point, but a bounded one - a huge list or a
# blackholed resolver must grind one turn, never hang the worker thread.
DNS_BATCH_MAX = 100
DNS_DEADLINE = 20.0  # seconds for the whole batch; unfinished names read null
PROBE_BATCH_MAX = 50  # paths per http_probe call: a sweep, not a flood
# Consecutive failed http_request probes in one intent before the engine
# injects prompts.DEAD_PROBES: a mechanical backstop under the prompt, so a
# model that keeps guessing dead hosts cannot grind to the turn cap.
PROBE_FAIL_NUDGE = 6

# Context compaction: the stale block - tool-call payloads and their
# results, older than COMPACT_KEEP_TURNS turns - folds into stubs and
# one-line pointers to the store, but only when the stale bulk crosses
# FOLD_AT. Rewriting a message breaks the provider's prefix cache from
# that byte onward, so folds must be rare and total: one fold is one cache
# break, and between folds the history stays append-only (the cache
# carries everything but the newest turn).
COMPACT_KEEP_TURNS = 3
# FOLD_AT is the window: the fold is an explicit boundary, not a trickle,
# scaled to per-intent conversations and a small tour budget
FOLD_AT = 32_000

# what a folded tool call's payload becomes. The id and the name survive -
# the call stands on the record - only the bytes go
COMPACT_ARGS = "[compact: args in the store - the call stands]"


@dataclass
class EngineConfig:
    planner_nick: str = "default"
    worker_nick: str = "default"
    workers: int = 2
    noise_profile: str = "balanced"
    budget_tokens: int = 400_000  # per tour
    budget_turns_per_intent: int = 24
    budget_seconds_per_intent: float = 1800.0  # wall clock; 0 disables
    # write-back turns a wrapped intent gets before the engine settles it:
    # a model holding a pile of records would meter away the rest of the
    # tour writing them out one call per record
    budget_drain_turns: int = 4
    planner_interval: float = 15.0
    planner_max_turns: int = 6
    planner_patrol_seconds: float = 600.0  # stall backstop: force a round
    sweeper_interval: float = 20.0
    settle_drain_seconds: float = 45.0  # stop() waits this long for write-backs
    # the exchange text in llm_call.trace: on by default - a metering-only
    # run cannot be audited after the fact
    llm_trace: bool = True
    retry_backoff_seconds: float = 2.0  # base pause before an intent re-run


class Engine:
    def __init__(
        self,
        project: Project,
        config: EngineConfig | None = None,
        *,
        planner_llm: LLMClient | None = None,
        worker_llm: LLMClient | None = None,
        egress: Egress | None = None,
        oast: OASTPool | None = None,
        result_filter: ToolFilter | None = None,
    ):
        self.project = project
        self.cfg = config or EngineConfig()
        self.store: Store = project.store()
        # resolved once here (not per round) so the worker roster is fixed for
        # the run and keeps riding the provider prefix cache unchanged
        self._sandbox = self._resolve_sandbox()
        # the planner and worker run on their own models; the planner model also
        # drives cold-digest compression (it shapes the planner's situation)
        self.planner_llm = planner_llm
        self.worker_llm = worker_llm
        self.egress = egress
        self.oast = oast
        self.result_filter = result_filter
        self.stop_event = threading.Event()
        self.finished = False
        self._threads: list[threading.Thread] = []
        self._claims: dict[int, str] = {}
        self._lock = threading.Lock()
        self._spent = Usage()
        self._turns = 0
        self.run_id: int | None = None
        self._last_plan_seen = -1
        self._last_plan_at = 0.0
        # Cold-digest compaction rides the planner loop: maintenance every
        # wake-up, folding in the background while the budget holds.
        self._compactor = Compactor(
            self.store,
            planner_llm,
            spend=self._spend,
            log=lambda summary: self._log("decision", summary),
            record=self._record_llm,
        )

    # ------------------------------------------------------------- lifecycle

    def start(self) -> int:
        # Restart recovery: seal any retest a dead process left wedged.
        self.store.retest_seal_stale()
        cur = self.store.db.execute(
            "INSERT INTO run (agent, objective, budget_tokens, budget_turns)"
            " VALUES ('engine', ?, ?, ?)",
            (
                f"hunt {self.project.name}",
                self.cfg.budget_tokens,
                self.cfg.budget_turns_per_intent,
            ),
        )
        self.store.db.commit()
        self.run_id = int(cur.lastrowid)
        self._log(
            "decision",
            f"engine started: {self.cfg.workers} workers, "
            f"planner={self.cfg.planner_nick}, worker={self.cfg.worker_nick}, "
            f"noise={self.cfg.noise_profile}",
        )
        self._threads = [
            threading.Thread(target=self._sweeper_loop, name="sweeper", daemon=True),
            threading.Thread(target=self._planner_loop, name="planner", daemon=True),
        ]
        for n in range(1, self.cfg.workers + 1):
            self._threads.append(
                threading.Thread(
                    target=self._worker_loop, args=(n,), name=f"worker#{n}", daemon=True
                )
            )
        for t in self._threads:
            t.start()
        return self.run_id

    def stop(self, state: str = "done") -> None:
        self.stop_event.set()
        for t in self._threads:
            if t is not threading.current_thread():
                # a worker mid-intent gets a settle-drain turn to land what
                # it holds; the others are quick loops
                timeout = (
                    self.cfg.settle_drain_seconds
                    if t.name.startswith("worker")
                    else 15.0
                )
                t.join(timeout=timeout)
        self._compactor.join(timeout=15)  # a fold in flight finishes first
        self._end_run(state)
        self.store.close()
        for client in (self.planner_llm, self.worker_llm):
            if client is not None:
                client.close()
        if self.result_filter is not None:
            self.result_filter.close()
        if self.egress is not None:
            self.egress.close()

    def _end_run(self, state: str) -> None:
        """Close the run exactly once: a self-finished tour stays 'done' even
        if a human stops it a minute later."""
        with self._lock:
            if self.run_id is None or self.finished:
                return
            cur = self.store.db.execute(
                "UPDATE run SET state=?, ended_at=datetime('now','localtime') "
                "WHERE id=? "
                "AND ended_at IS NULL",
                (state, self.run_id),
            )
            self.store.db.commit()
            self.finished = True
        if cur.rowcount:
            self._log("decision", f"engine stopped: {state}")

    def wait(self) -> None:
        for t in self._threads:
            t.join()

    # --------------------------------------------------------------- budgets

    def _spend(self, usage: Usage) -> None:
        with self._lock:
            self._spent.add(usage)
            # billed, not raw: cached input rides the cache price, and the
            # meter must not cut a tour short over tokens nobody paid for
            spent = round(self._spent.billed)
            self._turns += 1
            turns = self._turns
        if self.run_id is not None:
            self.store.db.execute(
                "UPDATE run SET spent_tokens=?, spent_turns=? WHERE id=?",
                (spent, turns, self.run_id),
            )
            self.store.db.commit()

    def _budget_left(self) -> bool:
        with self._lock:
            return self._spent.billed < self.cfg.budget_tokens

    # ---------------------------------------------------------------- planner

    def _planner_loop(self) -> None:
        quiet_logged = False
        while not self.stop_event.is_set():
            self.stop_event.wait(self.cfg.planner_interval)
            if self.stop_event.is_set():
                return
            # cold-digest bookkeeping ticks every wake-up (even a silent
            # one - silence ages nodes too); folding is budget-gated inside
            try:
                self._compactor.on_planner_round(budget_left=self._budget_left())
            except Exception as exc:
                self._log("error", f"compactor: {exc}")
            if not self._budget_left():
                if not quiet_logged:
                    self._log("decision", "budget exhausted: planner going quiet")
                    quiet_logged = True
                if self._all_settled():
                    self._log(
                        "decision",
                        "wrap-up complete: every claim settled, tour closing",
                    )
                    self.stop("done")
                    return
                continue  # workers are still writing back what they hold
            seen = self._activity_head()
            patrol_due = (
                time.monotonic() - self._last_plan_at >= self.cfg.planner_patrol_seconds
            )
            if seen == self._last_plan_seen and not patrol_due:
                continue  # nothing changed; silence is a valid plan
            # the patrol round is the stall backstop: a wrong "nothing worth
            # adding" verdict with an empty frontier must not idle the tour
            # forever - time forces another look even when nothing changed
            if self._planner_once():
                self._last_plan_seen = self._activity_head()
                self._last_plan_at = time.monotonic()
            # a deferred (transient-failure) round leaves the markers alone so
            # the next tick retries it rather than idling until patrol

    def _all_settled(self) -> bool:
        """Wrap-up is over when no claim is held and no intent runs: what the
        workers had, they have written back."""
        with self._lock:
            if self._claims:
                return False
        row = self.store.db.execute(
            "SELECT COUNT(*) FROM node WHERE kind='intent' AND state='running'"
        ).fetchone()
        return int(row[0]) == 0

    def _shut_doors(self) -> set[str]:
        """What the roster keeps out of sight: tools whose precondition is
        not live in the store. The gate has a cache cost - the tools array
        rides the provider's prefix cache, so a roster that changes inside
        a conversation re-prices the whole history at full input rate.
        Only a door that stays shut for a tour's whole life is worth
        gating; retest_verdict is the one that qualifies."""
        shut = {"retest_verdict"}
        db = self.store.db
        if db.execute(
            "SELECT 1 FROM retest WHERE state IN ('pending','running') LIMIT 1"
        ).fetchone():
            shut.discard("retest_verdict")
        return shut

    def _planner_once(self) -> bool:
        """Run one planner round. Returns True when the round ran (quiet or
        not) so the caller advances the plan markers; False when a transient
        model failure abandoned it - the round is not counted as done, so the
        next loop tick retries it instead of waiting a full patrol interval
        for the strategy to come back. A deterministic bug returns True: a
        broken plan must not spin the engine."""
        ctx = WriteContext(
            store=self.store,
            actor="planner",
            role="planner",
            run_id=self.run_id,
            oast=self.oast,
        )
        ov = queries.overview(self.store, name=self.project.name, brief=True)
        ov["scope"] = self._scope_brief()
        ov["budget"] = self._budget_brief()
        if sb := self._sandbox_brief():
            ov["sandbox"] = sb
        ctx.opening = ov  # the round's brief: graph_brief diffs against it
        messages = [
            {"role": "system", "content": prompts.PLANNER},
            {
                "role": "user",
                "content": untrusted.wrap(
                    json.dumps(_strip_clock(ov), separators=(",", ":"))
                ),
            },
        ]
        try:
            for _ in range(self.cfg.planner_max_turns):
                reply = self._chat(
                    actor="planner",
                    intent_id=None,
                    messages=messages,
                    tools=specs_for("planner", hidden=self._shut_doors()),
                    attempts=5,
                )
                if not reply.tool_calls:
                    return True  # quiet mode: nothing worth adding is a real plan
                messages.append(_assistant_msg(reply))
                for tc in reply.tool_calls:
                    result = self._run_tool(ctx, tc, wrapping=False)
                    messages.append(_tool_msg(tc.id, result, tc.name))
            return True
        except LLMError as exc:  # transient: the strategy must come back soon
            self._log("error", f"planner round deferred (transient): {exc}")
            return False
        except Exception as exc:  # a broken plan must not kill the engine
            self._log("error", f"planner failed: {exc}")
            return True

    # ----------------------------------------------------------------- worker

    def _worker_loop(self, n: int) -> None:
        owner = f"worker#{n}"
        exhausted_logged = False
        while not self.stop_event.is_set():
            if not self._budget_left():
                if not exhausted_logged:
                    self._log("decision", f"{owner}: budget exhausted, idling")
                    exhausted_logged = True
                self.stop_event.wait(60)
                continue
            claim = self.store.claim_intent(owner)
            if claim is None:
                self.stop_event.wait(2.0)
                continue
            self._work(owner, claim)

    def _work(self, owner: str, claim: dict) -> None:
        """Run one claimed intent. A transient model failure re-runs it
        instead of burying it in 'blocked' - one provider blip must not cost
        a line of inquiry. Anything else settles blocked, with the reason.
        The store is the record: a re-run starts from what the failed run
        already wrote back."""
        nid, token = claim["id"], claim["token"]
        with self._lock:
            self._claims[nid] = token
        ctx = WriteContext(
            store=self.store,
            actor=owner,
            role="worker",
            intent_id=nid,
            token=token,
            run_id=self.run_id,
            oast=self.oast,
        )
        try:
            err: Exception | None = None
            for attempt in range(3):
                err = None
                try:
                    self._run_intent(ctx, owner, claim)
                    return
                except LLMError as exc:
                    err = exc
                    if attempt >= 2 or self.stop_event.is_set():
                        break
                    if not self.store.heartbeat(nid, token):
                        self._log(
                            "decision",
                            f"{owner}: claim on #{nid} lost mid-retry; abandoning",
                            node_id=nid,
                        )
                        return
                    self._log(
                        "decision",
                        f"{owner} intent #{nid}: model error, re-run "
                        f"{attempt + 1}/2: {exc}",
                        node_id=nid,
                    )
                    self.stop_event.wait(self.cfg.retry_backoff_seconds * (attempt + 1))
                except Exception as exc:
                    self._log("error", f"{owner} intent #{nid}: {exc}", node_id=nid)
                    self._settle_blocked(ctx, str(exc)[:300])
                    return
            self._log(
                "error", f"{owner} intent #{nid}: model error after 3 runs: {err}"
            )
            self._settle_blocked(ctx, f"model error: {err}"[:300])
        finally:
            with self._lock:
                self._claims.pop(nid, None)

    def _settle_blocked(self, ctx: WriteContext, reason: str) -> None:
        try:
            self._run_tool(
                ctx,
                _FakeCall("intent_settle", {"state": "blocked", "reason": reason}),
                wrapping=False,
            )
        except ToolRefused:
            pass

    def _run_intent(self, ctx: WriteContext, owner: str, claim: dict) -> None:
        """One pass over the intent: opening, turn loop, settle. Settle is
        either the model's or the engine's - never skipped, and a stop gets
        one settle-drain turn so what the worker holds still lands."""
        nid = claim["id"]
        wrapping = False
        draining = False
        deadline = (
            time.monotonic() + self.cfg.budget_seconds_per_intent
            if self.cfg.budget_seconds_per_intent
            else None
        )
        messages = self._worker_opening(claim, ctx)
        refs: dict[str, str] = {}  # tool_call_id → compact line
        drain = 0  # write-back turns spent since wrapping
        probe_fails = 0  # consecutive failed http_request probes
        nudged = False  # DEAD_PROBES injected once per intent
        for turn in range(self.cfg.budget_turns_per_intent):
            if self.stop_event.is_set():
                if draining:
                    break  # one settle-drain turn is all a stop gets
                draining = True
                wrapping = True
                messages.append({"role": "user", "content": prompts.STOP_WRAP})
            if not self.store.heartbeat(nid, ctx.token):
                self._log(
                    "decision",
                    f"{owner}: claim on #{nid} lost mid-run; abandoning",
                    node_id=nid,
                )
                return
            # wrap-up: the turn budget running low, the wall clock spent, OR
            # the tour budget spent. Exhausted budget buys write-back turns,
            # never more probing - a held claim settles, it does not eat past
            # the cap. The model is told which one it is: a final write-back
            # is a different job from a low turn budget.
            if not wrapping:
                if not self._budget_left():
                    wrapping = True
                    messages.append({"role": "user", "content": prompts.BUDGET_WRAP})
                elif deadline is not None and time.monotonic() > deadline:
                    wrapping = True
                    messages.append({"role": "user", "content": prompts.TIME_WRAP})
                elif turn == self.cfg.budget_turns_per_intent - 2:
                    wrapping = True
                    messages.append({"role": "user", "content": prompts.WRAP_UP})
            _compact_history(messages, refs)
            reply = self._chat(
                actor=owner,
                intent_id=nid,
                messages=messages,
                tools=specs_for("worker", hidden=self._shut_doors())
                + EXTRA_WORKER_TOOLS
                + (SANDBOX_TOOLS if self._sandbox else []),
            )
            if not reply.tool_calls:
                if not wrapping:
                    # silence mid-intent is a chance, not an exit: the
                    # model may simply be done talking - make it write
                    # back before the engine closes the claim
                    wrapping = True
                    messages.append({"role": "user", "content": prompts.WRAP_UP})
                    continue
                break
            messages.append(_assistant_msg(reply))
            settled = False
            for tc in reply.tool_calls:
                if tc.name == "intent_settle":
                    settled = True
                result = self._run_tool(ctx, tc, wrapping=wrapping)
                if tc.name == "http_request":
                    # a probe that never reached the wire (DNS, connect,
                    # timeout) comes back {"error": ...}; a run of them is a
                    # dead path, not progress
                    failed = isinstance(result, dict) and bool(result.get("error"))
                    probe_fails = probe_fails + 1 if failed else 0
                refs[tc.id] = _compact_line(tc.name, result)
                messages.append(_tool_msg(tc.id, result, tc.name))
            if settled:
                return
            if probe_fails >= PROBE_FAIL_NUDGE and not nudged and not wrapping:
                nudged = True
                messages.append({"role": "user", "content": prompts.DEAD_PROBES})
                self._log(
                    "decision",
                    f"{owner} intent #{nid}: {probe_fails} failed probes in a "
                    "row - steered off the loop",
                    node_id=nid,
                )
            if wrapping:
                drain += 1
                if drain >= self.cfg.budget_drain_turns:
                    break  # landed what it held; the engine settles
        # the model stopped talking without settling: settle for it -
        # done if the claim has records behind it, honest exhausted if not
        result = self._run_tool(
            ctx,
            _FakeCall("intent_settle", {"state": "done", "reason": "worker finished"}),
            wrapping=False,
        )
        if isinstance(result, dict) and result.get("error"):
            self._run_tool(
                ctx,
                _FakeCall(
                    "intent_settle",
                    {
                        "state": "exhausted",
                        "reason": "stopped without recording a result",
                    },
                ),
                wrapping=False,
            )

    def _worker_opening(
        self, claim: dict, ctx: WriteContext | None = None
    ) -> list[dict]:
        payload = claim.get("payload", {})
        ov = queries.overview(self.store, name=self.project.name, brief=True)
        ov["scope"] = self._scope_brief()
        ov["budget"] = self._budget_brief()
        if sb := self._sandbox_brief():
            ov["sandbox"] = sb
        if ctx is not None:
            # what the thread was briefed with: graph_brief diffs against it
            ctx.opening = ov
        opening = {
            "intent": {"id": claim["id"], **payload},
            "situation": ov,
        }
        return [
            {"role": "system", "content": prompts.WORKER},
            {
                "role": "user",
                "content": untrusted.wrap(
                    json.dumps(_strip_clock(opening), separators=(",", ":"))
                ),
            },
        ]

    def _scope_brief(self) -> list[dict]:
        """The consent, in the opening: an agent that cannot see the scope
        wastes its budget rediscovering what it may touch."""
        return [
            {"kind": r.kind, "value": r.value, "in_scope": r.in_scope, "note": r.note}
            for r in self.project.scope_rules()
        ]

    def _budget_brief(self) -> dict:
        """What the tour has left, in the opening: the prompts tell the
        model to weigh it, so the situation must carry it."""
        with self._lock:
            spent = round(self._spent.billed)
        return {
            "tour_tokens": self.cfg.budget_tokens,
            "spent_tokens": spent,
            "left_tokens": max(0, self.cfg.budget_tokens - spent),
        }

    # ------------------------------------------------------------- tool bridge

    def _run_tool(self, ctx: WriteContext, tc, wrapping: bool):
        """Execute one model tool call. A refusal is an answer, not a crash:
        the model reads the reason and adjusts."""
        try:
            if tc.name in (
                "http_request",
                "http_probe",
                "dns_resolve",
                "ct_subdomains",
                "crypto",
                "sandbox_exec",
                "graph_brief",
                "traffic_get",
                "node_read",
            ):
                return self._run_probe_tool(ctx, tc, wrapping)
            return call(ctx, tc.name, tc.arguments or {})
        except (ToolRefused, ScopeViolation, IdentityUnknown) as exc:
            return {"error": str(exc)}
        except Exception as exc:
            self._log("error", f"tool {tc.name}: {exc}", node_id=ctx.intent_id)
            return {"error": f"{type(exc).__name__}: {exc}"}

    def _run_probe_tool(self, ctx: WriteContext, tc, wrapping: bool):
        args = tc.arguments or {}
        if tc.name == "http_request":
            if wrapping:
                return {
                    "error": "wrap-up: exploration is closed - record "
                    "findings/coverage and settle the intent"
                }
            if not args.get("method") or not args.get("url"):
                raise ToolRefused("http_request needs method and url")
            cap = self.egress.send(
                args["method"],
                args["url"],
                headers=args.get("headers"),
                body=args.get("body"),
                actor=ctx.actor,
                intent_id=ctx.intent_id,
                identity=args.get("identity"),
            )
            # session management is the workbench's job; the model names
            # the account and never holds its cookie
            return self._cut_at_birth(
                exchange_digest(cap, redact=bool(args.get("identity")))
            )
        if tc.name == "http_probe":
            if wrapping:
                return {
                    "error": "wrap-up: exploration is closed - record "
                    "findings/coverage and settle the intent"
                }
            return self._http_probe(ctx, args)
        if tc.name == "dns_resolve":
            return self._dns_resolve(args.get("hosts"))
        if tc.name == "ct_subdomains":
            return self._ct_subdomains(args.get("domain"))
        if tc.name == "crypto":
            return crypto.run(args)
        if tc.name == "sandbox_exec":
            return self._sandbox_exec(args.get("command"))
        if tc.name == "graph_brief":
            return queries.overview(
                self.store, name=self.project.name, brief=True, baseline=ctx.opening
            )
        if tc.name == "traffic_get":
            return self._traffic_get(
                _need_int(args, "id"), _need_int(args, "offset", default=0)
            )
        if tc.name == "node_read":
            return queries.node_detail(self.store, _need_int(args, "id"))
        raise AssertionError("unreachable")

    def _resolve_sandbox(self) -> tuple[Path, Path] | None:
        """The sandbox's (source, work) dirs if the project enables [sandbox],
        else None. Read once at engine start (not per round), so the roster is
        fixed for the run and the tools array stays prefix-cache stable. A
        config that will not load disables the lane rather than crashing start."""
        try:
            cfg = self.project.config()
        except Exception:
            return None
        if not cfg.sandbox_enabled:
            return None
        return (self.project.sandbox_source_path, self.project.sandbox_work_path)

    def _sandbox_brief(self) -> dict | None:
        """The 'it exists' signal carried in the opening next to scope and
        budget, only when a sandbox is configured. The sandbox_exec schema holds
        the contract; this tells the model the lane is there to reach for."""
        if not self._sandbox:
            return None
        return {
            "exec": "sandbox_exec",
            "net": "none",
            "src": "/src read-only",
            "work": "/work scratch, persists between calls",
        }

    def _sandbox_exec(self, command: Any) -> dict:
        if not self._sandbox:
            raise ToolRefused(
                "no sandbox for this project - set [sandbox] enabled = true in "
                "config/config.toml"
            )
        source, work = self._sandbox
        return sandbox.run(str(command or ""), source=source, work=work)

    def _dns_resolve(self, hosts: Any) -> dict:
        """Resolve a batch of hostnames in one turn - the cheap filter before
        probing an enumeration. Scope is consent: an out-of-scope name is
        refused, never looked up. A/AAAA only (getaddrinfo, no CNAME): enough
        to tell a live host from a dead guess, which is what collapses a
        hostname sweep from one-request-per-turn into one call. Not captured:
        a resolution is triage, not evidence - the model records a fact when
        a result matters."""
        if not isinstance(hosts, list) or not hosts:
            return {"error": "hosts must be a non-empty list"}
        seen: list[str] = []
        for h in hosts[:DNS_BATCH_MAX]:
            h = str(h).strip().rstrip(".").lower()
            if h and h not in seen:
                seen.append(h)
        resolved: dict[str, list[str] | None] = {}
        refused: dict[str, str] = {}
        todo: list[str] = []
        for h in seen:
            decision = decide(h, self.egress.rules)
            if decision.in_scope:
                todo.append(h)
            else:
                refused[h] = decision.reason

        def _one(host: str) -> list[str] | None:
            try:
                infos = socket.getaddrinfo(host, None)
            except (OSError, UnicodeError):
                return None  # NXDOMAIN, no address, or an un-encodable name
            return sorted({info[4][0] for info in infos})

        if todo:
            pool = ThreadPoolExecutor(max_workers=min(len(todo), 16))
            futs = {pool.submit(_one, h): h for h in todo}
            try:
                for fut in as_completed(futs, timeout=DNS_DEADLINE):
                    resolved[futs[fut]] = fut.result()
            except FuturesTimeout:
                pass  # the deadline is the cap: unfinished names read null
            for fut, host in futs.items():
                if host not in resolved:
                    resolved[host] = None
                    fut.cancel()
            pool.shutdown(wait=False)
        return {"resolved": resolved, "refused": refused}

    def _ct_subdomains(self, domain: Any) -> dict:
        """Passive subdomain discovery from CT logs. Scope is consent even for
        a lookup: the domain is enumerated only if it, or its subdomains, are
        in scope - so the one thing that leaves is a domain the engagement
        already covers, never an arbitrary string to an arbitrary host (the
        destination is fixed in ``ct.py``, no argument reaches it). A `*.x`
        wildcard consents to subdomains, not the apex, yet querying the apex is
        how CT finds them - so a synthetic subdomain settles the check.
        Returned names are flagged in/out of scope so the model knows which it
        may then probe; discovery is triage, not evidence, and nothing here is
        captured. A dead CT source is an empty list, never a crash."""
        dom = str(domain or "").strip().strip(".").lower()
        if not dom:
            return {"error": "domain is required"}
        rules = self.egress.rules
        covered = (
            decide(dom, rules).in_scope or decide(f"_ct-probe.{dom}", rules).in_scope
        )
        if not covered:
            raise ToolRefused(
                f"{dom}: neither it nor its subdomains are in scope - not enumerated"
            )
        found = ct.subdomains(dom)
        hosts = [
            {"host": h, "in_scope": decide(h, self.egress.rules).in_scope}
            for h in found
        ]
        out: dict[str, Any] = {"domain": dom, "subdomains": hosts}
        if not hosts:
            out["note"] = "no CT records (the source may be unavailable)"
        return out

    def _http_probe(self, ctx: WriteContext, args: dict) -> dict:
        """Sweep many paths under one base in a single turn - the batch filter
        before hand-crafting requests. Each base+path is one captured request
        through the same scope gate as http_request; the reply clusters by
        status and size bucket so a wall of 404s collapses to one line and the
        live paths stand out. Bounded to PROBE_BATCH_MAX: a sweep, not a flood.
        traffic_get on a returned id pulls any one body whole."""
        base = args.get("base")
        paths = args.get("paths")
        if not base or not isinstance(paths, list) or not paths:
            raise ToolRefused("http_probe needs base and a non-empty paths list")
        method = str(args.get("method") or "GET").upper()
        seen: list[str] = []
        for p in paths:
            p = str(p).strip()
            if p and p not in seen:
                seen.append(p)
        hits: list[dict] = []
        refused: dict[str, str] = {}
        for p in seen[:PROBE_BATCH_MAX]:
            url = base.rstrip("/") + "/" + p.lstrip("/")
            try:
                cap = self.egress.send(
                    method, url, actor=ctx.actor, intent_id=ctx.intent_id
                )
            except (ScopeViolation, IdentityUnknown, OSError) as exc:
                refused[p] = str(exc)
                continue
            hits.append(
                {
                    "path": p,
                    "status": cap.status,
                    "len": len(cap.body),
                    "id": cap.traffic_id,
                }
            )
        out: dict[str, Any] = {"probed": len(hits), "clusters": _cluster_probe(hits)}
        if refused:
            out["refused"] = refused
        return out

    def _cut_at_birth(self, digest: dict) -> dict:
        """The optional local filter cuts noise from a fresh exchange - at
        birth, and only here. traffic_get always returns the body whole;
        whatever is cut stays in the store, and the digest carries its
        address."""
        if self.result_filter is None:
            return digest
        full = len(digest["body"])
        where = (
            f"traffic #{digest['traffic_id']} - full body {full} chars, "
            "traffic_get(id, offset) reads it back"
        )
        body = self.result_filter.apply(digest["body"], where=where)
        if body != digest["body"]:
            digest["body"] = body
            digest["filtered"] = True
            digest["body_chars"] = full
            digest["body_more"] = where
        return digest

    def _traffic_get(self, tid: int, offset: int = 0) -> dict:
        """The response side of one captured exchange. The request is the
        model's own - it wrote it, and the assistant message keeps the
        arguments - so a reread that carried the request doubled it on the
        wire; method + url stay as the label of what this answers.

        A body reads back in whole-head windows from offset: every byte
        reachable, the whole body never minted on the wire at once. The
        full request remains in traffic for the operator's eye and for
        quote verification, which read it from the store, never here."""
        row = self.store.db.execute(
            "SELECT * FROM traffic WHERE id=?", (tid,)
        ).fetchone()
        if row is None:
            return {"error": f"no traffic #{tid}"}
        try:
            headers = json.loads(row["resp_headers"] or "{}")
        except (json.JSONDecodeError, TypeError):
            headers = {}
        body = ""
        sha = row["resp_body_sha"]
        if sha:
            blob = self.store.db.execute(
                "SELECT path FROM blob WHERE sha=?", (sha,)
            ).fetchone()
            if blob and self.egress and self.egress.blob_dir:
                data = (self.egress.blob_dir / blob["path"]).read_bytes()
                body = data.decode("utf-8", "replace")
        out = {
            "traffic_id": row["id"],
            "method": row["method"],
            "url": row["url"],
            "status": row["status"],
            "resp_headers": headers,
            "resp_len": row["resp_len"],
            "mime": row["mime"],
            "duration_ms": row["duration_ms"],
        }
        if offset == 0 and len(body) <= BODY_LIMIT:
            out["resp_body"] = body
            out["truncated"] = False
            return out
        start = max(offset, 0)
        window = body[start : start + BODY_LIMIT]
        out["resp_body"] = window
        out["truncated"] = True
        out["window"] = f"{start}..{start + len(window)} of {len(body)}"
        if start + len(window) < len(body):
            out["more"] = (
                f"traffic #{tid} continues - traffic_get with offset "
                f"{start + len(window)}"
            )
        return out

    # ------------------------------------------------------------------ misc

    def _activity_head(self) -> int:
        row = self.store.db.execute(
            "SELECT COALESCE(MAX(id), 0) AS m FROM activity"
        ).fetchone()
        return int(row["m"])

    def _sweeper_loop(self) -> None:
        while not self.stop_event.is_set():
            self.stop_event.wait(self.cfg.sweeper_interval)
            if self.stop_event.is_set():
                return
            try:
                self.store.reclaim_stale()
                with self._lock:
                    claims = dict(self._claims)
                for nid, token in claims.items():
                    self.store.heartbeat(nid, token)
            except Exception as exc:
                self._log("error", f"sweeper: {exc}")

    # ------------------------------------------------------------ model calls

    def _chat(
        self,
        *,
        actor: str,
        intent_id: int | None,
        messages: list[dict],
        tools: list[dict] | None = None,
        **kw,
    ):
        """One model call, metered. Every exchange gets a row in llm_call:
        when a tour misbehaves, this is the record of what the model was
        shown and what it did."""
        t0 = time.monotonic()
        trace = None
        if self.cfg.llm_trace:
            trace = json.dumps({"messages": messages}, default=str)[:200_000]
        # the planner and the worker run on their own models; everything that is
        # not the planner (the workers) uses the worker model
        client = self.planner_llm if actor == "planner" else self.worker_llm
        try:
            reply = client.chat(messages, tools=tools, **kw)
        except Exception as exc:
            self._record_llm(
                actor, intent_id, time.monotonic() - t0, None, "error", str(exc)[:300]
            )
            raise
        self._spend(reply.usage)
        self._record_llm(
            actor,
            intent_id,
            time.monotonic() - t0,
            reply.usage,
            "ok",
            "",
            trace,
            via=getattr(reply, "via", ""),
        )
        return reply

    def _record_llm(
        self,
        actor: str,
        intent_id: int | None,
        latency: float,
        usage: Usage | None,
        status: str,
        error: str = "",
        trace: str | None = None,
        via: str = "",
    ) -> None:
        """Metering must never break the tour: a failed insert is dropped."""
        client = self.planner_llm if actor == "planner" else self.worker_llm
        model = (
            via
            or getattr(getattr(client, "profile", None), "model", "")
            or (self.cfg.planner_nick if actor == "planner" else self.cfg.worker_nick)
        )
        try:
            self.store.db.execute(
                "INSERT INTO llm_call (run_id, actor, intent_id, model,"
                " latency_ms, prompt_tokens, completion_tokens, cached_tokens,"
                " status, error, trace)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    self.run_id,
                    actor,
                    intent_id,
                    model,
                    int(latency * 1000),
                    usage.prompt_tokens if usage else 0,
                    usage.completion_tokens if usage else 0,
                    usage.cached_tokens if usage else 0,
                    status,
                    error or None,
                    trace,
                ),
            )
            self.store.db.commit()
        except Exception:
            pass

    def _log(
        self, kind: str, summary: str, detail: str = "", node_id: int | None = None
    ) -> None:
        self.store.db.execute(
            "INSERT INTO activity (run_id, node_id, actor, kind, summary, detail)"
            " VALUES (?, ?, 'engine', ?, ?, ?)",
            (self.run_id, node_id, kind, summary, detail or None),
        )
        self.store.db.commit()


# ------------------------------------------------------------------ helpers


class _FakeCall:
    """A tool call the engine itself makes (settle on the model's behalf)."""

    def __init__(self, name: str, arguments: dict):
        self.id = ""
        self.name = name
        self.arguments = arguments


def _probe_bucket(n: int) -> str:
    """Coarse size bucket so near-identical responses (a 404 page, a login
    wall) cluster together instead of each reading as its own line."""
    if n < 512:
        return "<0.5k"
    if n < 4096:
        return "0.5-4k"
    if n < 32768:
        return "4-32k"
    return ">32k"


def _cluster_probe(hits: list[dict]) -> list[dict]:
    """Group probe hits by (status, size bucket): a wall of identical 404s
    becomes one row with a count, the few live paths stand out. Rarer
    clusters first - a singleton 200 among 404s is usually the find. Up to
    five sample paths (with traffic ids) per cluster."""
    clusters: dict[tuple[int, str], dict] = {}
    for h in hits:
        key = (h["status"], _probe_bucket(h["len"]))
        c = clusters.get(key)
        if c is None:
            c = {"status": h["status"], "size": key[1], "count": 0, "paths": []}
            clusters[key] = c
        c["count"] += 1
        if len(c["paths"]) < 5:
            c["paths"].append({"path": h["path"], "id": h["id"]})
    return sorted(clusters.values(), key=lambda c: c["count"])


def _need_int(args: dict, name: str, *, default: int | None = None) -> int:
    """A required integer tool argument. A missing or unparseable value is a
    ToolRefused the model reads, not a KeyError/int() crash logged as noise."""
    raw = args.get(name)
    if raw is None or raw == "":
        if default is not None:
            return default
        raise ToolRefused(f"{name} is required (an integer)")
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ToolRefused(f"{name} must be an integer, got {raw!r}") from None


def _assistant_msg(reply) -> dict:
    return {
        "role": "assistant",
        "content": reply.content or "",
        "tool_calls": [
            {
                "id": tc.id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": json.dumps(tc.arguments or {}),
                },
            }
            for tc in reply.tool_calls
        ],
    }


def _strip_clock(obj: Any) -> Any:
    """Timestamps out of the opening. The model has no clock to weigh them
    (staleness is the engine's judgment, already made), so every
    created_at is pure resend cost on every turn of the intent."""
    if isinstance(obj, dict):
        return {
            k: _strip_clock(v)
            for k, v in obj.items()
            if k not in ("created_at", "updated_at", "heartbeat_at")
        }
    if isinstance(obj, list):
        return [_strip_clock(v) for v in obj]
    return obj


def _where(name: str, result) -> str:
    """Where the full record lives. The store is the record; the
    conversation only needs to know how to get back to it."""
    if not isinstance(result, dict):
        return ""
    tid = result.get("traffic_id")
    if tid is None and name == "traffic_get":
        tid = result.get("id")
    if tid is not None:
        return f"traffic #{tid} - traffic_get(id, offset) reads it back"
    nid = result.get("id")
    if name == "node_read" and nid is not None:
        return f"node #{nid} - node_read(id) reads it back"
    if name in ("intent_settle", "goal_close", "hint_close") and nid is not None:
        return f"#{nid} {result.get('state', 'closed')}"
    if nid is not None:
        if name == "coverage_record":
            return f"coverage #{nid} recorded"
        return f"node #{nid} recorded - read via node_read"
    return ""


def _compact_line(name: str, result) -> str:
    """One line a full tool result collapses to. Never carries the result -
    only where it lives."""
    where = _where(name, result)
    if where:
        return f"[compact: {name} → {where}]"
    if isinstance(result, dict) and result.get("error"):
        return f"[compact: {name} refused: {str(result['error'])[:160]}]"
    return f"[compact: {name} done - the store holds the record]"


def _compact_history(
    messages: list[dict], refs: dict[str, str], fold_at: int = FOLD_AT
) -> bool:
    """Fold the stale block - call payloads into stubs, tool results into
    pointers - once when the stale bulk crosses fold_at, all of it at once,
    never otherwise. A rewrite breaks the provider's prefix cache from that
    byte onward, so between folds the history stays append-only and the
    cache carries everything but the newest turn. The fold is idempotent: a
    pointer is frozen, its bytes never minted again.

    The store is the record, the conversation is working memory: what was
    exchanged lives in traffic/blobs/graph and comes back verbatim through
    traffic_get and node_read. This keeps the per-turn resend cost flat
    instead of quadratic - turns are paid for by the work at hand, not
    by everything the worker has ever seen."""
    names: dict[str, str] = {}
    groups: list[tuple[int, list[int]]] = []  # (assistant, tool msgs) per turn
    for i, m in enumerate(messages):
        if m["role"] == "assistant":
            tcs = m.get("tool_calls") or []
            if not tcs:
                continue
            for tc in tcs:
                names[tc["id"]] = tc["function"]["name"]
            groups.append((i, []))
        elif m["role"] == "tool" and groups:
            groups[-1][1].append(i)
    stale = max(0, len(groups) - COMPACT_KEEP_TURNS)
    if not stale:
        return False
    # the gate is on the stale bulk itself: a fold must be worth its cache
    # break, so it fires only when there is at least fold_at bytes to cut -
    # fold frequency then scales with what folding removes, whatever the
    # turn size. Call payloads count like results: on a live tour they
    # outweighed results 23k to 16k chars, and a results-only gate never
    # fired at all while the payloads grew the window without bound
    bulk = 0
    for a_idx, t_idx in groups[:stale]:
        bulk += sum(
            len(tc.get("function", {}).get("arguments") or "")
            for tc in (messages[a_idx].get("tool_calls") or [])
        )
        bulk += sum(len(messages[i].get("content") or "") for i in t_idx)
    if bulk <= fold_at:
        return False  # still cheap: not one byte rewritten
    folded = False
    for a_idx, t_idx in groups[:stale]:
        for tc in messages[a_idx].get("tool_calls") or []:
            fn = tc.get("function") or {}
            if "[compact:" in (fn.get("arguments") or "")[:200]:
                continue  # already a stub, frozen
            fn["arguments"] = COMPACT_ARGS
            folded = True
        for i in t_idx:
            m = messages[i]
            if "[compact:" in m["content"][:200]:
                continue  # already a pointer, frozen
            call_id = m.get("tool_call_id", "")
            name = names.get(call_id, "tool")
            pointer = refs.get(
                call_id, f"[compact: {name} - the store holds the record]"
            )
            m["content"] = untrusted.wrap(pointer)
            folded = True
    return folded


def _tool_msg(call_id: str, result, name: str = "tool") -> dict:
    content = json.dumps(result, default=str)
    if len(content) > RESULT_LIMIT:
        where = _where(name, result) or "the store holds the record"
        content = content[:RESULT_LIMIT] + f" …[truncated: {where}]"
    return {
        "role": "tool",
        "tool_call_id": call_id,
        # every tool result is target-derived until proven otherwise: the
        # frame marks it as data, whatever it claims to be
        "content": untrusted.wrap(content),
    }
