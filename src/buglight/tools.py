"""Write tools: one dispatch for the engine and for MCP.

Every write the discipline allows goes through here; every write it forbids
simply does not exist as a tool. The gates live in the tool and the store, not
in any prompt:

- ``finding_report`` needs evidence; the score comes from the CVSS vector;
- ``coverage_record`` needs evidence for a negative, a reason for a ruling;
- ``goal_prove`` needs backing (findings or coverage rows), never vibes;
- ``intent_add`` is the planner's alone - a worker that wants a new direction
  records a fact and lets the planner turn it into work;
- ``kill`` and scope editing are human faces (CLI/UI). They are not tools.

Roles: ``planner``, ``worker``, ``harness`` (an external MCP client playing
both), ``operator`` (the human through CLI/UI). Same discipline, one code path.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .graph import Store, StoreError

if TYPE_CHECKING:
    from .config import Config
    from .oast import OASTPool

# role -> tool names it may call
PLANNER_TOOLS = {
    "intent_add",
    "intent_withdraw",
    "goal_add",
    "goal_prove",
    "fact_record",
    "finding_report",
    "finding_update",
    "coverage_record",
    "asset_record",
    "ask_operator",
    "activity_note",
    "intent_settle",
    "oob_alloc",
    "oob_events",
    "mailbox_check",
    "mailbox_read",
}
WORKER_TOOLS = {
    "fact_record",
    "finding_report",
    "finding_update",
    "coverage_record",
    "asset_record",
    "ask_operator",
    "activity_note",
    "intent_settle",
    "retest_verdict",
    "oob_alloc",
    "oob_events",
    "mailbox_check",
    "mailbox_read",
}
OPERATOR_TOOLS = PLANNER_TOOLS | {
    "hint_add",
    "hint_close",
    "goal_close",
    "finding_triage",
    "retest_start",
    "retest_verdict",
}
HARNESS_TOOLS = PLANNER_TOOLS | {
    "hint_add",
    "hint_close",
    "goal_close",
    "retest_start",
    "retest_verdict",
}

ROLE_TOOLS = {
    "planner": PLANNER_TOOLS,
    "worker": WORKER_TOOLS,
    "harness": HARNESS_TOOLS,
    "operator": OPERATOR_TOOLS,
}


class ToolRefused(RuntimeError):
    """The discipline said no. The message says why."""


@dataclass
class WriteContext:
    store: Store
    actor: str = "agent"
    role: str = "worker"
    intent_id: int | None = None  # the intent this actor is working on
    token: str | None = None  # its claim lease - the settle fence
    run_id: int | None = None
    log: bool = True
    oast: OASTPool | None = None  # None → the project config's pool
    config: Config | None = None  # None → the project's config/config.toml
    opening: dict | None = None  # the situation this thread was briefed with

    def note(
        self, kind: str, summary: str, detail: str = "", node_id: int | None = None
    ) -> None:
        if not self.log:
            return
        self.store.db.execute(
            "INSERT INTO activity (run_id, node_id, actor, kind, summary, detail)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (self.run_id, node_id, self.actor, kind, summary, detail or None),
        )
        self.store.db.commit()


# --------------------------------------------------------------------------
# handlers: (ctx, args) -> dict. Validation is explicit so refusals read well.
# --------------------------------------------------------------------------


def _need(args: dict, *names: str) -> None:
    missing = [n for n in names if not args.get(n)]
    if missing:
        raise ToolRefused(f"missing required: {', '.join(missing)}")


def _int_list(args: dict, name: str) -> list[int]:
    raw = args.get(name) or []
    if not isinstance(raw, list):
        raise ToolRefused(f"{name} must be a list of node ids")
    return [int(x) for x in raw]


def _str_list(args: dict, name: str) -> list[str]:
    raw = args.get(name) or []
    if not isinstance(raw, list):
        raise ToolRefused(f"{name} must be a list of strings")
    return [str(x).strip() for x in raw if str(x).strip()]


# Summaries that carry no work. The planner slips one in when it scaffolds a
# call it means to fill later; the frontier then holds a stub a worker must
# burn a claim on. Refused at the door - a mis-created intent is withdrawn, not
# parked. Compared case-folded and stripped.
_STUB_SUMMARIES = frozenset(
    {
        "placeholder",
        "tbd",
        "todo",
        "stub",
        "test",
        "xxx",
        "n/a",
        "na",
        "none",
        "...",
        "-",
    }
)


def _as_int(args: dict, name: str) -> int | None:
    """An optional integer argument. A value that will not parse is a refusal
    the model can read, not an int() crash buried in a stack trace."""
    raw = args.get(name)
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ToolRefused(f"{name} must be an integer, got {raw!r}") from None


def intent_add(ctx: WriteContext, args: dict) -> dict:
    """New work in the frontier. The planner's alone: one generator of intent
    keeps the frontier coherent instead of a shouting match."""
    if ctx.role not in ("planner", "operator", "harness"):
        raise ToolRefused("only the planner adds intents; record a fact instead")
    _need(args, "summary")
    summary = str(args["summary"]).strip()
    if not summary or summary.lower() in _STUB_SUMMARIES:
        raise ToolRefused(
            "an intent needs a real summary - what to test and where - not a "
            "placeholder; fill it in, or do not create the intent"
        )
    todos = args.get("todos") or []
    payload = {"summary": summary}
    if args.get("hypothesis"):
        payload["hypothesis"] = args["hypothesis"]
    if todos:
        payload["todos"] = todos
    nid = ctx.store.add_node(
        "intent", "open", payload, priority=int(args.get("priority", 0))
    )
    for pid in _int_list(args, "parent_ids"):
        ctx.store.add_edge(pid, nid, "spawns")
    if args.get("goal_id"):
        ctx.store.add_edge(int(args["goal_id"]), nid, "spawns")
    ctx.note("writeback", f"intent added: {args['summary']}", node_id=nid)
    return {"id": nid}


def finding_triage(ctx: WriteContext, args: dict) -> dict:
    """The human's axis on a finding: confirmed / dismissed. Never an agent's -
    refused by role before any store is touched."""
    if ctx.role != "operator":
        raise ToolRefused("triage is the human's alone")
    _need(args, "finding_id", "triage")
    try:
        out = ctx.store.set_triage(
            int(args["finding_id"]), args["triage"], args.get("reason", "")
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note(
        "decision",
        f"finding #{args['finding_id']} triaged: "
        f"{args['triage']}"
        + (f" ({args.get('reason')})" if args.get("reason") else ""),
        node_id=int(args["finding_id"]),
    )
    return out


def retest_start(ctx: WriteContext, args: dict) -> dict:
    """Open a retest of a finding's proof. The snapshot freezes what is being
    retested; one active retest per finding."""
    _need(args, "finding_id")
    try:
        rid = ctx.store.retest_start(
            int(args["finding_id"]),
            created_by=ctx.actor,
            constraints=args.get("constraints"),
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note(
        "writeback",
        f"retest opened for finding #{args['finding_id']}",
        node_id=int(args["finding_id"]),
    )
    return {"id": rid, "finding_id": int(args["finding_id"]), "state": "pending"}


def retest_verdict(ctx: WriteContext, args: dict) -> dict:
    """Conclude a retest with checked proof. verdict: reproduced / fixed /
    inconclusive - summary and evidence are mandatory, an inconclusive must
    say what it checked and what blocked it. A second, different verdict on
    the same retest is refused."""
    _need(args, "retest_id", "verdict", "summary", "evidence")
    try:
        out = ctx.store.retest_verdict(
            int(args["retest_id"]),
            args["verdict"],
            args["summary"],
            args["evidence"],
            verification_level=args.get("verification_level"),
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note(
        "writeback",
        f"retest #{args['retest_id']} verdict: {args['verdict']}",
        node_id=int(args.get("finding_id") or 0) or None,
    )
    return out


def intent_settle(ctx: WriteContext, args: dict) -> dict:
    """Finish the claimed intent: done, blocked (with the reason), exhausted,
    or stopped. The lease token is the fence - a worker whose claim was
    reclaimed cannot settle what is no longer its own. And done means done:
    a claim with nothing behind it is refused (like goal_prove) - an honest
    empty run settles exhausted or blocked and says why."""
    _need(args, "state")
    if args["state"] not in ("done", "blocked", "exhausted", "stopped"):
        raise ToolRefused("state must be done, blocked, exhausted or stopped")
    if ctx.intent_id is None or not ctx.token:
        raise ToolRefused("no claimed intent in this context")
    if args["state"] == "done":
        row = ctx.store.db.execute(
            "SELECT (SELECT COUNT(*) FROM edge e JOIN node n ON n.id=e.dst_id"
            "  WHERE e.src_id=? AND e.rel='yields'"
            "  AND n.kind IN ('fact','finding'))"
            " + (SELECT COUNT(*) FROM coverage WHERE intent_id=?) AS records",
            (ctx.intent_id, ctx.intent_id),
        ).fetchone()
        if int(row["records"]) == 0:
            raise ToolRefused(
                "settle done needs a record behind the claim: a finding, a "
                "fact or coverage. An honest empty run settles exhausted or "
                "blocked with the reason."
            )
    if args["state"] in ("blocked", "exhausted") and not args.get("reason"):
        raise ToolRefused(f"{args['state']} needs a reason - the graph must say why")
    ok = ctx.store.settle_intent(
        ctx.intent_id, ctx.token, args["state"], args.get("reason", "")
    )
    if not ok:
        raise ToolRefused(
            "the lease was lost - this intent belongs to someone else now"
        )
    ctx.note(
        "writeback",
        f"intent #{ctx.intent_id} settled: {args['state']}"
        + (f" ({args.get('reason')})" if args.get("reason") else ""),
        node_id=ctx.intent_id,
    )
    return {"id": ctx.intent_id, "state": args["state"]}


def intent_withdraw(ctx: WriteContext, args: dict) -> dict:
    """Retract an intent created in error. The planner's undo for its own
    slip: add's inverse, same owner. Fenced like settle - only an unclaimed
    (open) intent withdraws; once a worker holds the lease the story is the
    worker's to settle, and a settled intent is already closed."""
    if ctx.role not in ("planner", "operator", "harness"):
        raise ToolRefused("only the planner withdraws intents")
    intent_id = _as_int(args, "intent_id")
    if intent_id is None:
        raise ToolRefused("missing required: intent_id")
    try:
        ctx.store.withdraw_intent(intent_id)
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note("decision", f"intent #{intent_id} withdrawn", node_id=intent_id)
    return {"id": intent_id, "state": "deleted"}


def _fence(ctx: WriteContext) -> None:
    """A worker's write-back must come from the claim it says it comes from.
    Settle was already fenced by token; this is the same fence on every
    write-back, so a zombie worker whose lease was taken over cannot
    scribble into the new holder's story."""
    if ctx.intent_id is None or ctx.token is None:
        return
    if not ctx.store.claim_alive(ctx.intent_id, ctx.token):
        raise ToolRefused(
            "claim lost: this intent was reclaimed - write it under the "
            "claim you hold now, or record nothing"
        )


def goal_add(ctx: WriteContext, args: dict) -> dict:
    """What would count as success. Todos are the plan of record."""
    if ctx.role not in ("planner", "operator", "harness"):
        raise ToolRefused("only the planner adds goals")
    _need(args, "text")
    nid = ctx.store.add_node(
        "goal",
        "open",
        {
            "text": args["text"],
            "todos": args.get("todos") or [],
            "risk_classes": _str_list(args, "risk_classes"),
        },
    )
    ctx.note("writeback", f"goal added: {args['text']}", node_id=nid)
    return {"id": nid}


def goal_close(ctx: WriteContext, args: dict) -> dict:
    """The human closes a goal (met or abandoned). Never the agent."""
    if ctx.role != "operator":
        raise ToolRefused("only the operator closes goals")
    _need(args, "goal_id", "state")
    if args["state"] not in ("met", "abandoned"):
        raise ToolRefused("state must be met or abandoned")
    ctx.store.db.execute(
        "UPDATE node SET state=?, updated_at=datetime('now','localtime') WHERE id=? "
        "AND kind='goal'",
        (args["state"], int(args["goal_id"])),
    )
    ctx.store.db.commit()
    ctx.note(
        "writeback",
        f"goal {args['state']}: #{args['goal_id']}",
        node_id=int(args["goal_id"]),
    )
    return {"id": int(args["goal_id"]), "state": args["state"]}


def goal_prove(ctx: WriteContext, args: dict) -> dict:
    """Mark a goal met on the strength of recorded work. A claim with nothing
    behind it is refused: proof is findings or coverage rows, not prose."""
    _need(args, "goal_id", "proof")
    goal_id = int(args["goal_id"])
    goal = ctx.store.db.execute(
        "SELECT id FROM node WHERE id=? AND kind='goal'", (goal_id,)
    ).fetchone()
    if goal is None:
        raise ToolRefused(f"no goal #{goal_id}")
    finding_ids = _int_list(args, "finding_ids")
    coverage_ids = _int_list(args, "coverage_ids")
    if not finding_ids and not coverage_ids:
        raise ToolRefused(
            "goal_prove needs backing: finding_ids (what broke) or "
            "coverage_ids (what was tested and why that is enough)"
        )
    for fid in finding_ids:
        row = ctx.store.db.execute(
            "SELECT id FROM node WHERE id=? AND kind='finding' AND state='confirmed'",
            (fid,),
        ).fetchone()
        if row is None:
            raise ToolRefused(f"finding #{fid} is not a confirmed finding")
        ctx.store.add_edge(fid, goal_id, "proves")
    for cid in coverage_ids:
        row = ctx.store.db.execute(
            "SELECT id FROM coverage WHERE id=?", (cid,)
        ).fetchone()
        if row is None:
            raise ToolRefused(f"no coverage row #{cid}")
    ctx.store.db.execute(
        "UPDATE node SET state='met', "
        "updated_at=datetime('now','localtime') WHERE id=?",
        (goal_id,),
    )
    ctx.store.db.commit()
    ctx.note("decision", f"goal #{goal_id} proved: {args['proof']}", node_id=goal_id)
    return {
        "id": goal_id,
        "state": "met",
        "findings": finding_ids,
        "coverage": coverage_ids,
    }


def asset_record(ctx: WriteContext, args: dict) -> dict:
    """Something that exists. The asset graph grows only from observation."""
    _fence(ctx)
    _need(args, "type", "key")
    parent_id = _as_int(args, "parent_id")
    try:
        aid = ctx.store.asset_upsert(
            args["type"], args["key"], parent_id=parent_id, data=args.get("data") or {}
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    return {"id": aid}


def fact_record(ctx: WriteContext, args: dict) -> dict:
    """One consolidated observation. Delta only - the store refuses a repeat."""
    _fence(ctx)
    _need(args, "summary")
    intent_id = _as_int(args, "intent_id") or ctx.intent_id
    try:
        fid = ctx.store.record_fact(
            intent_id,
            args["summary"],
            detail=args.get("detail", ""),
            source=args.get("source", "inference"),
            confidence=args.get("confidence", "inferred"),
            asset_ids=_int_list(args, "asset_ids"),
            parent_ids=_int_list(args, "parent_ids"),
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note("writeback", f"fact recorded: {args['summary']}", node_id=fid)
    return {"id": fid}


def finding_report(ctx: WriteContext, args: dict) -> dict:
    """A triggered, evidenced vulnerability. No evidence, no finding."""
    _fence(ctx)
    _need(args, "title", "class", "evidence")
    intent_id = _as_int(args, "intent_id") or ctx.intent_id
    try:
        fid = ctx.store.report_finding(
            intent_id,
            args["title"],
            args["class"],
            evidence=args["evidence"],
            cvss_vector=args.get("cvss_vector", ""),
            detail=args.get("detail", ""),
            impact=args.get("impact", ""),
            proof_basis=args.get("proof_basis", ""),
            asset_ids=_int_list(args, "asset_ids"),
            parent_ids=_int_list(args, "parent_ids"),
            force_register=bool(args.get("force_register")),
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note("writeback", f"finding recorded: {args['title']}", node_id=fid)
    return {"id": fid}


def finding_update(ctx: WriteContext, args: dict) -> dict:
    """Extend an existing finding - more evidence, more detail. A duplicate
    report is refused precisely so this is how repeats land."""
    _fence(ctx)
    _need(args, "finding_id")
    try:
        out = ctx.store.update_finding(
            int(args["finding_id"]),
            evidence=args.get("evidence") or [],
            detail_add=args.get("detail_add", ""),
            impact=args.get("impact", ""),
            proof_basis=args.get("proof_basis", ""),
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note(
        "writeback",
        f"finding #{args['finding_id']} extended",
        node_id=int(args["finding_id"]),
    )
    return out


def coverage_record(ctx: WriteContext, args: dict) -> dict:
    """A negative result is real work; an absent finding is not a clean target."""
    _fence(ctx)
    _need(args, "surface", "risk_area", "outcome")
    intent_id = _as_int(args, "intent_id") or ctx.intent_id
    discovery = args.get("discovery")
    try:
        cid = ctx.store.record_coverage(
            args["surface"],
            args["risk_area"],
            args["outcome"],
            evidence=args.get("evidence", ""),
            reason=args.get("reason", ""),
            asset_id=int(args["asset_id"]) if args.get("asset_id") else None,
            intent_id=intent_id,
            discovery=discovery if isinstance(discovery, dict) else None,
            exhausted=bool(args.get("exhausted")),
        )
    except StoreError as exc:
        raise ToolRefused(str(exc)) from exc
    ctx.note(
        "writeback",
        f"coverage recorded: {args['risk_area']} on {args['surface']} "
        f"= {args['outcome']}",
        node_id=intent_id,
    )
    return {"id": cid}


def hint_add(ctx: WriteContext, args: dict) -> dict:
    """Operator steering. The human's voice, entered through CLI or UI."""
    if ctx.role not in ("operator", "harness"):
        raise ToolRefused("hints come from the operator")
    _need(args, "text")
    nid = ctx.store.add_node(
        "hint", "active", {"text": args["text"], "context": args.get("context", "")}
    )
    ctx.note("writeback", f"hint added: {args['text']}", node_id=nid)
    return {"id": nid}


def hint_close(ctx: WriteContext, args: dict) -> dict:
    """The operator closes a hint (consumed or abandoned). Never the agent.
    Closed like goals, not deleted: the hint stays visible as history and
    stops steering the planner."""
    if ctx.role != "operator":
        raise ToolRefused("only the operator closes hints")
    _need(args, "hint_id", "state")
    if args["state"] not in ("consumed", "abandoned"):
        raise ToolRefused("state must be consumed or abandoned")
    hid = int(args["hint_id"])
    cur = ctx.store.db.execute(
        "UPDATE node SET state=?, updated_at=datetime('now','localtime') WHERE id=? "
        "AND kind='hint'",
        (args["state"], hid),
    )
    ctx.store.db.commit()
    if cur.rowcount == 0:
        raise ToolRefused(f"no hint #{hid}")
    ctx.note("writeback", f"hint {args['state']}: #{hid}", node_id=hid)
    return {"id": hid, "state": args["state"]}


def ask_operator(ctx: WriteContext, args: dict) -> dict:
    """A blocker or question only the human can resolve. Recorded in the
    activity log for the operator to read between runs - it does not pause
    the run and no answer arrives in-run (the operator acts, then re-runs)."""
    _need(args, "question")
    ctx.note("ask", args["question"], detail=args.get("context", ""))
    return {"asked": True, "question": args["question"]}


def activity_note(ctx: WriteContext, args: dict) -> dict:
    """Decision trail: why this direction, why not that one."""
    _need(args, "summary")
    ctx.note(
        args.get("kind", "decision"),
        args["summary"],
        detail=args.get("detail", ""),
        node_id=int(args["node_id"]) if args.get("node_id") else None,
    )
    return {"noted": True}


def _oast_pool(ctx: WriteContext):
    from .oast import pool_for

    return ctx.oast if ctx.oast is not None else pool_for(_config(ctx))


def oob_alloc(ctx: WriteContext, args: dict) -> dict:
    """A callback address for effects no response body can show - blind
    XSS, blind SSRF, XXE, DNS exfiltration. Fresh per call: the nonce
    separates which plant got hit."""
    pool = _oast_pool(ctx)
    try:
        sess = pool.session(ctx.store, args.get("server", "default"))
    except Exception as exc:
        raise ToolRefused(str(exc)) from exc
    url = sess.alloc()
    ctx.note(
        "oob",
        f"callback allocated: {url}",
        detail=args.get("note", ""),
        node_id=ctx.intent_id,
    )
    return {
        "url": url,
        "host": url.split("://", 1)[-1],
        "server": args.get("server", "default"),
        "poll": "oob_events",  # the door opens with this call - say so
    }


def oob_events(ctx: WriteContext, args: dict) -> dict:
    """Take the interactions the callbacks caught and store them - poll is
    destructive server-side, so this store is the record. Poll after
    planting and before settling an intent that expects a callback.

    Returns the stored events, not just the fresh ones: a quiet background
    poller may have drained the server first, and an interaction must never
    be invisible because someone else collected it."""
    pool = _oast_pool(ctx)
    try:
        sess = pool.session(ctx.store, args.get("server", "default"))
        events = sess.poll()
    except Exception as exc:
        raise ToolRefused(str(exc)) from exc
    fresh: set[int] = set()
    for ev in events:
        cur = ctx.store.db.execute(
            "INSERT OR IGNORE INTO oob_event"
            " (session_id, intent_id, protocol, unique_id, full_id, q_type,"
            "  remote_address, raw_request, raw_response, event_time, note)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                sess.db_id,
                ctx.intent_id,
                ev.protocol,
                ev.unique_id,
                ev.full_id,
                ev.q_type or None,
                ev.remote_address or None,
                ev.raw_request or None,
                ev.raw_response or None,
                ev.event_time or None,
                args.get("note"),
            ),
        )
        ctx.store.db.commit()
        if cur.rowcount:
            fresh.add(int(cur.lastrowid))
    ctx.store.db.execute(
        "UPDATE oob_session SET last_poll_at=datetime('now','localtime') WHERE id=?",
        (sess.db_id,),
    )
    ctx.store.db.commit()
    if fresh:
        ctx.note(
            "oob",
            f"{len(fresh)} interaction(s) received",
            detail=args.get("note", ""),
            node_id=ctx.intent_id,
        )
    rows = ctx.store.db.execute(
        "SELECT * FROM oob_event ORDER BY id DESC LIMIT 100"
    ).fetchall()
    return {
        "count": len(fresh),
        "events": [{**dict(r), "new": int(r["id"]) in fresh} for r in reversed(rows)],
    }


def _config(ctx: WriteContext):
    """The project's own config, found next to its store - a tool knows
    only the store, and that is enough to know whose accounts it may use."""
    from . import config as config_mod

    if ctx.config is not None:
        return ctx.config
    # the store is <project>/data/db.sqlite; the config is <project>/config/.
    # The effective config is the project's [access] resolved against the
    # global accounts, so an account the project may not use is simply absent.
    project_root = ctx.store.path.parent.parent
    try:
        access = config_mod.load(config_mod.project_config_path(project_root))
        return config_mod.resolve(access, config_mod.load_workspace())
    except ValueError as exc:
        raise ToolRefused(f"project config unreadable: {exc}") from exc


def _identity(cfg, name: str):
    ident = cfg.identities.get(name)
    if ident is None:
        known = ", ".join(sorted(cfg.identities)) or "none configured"
        raise ToolRefused(f"no identity {name!r} in config (known: {known})")
    return ident


def mailbox_check(ctx: WriteContext, args: dict) -> dict:
    """Pull the mail waiting for a named identity and store it -
    confirmations, password resets, whatever the flow needs. The agent names
    the identity; the mailbox credential stays in the config.

    Returns the identity's stored messages, metadata only and oldest first,
    flagged `new` when this call fetched them: like oob_events, the store is
    the record and nothing is fetched-and-forgotten. Use mailbox_read for a
    body."""
    _need(args, "identity")
    from . import mail as mail_mod

    cfg = _config(ctx)
    ident = _identity(cfg, args["identity"])
    if not ident.mailbox:
        raise ToolRefused(
            f"identity {ident.nick!r} has no mailbox in config (set mailbox = ...)"
        )
    box = cfg.mailboxes.get(ident.mailbox)
    if box is None:
        known = ", ".join(sorted(cfg.mailboxes)) or "none configured"
        raise ToolRefused(f"no mailbox {ident.mailbox!r} in config (known: {known})")
    address = ident.email or (ident.login if "@" in ident.login else "")
    if not address:
        raise ToolRefused(
            f"identity {ident.nick!r} has no address in config (set email = ...)"
        )
    try:
        messages = mail_mod.fetch_messages(
            box, address, limit=int(args.get("limit") or 25)
        )
    except mail_mod.MailError as exc:
        raise ToolRefused(str(exc)) from exc
    fresh: set[int] = set()
    for m in messages:
        cur = ctx.store.db.execute(
            "INSERT OR IGNORE INTO mail_message"
            " (identity_label, intent_id, message_id, from_addr, to_addr, subject,"
            "  body, links, codes, received_at, note)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                ident.nick,
                ctx.intent_id,
                m.message_id,
                m.from_addr,
                m.to_addr,
                m.subject,
                m.body,
                json.dumps(list(m.links)),
                json.dumps(list(m.codes)),
                m.received_at,
                args.get("note"),
            ),
        )
        ctx.store.db.commit()
        if cur.rowcount:
            fresh.add(int(cur.lastrowid))
    if fresh:
        ctx.note(
            "mailbox",
            f"{len(fresh)} message(s) for {ident.nick}",
            detail=args.get("note", ""),
            node_id=ctx.intent_id,
        )
    rows = ctx.store.db.execute(
        "SELECT id, identity_label, message_id, from_addr, to_addr, subject,"
        " links, codes, received_at, note FROM mail_message"
        " WHERE identity_label=? ORDER BY id DESC LIMIT 100",
        (ident.nick,),
    ).fetchall()
    listed = []
    for r in reversed(rows):
        d = dict(r)
        d["links"] = json.loads(d.get("links") or "[]")
        d["codes"] = json.loads(d.get("codes") or "[]")
        d["new"] = int(d["id"]) in fresh
        listed.append(d)
    return {
        "count": len(fresh),
        "messages": listed,
        "read_bodies": "mailbox_read",  # the door opens with this call - say so
    }


def mailbox_read(ctx: WriteContext, args: dict) -> dict:
    """One stored message in full - the body plus the links and one-time
    codes in it. The confirmation link or code is what a flow acts on;
    quote the body like any evidence."""
    _need(args, "message_id")
    row = ctx.store.db.execute(
        "SELECT * FROM mail_message WHERE id=?", (int(args["message_id"]),)
    ).fetchone()
    if row is None:
        raise ToolRefused(f"no message #{args['message_id']} in this store")
    d = dict(row)
    d["links"] = json.loads(d.get("links") or "[]")
    d["codes"] = json.loads(d.get("codes") or "[]")
    return {"message": d}


HANDLERS = {
    "intent_add": intent_add,
    "intent_withdraw": intent_withdraw,
    "intent_settle": intent_settle,
    "goal_add": goal_add,
    "goal_close": goal_close,
    "goal_prove": goal_prove,
    "asset_record": asset_record,
    "fact_record": fact_record,
    "finding_report": finding_report,
    "finding_update": finding_update,
    "finding_triage": finding_triage,
    "retest_start": retest_start,
    "retest_verdict": retest_verdict,
    "coverage_record": coverage_record,
    "hint_add": hint_add,
    "hint_close": hint_close,
    "ask_operator": ask_operator,
    "activity_note": activity_note,
    "oob_alloc": oob_alloc,
    "oob_events": oob_events,
    "mailbox_check": mailbox_check,
    "mailbox_read": mailbox_read,
}


def call(ctx: WriteContext, name: str, args: dict) -> dict:
    """The one door for writes. Role gate, then the handler's own gates."""
    allowed = ROLE_TOOLS.get(ctx.role)
    if allowed is None:
        raise ToolRefused(f"unknown role {ctx.role!r}")
    handler = HANDLERS.get(name)
    if handler is None:
        raise ToolRefused(f"no such tool {name!r}")
    if name not in allowed:
        raise ToolRefused(f"role {ctx.role!r} may not call {name}")
    return handler(ctx, args or {})


# --------------------------------------------------------------------------
# JSON schemas - the same shapes on the wire (MCP) and in the engine.
# --------------------------------------------------------------------------


def _obj(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required}


_STR = {"type": "string"}
_INT = {"type": "integer"}
_INTS = {"type": "array", "items": {"type": "integer"}}
_STRS = {"type": "array", "items": {"type": "string"}}
_BOOL = {"type": "boolean"}

# One evidence shape, shared by finding_report and finding_update: the kind
# domain must be taught where every role reads it at the call - a run whose
# evidence all says kind=text verifies nothing (nothing binds to a body).
_EVIDENCE = {
    "type": "array",
    "items": _obj(
        {
            "kind": {
                **_STR,
                "description": "traffic|blob|text. traffic: a quote bound "
                "to the captured body, checked verbatim.",
            },
            "ref": {
                **_STR,
                "description": "traffic id / blob sha / free ref for text",
            },
            "quote": {
                **_STR,
                "description": "verbatim from the cited exchange, never a paraphrase",
            },
        },
        ["kind"],
    ),
}

SCHEMAS: dict[str, tuple[str, dict]] = {
    "intent_add": (
        "New frontier work. Planner only.",
        _obj(
            {
                "summary": _STR,
                "priority": {**_INT, "description": "higher runs first"},
                "hypothesis": {**_STR, "description": "why worth doing"},
                "todos": _STRS,
                "parent_ids": {**_INTS, "description": "derived-from node ids"},
                "goal_id": _INT,
            },
            ["summary"],
        ),
    ),
    "intent_settle": (
        "Settle the claimed intent. state: done|blocked|exhausted|stopped; "
        "reason for non-done.",
        _obj({"state": _STR, "reason": _STR}, ["state"]),
    ),
    "intent_withdraw": (
        "Retract an unclaimed intent created in error. Planner only; a "
        "claimed or settled intent is refused.",
        _obj({"intent_id": _INT}, ["intent_id"]),
    ),
    "goal_add": (
        "Success criterion. risk_classes feed the coverage-gap ledger "
        "(authz, injection, ...).",
        _obj({"text": _STR, "todos": _STRS, "risk_classes": _STRS}, ["text"]),
    ),
    "goal_close": (
        "Close a goal: met|abandoned. Operator only.",
        _obj({"goal_id": _INT, "state": _STR, "proof": _STR}, ["goal_id", "state"]),
    ),
    "goal_prove": (
        "Mark a goal met on recorded backing.",
        _obj(
            {
                "goal_id": _INT,
                "proof": _STR,
                "finding_ids": _INTS,
                "coverage_ids": _INTS,
            },
            ["goal_id", "proof"],
        ),
    ),
    "asset_record": (
        "A thing that exists: root_domain|subdomain|service|app|endpoint|param.",
        _obj(
            {"type": _STR, "key": _STR, "parent_id": _INT, "data": {"type": "object"}},
            ["type", "key"],
        ),
    ),
    "fact_record": (
        "One observation; repeats refused. "
        "source: target_response|inference|operator|tool. "
        "confidence: observed|inferred|assumed.",
        _obj(
            {
                "summary": _STR,
                "detail": _STR,
                "source": _STR,
                "confidence": _STR,
                "asset_ids": _INTS,
                "parent_ids": _INTS,
                "intent_id": _INT,
            },
            ["summary"],
        ),
    ),
    "finding_report": (
        "Triggered, evidenced defect. cvss_vector: sole severity source. "
        "proof_basis: executed|static. "
        "evidence[]: {kind, ref, quote}.",
        _obj(
            {
                "title": _STR,
                "class": _STR,
                "evidence": _EVIDENCE,
                "cvss_vector": _STR,
                "detail": _STR,
                "impact": _STR,
                "proof_basis": _STR,
                "asset_ids": _INTS,
                "parent_ids": _INTS,
                "intent_id": _INT,
                "force_register": _BOOL,
            },
            ["title", "class", "evidence"],
        ),
    ),
    "finding_update": (
        "Add evidence/detail to an existing finding.",
        _obj(
            {
                "finding_id": _INT,
                "evidence": _EVIDENCE,
                "detail_add": _STR,
                "impact": _STR,
                "proof_basis": _STR,
            },
            ["finding_id"],
        ),
    ),
    "finding_triage": (
        "Human verdict: confirmed|dismissed. Operator only.",
        _obj(
            {"finding_id": _INT, "triage": _STR, "reason": _STR},
            ["finding_id", "triage"],
        ),
    ),
    "retest_start": (
        "Open a retest; proof snapshotted. One active per finding.",
        _obj({"finding_id": _INT, "constraints": {"type": "object"}}, ["finding_id"]),
    ),
    "retest_verdict": (
        "Conclude a retest. verdict: reproduced|fixed|inconclusive "
        "(with checks + blocker). "
        "verification_level: 0-4, only with verdict.",
        _obj(
            {
                "retest_id": _INT,
                "verdict": _STR,
                "summary": _STR,
                "evidence": _STR,
                "verification_level": _INT,
                "finding_id": _INT,
            },
            ["retest_id", "verdict", "summary", "evidence"],
        ),
    ),
    "coverage_record": (
        "Examined surface × risk class. outcome: reported|"
        "no_issue_found|ruled_out|not_applicable|needs_follow_up. "
        "exhausted=true → discovery required.",
        _obj(
            {
                "surface": _STR,
                "risk_area": _STR,
                "outcome": _STR,
                "evidence": _STR,
                "reason": _STR,
                "asset_id": _INT,
                "intent_id": _INT,
                "exhausted": _BOOL,
                "discovery": {"type": "object"},
            },
            ["surface", "risk_area", "outcome"],
        ),
    ),
    "hint_add": (
        "Steering hint. Operator only.",
        _obj({"text": _STR, "context": _STR}, ["text"]),
    ),
    "hint_close": (
        "Close a hint: consumed|abandoned; steering stops. Operator only.",
        _obj({"hint_id": _INT, "state": _STR}, ["hint_id", "state"]),
    ),
    "ask_operator": (
        "Flag what only the human can resolve. Recorded for the operator; "
        "no in-run reply - settle and move on.",
        _obj({"question": _STR, "context": _STR}, ["question"]),
    ),
    "activity_note": (
        "A decision for the audit trail.",
        _obj(
            {"summary": _STR, "detail": _STR, "kind": _STR, "node_id": _INT},
            ["summary"],
        ),
    ),
    "oob_alloc": (
        "OOB callback (interactsh) for blind XSS/SSRF/XXE, DNS exfil. "
        "Plant the returned URL/host; poll oob_events. Fresh per plant.",
        _obj({"server": _STR, "note": _STR}, []),
    ),
    "oob_events": (
        "Collect OOB callback hits as evidence; poll is destructive "
        "server-side. Poll before settling an intent awaiting one.",
        _obj({"server": _STR, "note": _STR}, []),
    ),
    "mailbox_check": (
        "Pull + store mail for an identity. Metadata only, oldest "
        "first; mailbox_read for a body.",
        _obj({"identity": _STR, "note": _STR, "limit": _INT}, ["identity"]),
    ),
    "mailbox_read": (
        "Message in full: body, links, one-time codes.",
        _obj({"message_id": _INT}, ["message_id"]),
    ),
}


def specs_for(role: str, hidden: set[str] = frozenset()) -> list[dict]:
    """JSON tool list for one role - what that caller may do, nothing more.
    `hidden` keeps situational doors out of sight until their precondition
    is live: every name on the wire is a standing tax on every call, and a
    door that cannot open yet is noise."""
    allowed = ROLE_TOOLS.get(role, set())
    return [
        {
            "type": "function",
            "function": {
                "name": name,
                "description": SCHEMAS[name][0],
                "parameters": SCHEMAS[name][1],
            },
        }
        for name in SCHEMAS
        if name in allowed and name not in hidden
    ]


# Extra tools the worker gets beyond the write side: probe and read.
EXTRA_WORKER_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": (
                "One HTTP request via workbench egress (scope-enforced, "
                "paced, captured). Status, headers, body whole; past ~10k "
                "chars a head plus where the rest lives. Redirects not "
                "followed. One request per call - dns_resolve filters a host "
                "list first."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string"},
                    "url": {"type": "string"},
                    "headers": {"type": "object"},
                    "body": {"type": "string"},
                    "identity": {
                        "type": "string",
                        "description": (
                            "Account name; workbench injects the "
                            "credential. Different names = cross-account "
                            "tests (IDOR, privilege)."
                        ),
                    },
                },
                "required": ["method", "url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_probe",
            "description": (
                "Probe many paths under one base in a single call "
                "(scope-enforced, paced, captured). The batch filter before "
                "hand-crafting requests: results cluster by status and size, "
                "so a wall of 404s is one line and live paths stand out. "
                "Paths cap at 50; GET by default. http_request for one "
                "crafted request."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "base": {"type": "string"},
                    "paths": {
                        "type": "array",
                        "items": {"type": "string"},
                    },
                    "method": {"type": "string"},
                },
                "required": ["base", "paths"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "dns_resolve",
            "description": (
                "Resolve many hostnames in one call (scope-enforced): each "
                "in-scope host to its addresses, or null when it does not "
                "resolve. The cheap filter before an enumeration - one call "
                "for a candidate list, then http_request only the live hosts. "
                "A/AAAA only, no CNAME; not captured."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "hosts": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": (
                            "Hostnames to resolve; out-of-scope names are "
                            "refused, not looked up."
                        ),
                    }
                },
                "required": ["hosts"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ct_subdomains",
            "description": (
                "Subdomains of an in-scope domain from Certificate "
                "Transparency logs (crt.sh) - the cheap passive source of "
                "attack surface. Returns host names flagged in/out of scope; "
                "feed the in-scope ones to dns_resolve. Not captured; a dead "
                "source returns an empty list."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {
                        "type": "string",
                        "description": (
                            "Registrable domain to enumerate; must be in "
                            "scope or the lookup is refused."
                        ),
                    }
                },
                "required": ["domain"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "crypto",
            "description": (
                "Local crypto compute, no network: mint and inspect JWS/JWE, "
                "build and read X.509 certs (x5c), generate keys, convert "
                "JWK/PEM, encode, hash. For the signed tokens a target "
                "mandates - attestations, DPoP, proof-of-possession, JWE "
                "request objects. Keys made or supplied here; nothing sent. "
                "op selects the operation."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "op": {
                        "type": "string",
                        "enum": [
                            "jwt_sign",
                            "jwt_decode",
                            "jwe_encrypt",
                            "keygen",
                            "jwk_to_pem",
                            "pem_to_jwk",
                            "x509_selfsign",
                            "x509_sign",
                            "x509_csr",
                            "x509_decode",
                            "eth_sign",
                            "eth_sign_typed",
                            "eth_recover",
                            "b64",
                            "b64url",
                            "hex",
                            "hash",
                            "hmac",
                        ],
                    },
                    "alg": {
                        "type": "string",
                        "description": (
                            "jwt_sign: HS/RS/PS/ES 256-512 or EdDSA. "
                            "jwe_encrypt: ECDH-ES. hash/hmac: sha256-512."
                        ),
                    },
                    "key": {
                        "description": (
                            "jwt_sign signing key: PEM string, JWK object, or "
                            "HS secret string. eth_sign/eth_sign_typed: 32-byte "
                            "hex private key."
                        )
                    },
                    "header": {
                        "type": "object",
                        "description": "Extra JWS/JWE protected-header fields.",
                    },
                    "claims": {"type": "object", "description": "JWT payload."},
                    "token": {"type": "string"},
                    "kind": {
                        "type": "string",
                        "description": (
                            "keygen: ec_p256/384/521, rsa2048/3072/4096, "
                            "ed25519, secp256k1 (returns eth key + address)."
                        ),
                    },
                    "jwk": {"type": "object"},
                    "pem": {"type": "string"},
                    "recipient_jwk": {"type": "object"},
                    "recipient_pem": {"type": "string"},
                    "enc": {
                        "type": "string",
                        "description": "jwe_encrypt content alg: A128/192/256GCM.",
                    },
                    "plaintext": {"type": "string"},
                    "apu": {"type": "string"},
                    "apv": {"type": "string"},
                    "data": {"type": "string"},
                    "mode": {
                        "type": "string",
                        "description": "b64/b64url/hex: encode or decode.",
                    },
                    "subject": {
                        "description": (
                            "x509 subject: {CN,O,OU,C,ST,L,...} object or a "
                            "bare CN string."
                        )
                    },
                    "cert": {
                        "type": "string",
                        "description": (
                            "x509_decode input: PEM or base64-DER (an x5c item)."
                        ),
                    },
                    "ca_key": {"description": "x509_sign issuer key: PEM or JWK."},
                    "ca_cert": {
                        "type": "string",
                        "description": "x509_sign issuer cert: PEM or base64-DER.",
                    },
                    "subject_public_key": {
                        "description": "x509_sign leaf public key: PEM or JWK."
                    },
                    "san": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "x509 subjectAltName DNS entries.",
                    },
                    "days": {
                        "type": "integer",
                        "description": "x509 validity in days; default 365.",
                    },
                    "is_ca": {
                        "type": "boolean",
                        "description": "x509 basicConstraints CA flag.",
                    },
                    "serial": {
                        "type": "integer",
                        "description": "x509 serial; random when omitted.",
                    },
                    "typed_data": {
                        "type": "object",
                        "description": (
                            "eth_sign_typed/eth_recover EIP-712 payload: types, "
                            "primaryType, domain, message."
                        ),
                    },
                    "message": {
                        "type": "string",
                        "description": (
                            "eth_sign/eth_recover EIP-191 personal_sign message "
                            "as text."
                        ),
                    },
                    "message_hex": {
                        "type": "string",
                        "description": "eth_sign/eth_recover message as hex.",
                    },
                    "digest_hex": {
                        "type": "string",
                        "description": "eth_recover pre-hashed 32-byte digest, hex.",
                    },
                    "signature": {
                        "type": "string",
                        "description": "eth_recover 65-byte signature r||s||v, hex.",
                    },
                },
                "required": ["op"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "graph_brief",
            "description": (
                "The situation now: counts, the live queue, recent facts "
                "and findings. Goals and hints appear only where changed "
                "since the opening brief; as_briefed lists unchanged ids."
            ),
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "traffic_get",
            "description": (
                "Response of one captured exchange: method/url label the "
                "request it answers. Body rides whole to 8k chars; a "
                "bigger body arrives as a window from offset. The request "
                "stays in traffic."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "offset": {
                        "type": "integer",
                        "description": (
                            "Body window start in chars; the window is "
                            "8000 chars. Default 0."
                        ),
                    },
                },
                "required": ["id"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "node_read",
            "description": "Read one graph node with its lineage and evidence.",
            "parameters": {
                "type": "object",
                "properties": {"id": {"type": "integer"}},
                "required": ["id"],
            },
        },
    },
]


# Worker tools that exist only when the project configures a [sandbox]: a
# no-net container the worker runs host tools in. The engine appends these to
# the roster only when a sandbox is configured, and that is fixed for a run, so
# the roster stays prefix-cache stable. Kept apart from EXTRA_WORKER_TOOLS,
# which are always on.
SANDBOX_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "sandbox_exec",
            "description": (
                "Run a shell command in the project sandbox: a no-network "
                "container, source read-only at /src, scratch at /work "
                "(persists between calls). Host tooling the named ops miss - "
                "jq, build an OSS checkout, keygen, wallets. Offline: reaching "
                "the target is http_request. stdout+stderr, capped."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "bash -lc command line; runs at /work.",
                    },
                },
                "required": ["command"],
            },
        },
    },
]


def wire_chars(role: str) -> int:
    """Characters of tool schema one call of this role carries on the wire -
    the static tax, billed inside prompt_tokens on every call (a provider's
    prefix cache discounts it; the meter counts it all the same). Measured
    from the roster the role is sent; old metering rows read with today's
    numbers, which is close - rosters rarely change."""
    extra = EXTRA_WORKER_TOOLS if role == "worker" else []
    return len(json.dumps(specs_for(role) + extra))
