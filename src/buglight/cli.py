"""buglight - CLI entry point.

Exit codes are a contract: ``scope check`` exits 0 in scope, 1 out of scope, so
a shell script can gate on it (``buglight scope check "$url" || exit 1``).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from . import config as config_mod
from . import project as project_mod
from .runconfig import NOISE_PROFILES
from .scope import decide


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="buglight", description="local bug-hunting workbench"
    )
    ap.add_argument("--version", action="version", version=f"buglight {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="create a project folder")
    p_init.add_argument("name")
    p_init.add_argument(
        "--root",
        type=Path,
        default=None,
        help="workspace root (default: config workspace.root)",
    )

    p_list = sub.add_parser("list", help="list projects in the workspace")
    p_list.add_argument("--root", type=Path, default=None)

    p_scope = sub.add_parser("scope", help="scope is the consent")
    scope_sub = p_scope.add_subparsers(dest="scope_cmd", required=True)
    p_check = scope_sub.add_parser(
        "check", help="decide one target; exit 0 in scope, 1 out of scope"
    )
    p_check.add_argument("target")
    p_check.add_argument("--project", help="project name (uses its scope.toml)")
    p_check.add_argument("--scope", type=Path, help="explicit scope.toml path")
    p_check.add_argument(
        "--root",
        type=Path,
        default=None,
        help="workspace root (default: config workspace.root)",
    )

    p_serve = sub.add_parser("serve", help="web UI + MCP, one process for all projects")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8733)
    p_serve.add_argument(
        "--root",
        type=Path,
        default=None,
        help="workspace root (default: config workspace.root)",
    )
    p_serve.add_argument(
        "--only", default=None, help="serve a single project (default: all)"
    )

    p_run = sub.add_parser(
        "run", help="run the engine on one project (foreground tour, ctrl-c stops)"
    )
    p_run.add_argument("name")
    p_run.add_argument(
        "--root",
        type=Path,
        default=None,
        help="workspace root (default: config workspace.root)",
    )
    # every dial defaults to None = the project's config/run.toml (what the
    # engine panel last saved), falling back to runconfig.RunSettings
    p_run.add_argument(
        "--planner",
        default=None,
        help="planner model: a nick from the global ~/.config/buglight/config.toml "
        "(a comma chain main,backup is a failover pool in that order)",
    )
    p_run.add_argument("--worker", default=None, help="worker model nick or chain")
    p_run.add_argument(
        "--tool-filter",
        dest="tool_filter",
        default=None,
        help="model nick that filters tool output ('' disables it)",
    )
    p_run.add_argument("--workers", type=int, default=None)
    p_run.add_argument("--noise", default=None, choices=list(NOISE_PROFILES))
    p_run.add_argument(
        "--budget-tokens", type=int, default=None, help="tour budget in tokens"
    )
    p_run.add_argument("--turns", type=int, default=None, help="turn budget per intent")
    p_run.add_argument(
        "--intent-seconds",
        type=float,
        default=None,
        help="wall-clock budget per intent (0 disables)",
    )
    p_run.add_argument(
        "--patrol-seconds",
        type=float,
        default=None,
        help="planner patrol round even when nothing changed",
    )
    p_run.add_argument(
        "--llm-trace",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="keep the exchange text in llm_call.trace "
        "(--no-llm-trace drops it - potentially sensitive)",
    )

    p_report = sub.add_parser(
        "report", help="render a submission from the store (generated view)"
    )
    p_report.add_argument("name")
    p_report.add_argument(
        "--finding",
        type=int,
        default=None,
        help="finding id (default: engagement summary)",
    )
    p_report.add_argument(
        "--root",
        type=Path,
        default=None,
        help="workspace root (default: config workspace.root)",
    )
    p_report.add_argument(
        "--out", action="store_true", help="export into reports/ (default: print)"
    )

    args = ap.parse_args(argv)
    try:
        return _dispatch(args)
    except config_mod.ConfigError as exc:
        # a config that must not be guessed at: say which file and why
        print(f"config: {exc}", file=sys.stderr)
        return 2


def _dispatch(args: argparse.Namespace) -> int:
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "list":
        return cmd_list(args)
    if args.cmd == "scope":
        return cmd_scope_check(args)
    if args.cmd == "serve":
        return cmd_serve(args)
    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "report":
        return cmd_report(args)
    return 2


def cmd_init(args: argparse.Namespace) -> int:
    proj = project_mod.init_project(args.name, args.root)
    # scaffold the global file too, so the operator sees where keys/models go
    glob = config_mod.write_global_template()
    print(f"project: {proj.path}")
    print(f"store:   {proj.store_path}")
    print(f"scope:   {proj.scope_path}  (edit this - it is the consent)")
    print(f"run:     {proj.run_config_path}  (engine dial - defaults, all optional)")
    print(f"config:  {proj.config_path}  (access lists + egress headers - no secrets)")
    print(f"global:  {glob}  (workspace, models, accounts - secrets)")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    projects = project_mod.discover(args.root)
    if not projects:
        root = args.root or config_mod.load_workspace().root
        print(f"no projects under {root} - start with: buglight init <name>")
        return 0
    for p in projects:
        print(f"{p.name}\t{p.path}")
    return 0


def cmd_scope_check(args: argparse.Namespace) -> int:
    if args.scope:
        from .scope import load_rules

        rules = load_rules(args.scope)
    elif args.project:
        proj = project_mod.get_project(args.project, args.root)
        if proj is None:
            print(f"no such project: {args.project}", file=sys.stderr)
            return 2
        rules = proj.scope_rules()
    else:
        print("scope check needs --project or --scope", file=sys.stderr)
        return 2

    decision = decide(args.target, rules)
    print(("IN  " if decision.in_scope else "OUT ") + decision.reason)
    return 0 if decision.in_scope else 1


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print("serve needs the extras: pip install 'buglight[serve]'", file=sys.stderr)
        return 2
    from .server import create_app

    app = create_app(root=args.root, only=args.only)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    proj = project_mod.get_project(args.name, args.root)
    if proj is None:
        print(f"no such project: {args.name}", file=sys.stderr)
        return 2
    try:
        import httpx  # noqa: F401  (egress dependency)
    except ImportError:
        print("run needs httpx: pip install buglight", file=sys.stderr)
        return 2

    from . import runconfig
    from .egress import Egress
    from .engine import Engine, EngineConfig
    from .llmpool import build_llm
    from .oast import pool_for

    # flags win; anything not given is the project's saved dial. The CLI
    # reads run.toml but never writes it - the panel owns that file
    rs = runconfig.merge(
        proj.run_settings(),
        {
            "planner": args.planner,
            "worker": args.worker,
            "tool_filter": args.tool_filter,
            "workers": args.workers,
            "noise": args.noise,
            "budget_tokens": args.budget_tokens,
            "turns": args.turns,
            "intent_seconds": args.intent_seconds,
            "patrol_seconds": args.patrol_seconds,
            "llm_trace": args.llm_trace,
        },
    )
    cfg = proj.config()
    # pin the process timezone before anything stamps the store, so the store,
    # the UI and the agent read one clock ([project] tz, else the system)
    config_mod.apply_timezone(cfg.tz)
    roster = config_mod.load_workspace().llm  # the model roster is global
    try:
        # each role has its own model; a nick or a comma chain 'main,backup'
        planner_llm = build_llm(rs.planner, roster)
        worker_llm = build_llm(rs.worker, roster)
        # the optional tool-output filter; None when run.toml names no model
        from .tool_filter import build as build_filter

        result_filter = build_filter(rs.tool_filter, rs.tool_filter_min_chars, roster)
    except ValueError as exc:
        print(f"{exc} in {config_mod.config_path()}", file=sys.stderr)
        return 2

    egress = Egress(
        proj.store(),
        proj.scope_rules(),
        profile=rs.noise,
        blob_dir=proj.blobs_path,
        identities=cfg.identities,
        extra_headers=cfg.egress_headers,
        proxy=cfg.egress_proxy_url,
    )
    engine = Engine(
        proj,
        EngineConfig(
            planner_nick=rs.planner,
            worker_nick=rs.worker,
            workers=rs.workers,
            noise_profile=rs.noise,
            budget_tokens=rs.budget_tokens,
            budget_turns_per_intent=rs.turns,
            budget_seconds_per_intent=rs.intent_seconds,
            planner_patrol_seconds=rs.patrol_seconds,
            llm_trace=rs.llm_trace,
        ),
        planner_llm=planner_llm,
        worker_llm=worker_llm,
        egress=egress,
        oast=pool_for(cfg),
        result_filter=result_filter,
    )
    run_id = engine.start()
    print(
        f"engine run #{run_id} on {proj.name} "
        f"(planner={rs.planner}, worker={rs.worker}, workers={rs.workers}, "
        f"noise={rs.noise}) - ctrl-c stops the tour"
    )
    try:
        while True:
            engine.stop_event.wait(30)
            if engine.stop_event.is_set():
                break
            with proj.store() as s:
                f = s.db.execute("SELECT COUNT(*) FROM finding").fetchone()[0]
                fr = s.db.execute(
                    "SELECT COUNT(*) FROM node WHERE kind='intent' AND state='running'"
                ).fetchone()[0]
            print(
                f"  findings={f} running={fr} spent={engine._spent.total} tokens",
                flush=True,
            )
    except KeyboardInterrupt:
        print("\nstopping the tour…")
    engine.stop("stopped")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    proj = project_mod.get_project(args.name, args.root)
    if proj is None:
        print(f"no such project: {args.name}", file=sys.stderr)
        return 2

    from . import report as report_mod

    with proj.store() as s:
        if args.finding is not None:
            body = report_mod.render_finding(s, args.finding)
        else:
            body = report_mod.render_engagement(s, proj.name)
        if not args.out:
            print(body)
            flags = report_mod.lint(body)
            if flags:
                print(
                    f"\n! {len(flags)} redaction flag(s): "
                    + ", ".join(f"{f['kind']}@{f['line']}" for f in flags),
                    file=sys.stderr,
                )
            return 0
        out = report_mod.export(
            s,
            proj.reports_path,
            args.finding,
            body,
            actor="human",
            title=f"{proj.name} engagement summary" if args.finding is None else "",
        )
    print(out["path"])
    if out["flags"]:
        print(
            "! redaction flags: "
            + ", ".join(f"{f['kind']}@{f['line']}" for f in out["flags"])
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
