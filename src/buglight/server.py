"""`buglight serve` - one process for the whole collection.

One port serves every project: the web UI, the REST API and the MCP endpoint.
Projects are folders, so the list is re-scanned per request - a project created
while serve runs shows up without a restart, and a deleted folder disappears.

REST shapes are exactly what ``buglight.queries`` returns, which is exactly
what the MCP tools return. One contract, three faces.
"""

from __future__ import annotations

import asyncio
import json
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from . import queries
from .project import discover, get_project

if TYPE_CHECKING:
    from .graph import Store


def _events_start(store: Store, after: int) -> int:
    """Where an SSE activity tail begins. A positive `after` is the caller's
    cursor - stream only ids above it. `after=0` means the caller gave none,
    so start at the current newest id: the tail opens at "now" and never
    replays the whole log (the bug that made Activity stream the entire
    history back, 50 rows every 2s, on every page open)."""
    if after > 0:
        return after
    row = store.db.execute("SELECT COALESCE(MAX(id), 0) AS m FROM activity").fetchone()
    return int(row["m"])


# Request bodies. Module level on purpose: with `from __future__ import
# annotations` FastAPI resolves annotations against module globals, so a
# model defined inside create_app would silently degrade to a query param.
class HintIn(BaseModel):
    text: str
    context: str = ""


class HintCloseIn(BaseModel):
    state: str


class GoalIn(BaseModel):
    text: str
    todos: list[str] = []
    risk_classes: list[str] = []


class GoalCloseIn(BaseModel):
    state: str
    proof: str = ""


class ScopeRuleIn(BaseModel):
    kind: str
    value: str
    in_scope: bool = True
    note: str = ""


class ScopeIn(BaseModel):
    rules: list[ScopeRuleIn] = []


class ProjectConfigIn(BaseModel):
    identities: list[str] = []
    mailboxes: list[str] = []
    oast: list[str] = []
    egress_headers: dict[str, str] = {}
    proxy: str = ""  # nick into the global [proxy.*]; "" = direct egress


class EngineIn(BaseModel):
    # None = the project's saved run.toml value (defaults when never saved):
    # a partial body never resets what the human dialed last time
    planner: str | None = None
    worker: str | None = None
    tool_filter: str | None = None
    tool_filter_min_chars: int | None = None
    workers: int | None = None
    noise: str | None = None
    budget_tokens: int | None = None
    turns: int | None = None
    intent_seconds: float | None = None
    patrol_seconds: float | None = None
    llm_trace: bool | None = None


class TriageIn(BaseModel):
    triage: str
    reason: str = ""


class RetestVerdictIn(BaseModel):
    verdict: str
    summary: str
    evidence: str
    verification_level: int | None = None


# ---------------------------------------------------------------- OAST poll
# The second channel has no caller when nobody is thinking about it: a plant
# can fire minutes later, and a poll is destructive server-side. So serve
# drains quietly in the background and the events land in the store like any
# evidence - oob_events then reports them even when the poller got there
# first. A project that never opened a callback session is never touched.

OAST_POLL_INTERVAL = 45.0


def poll_once(root: Path | None, only: str | None, pool=None) -> int:
    """One quiet round over every project with an OAST session. Returns the
    number of interactions that landed. No pool → each project's own servers,
    from its config (the tools' fallback)."""
    from .tools import WriteContext, call

    total = 0
    for proj in discover(root):
        if only and proj.name != only:
            continue
        try:
            with proj.store() as s:
                have = s.db.execute("SELECT 1 FROM oob_session LIMIT 1").fetchone()
                if have is None:
                    continue  # never used the second channel: nothing to do
                ctx = WriteContext(store=s, actor="oast", role="worker", oast=pool)
                total += call(ctx, "oob_events", {"note": "background poll"})["count"]
        except Exception:
            continue  # a sick project or a dead server must not stop the rest
    return total


def _oast_poll_loop(
    root: Path | None, only: str | None, stop, interval: float = OAST_POLL_INTERVAL
) -> None:
    while not stop.wait(interval):
        try:
            poll_once(root, only)
        except Exception:
            pass  # the loop survives everything; the next round retries


def create_app(root: Path | None = None, only: str | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Restart recovery: no pending/running retest survives the process
        # that started it - a retest wedged forever is worse than none.
        for proj in discover(root):
            if only and proj.name != only:
                continue
            try:
                with proj.store() as s:
                    s.retest_seal_stale()
            except Exception:
                pass
        # The quiet OAST poller: out-of-band events land in stores even when
        # nobody is mid-run to poll for them.
        poller_stop = threading.Event()
        poller = threading.Thread(
            target=_oast_poll_loop,
            args=(root, only, poller_stop),
            name="oast-poller",
            daemon=True,
        )
        poller.start()
        # The MCP session manager must run for streamable HTTP; stateless mode
        # keeps it to this context manager and nothing else.
        session_manager = getattr(app.state, "mcp_session_manager", None)
        try:
            if session_manager is not None:
                async with session_manager.run():
                    yield
            else:
                yield
        finally:
            poller_stop.set()

    app = FastAPI(title="buglight", lifespan=lifespan)

    # Web UI: the built frontend (src/buglight/web/, produced by `npm run
    # build` in web/ and shipped in the wheel). Served by middleware, before
    # routing, so it never competes with /api or /mcp routes: a GET outside
    # those prefixes gets a real file or index.html (SPA fallback), everything
    # else falls through to the router.
    web_dir = Path(__file__).parent / "web"
    app.add_middleware(SPAStatic, web_dir=web_dir)

    def project_or_404(name: str):
        proj = get_project(name, root)
        if proj is None or (only and name != only):
            raise HTTPException(404, f"no project {name!r}")
        return proj

    def operator_write(name: str, tool: str, args: dict) -> dict:
        """Human writes go through the same dispatch as everyone else - the
        human's role just happens to hold every key except kill and scope,
        which have their own endpoints below and exist as no tool at all."""
        from .tools import ToolRefused, WriteContext, call

        with project_or_404(name).store() as s:
            ctx = WriteContext(store=s, actor="human", role="operator")
            try:
                return call(ctx, tool, args)
            except ToolRefused as exc:
                raise HTTPException(400, str(exc)) from exc

    # one engine per project, living in this process
    engines: dict[str, object] = {}

    # ------------------------------------------------------------ REST: /api

    @app.get("/api/projects")
    def list_projects():
        return [
            {"name": p.name, "path": str(p.path)}
            for p in discover(root)
            if not only or p.name == only
        ]

    @app.get("/api/projects/{name}/overview")
    def overview(name: str, brief: bool = False):
        with project_or_404(name).store() as s:
            return queries.overview(s, name=name, brief=brief)

    @app.get("/api/projects/{name}/nodes/{node_id}")
    def node_detail(name: str, node_id: int):
        with project_or_404(name).store() as s:
            try:
                return queries.node_detail(s, node_id)
            except LookupError as exc:
                raise HTTPException(404, str(exc)) from exc

    @app.get("/api/projects/{name}/findings")
    def finding_list(name: str, state: str = ""):
        with project_or_404(name).store() as s:
            return queries.findings(s, state=state)

    @app.get("/api/projects/{name}/assets")
    def asset_list(name: str, type: str = ""):
        with project_or_404(name).store() as s:
            return queries.assets(s, type=type)

    @app.get("/api/projects/{name}/coverage")
    def coverage_list(name: str, surface: str = ""):
        with project_or_404(name).store() as s:
            return queries.coverage(s, surface=surface)

    @app.get("/api/projects/{name}/traffic")
    def traffic_search(
        name: str, url: str = "", host: str = "", limit: int = Query(20, ge=1, le=200)
    ):
        with project_or_404(name).store() as s:
            return queries.traffic_search(s, url=url, host=host, limit=limit)

    @app.get("/api/projects/{name}/traffic/{tid}")
    def traffic_exchange(name: str, tid: int):
        with project_or_404(name).store() as s:
            ex = queries.traffic_exchange(s, tid)
        if ex is None:
            raise HTTPException(404, f"no traffic #{tid}")
        return ex

    @app.get("/api/projects/{name}/facts")
    def fact_list(name: str, q: str = "", limit: int = Query(50, ge=1, le=500)):
        with project_or_404(name).store() as s:
            return queries.facts(s, q=q, limit=limit)

    @app.get("/api/projects/{name}/graph")
    def graph_map(name: str):
        with project_or_404(name).store() as s:
            return queries.graph_map(s)

    @app.get("/api/projects/{name}/activity")
    def activity_list(name: str, limit: int = Query(20, ge=1, le=200)):
        with project_or_404(name).store() as s:
            return queries.activity(s, limit=limit)

    @app.get("/api/projects/{name}/llm-calls")
    def llm_calls_list(name: str, limit: int = Query(50, ge=1, le=200)):
        with project_or_404(name).store() as s:
            return queries.llm_calls(s, limit=limit)

    @app.get("/api/projects/{name}/llm-stats")
    def llm_stats(name: str, run_id: int | None = None):
        with project_or_404(name).store() as s:
            return queries.llm_stats(s, run_id=run_id)

    @app.get("/api/projects/{name}/scope/check")
    def scope_check(name: str, target: str):
        from .scope import decide

        d = decide(target, project_or_404(name).scope_rules())
        return {"target": target, "in_scope": d.in_scope, "reason": d.reason}

    # ------------------------------------------- human writes + engine control

    @app.post("/api/projects/{name}/hints")
    def hint_add(name: str, body: HintIn):
        return operator_write(name, "hint_add", body.model_dump())

    @app.post("/api/projects/{name}/hints/{hint_id}/close")
    def hint_close(name: str, hint_id: int, body: HintCloseIn):
        return operator_write(
            name, "hint_close", {"hint_id": hint_id, **body.model_dump()}
        )

    @app.post("/api/projects/{name}/goals")
    def goal_add(name: str, body: GoalIn):
        return operator_write(name, "goal_add", body.model_dump())

    @app.post("/api/projects/{name}/goals/{goal_id}/close")
    def goal_close(name: str, goal_id: int, body: GoalCloseIn):
        return operator_write(
            name, "goal_close", {"goal_id": goal_id, **body.model_dump()}
        )

    @app.get("/api/projects/{name}/scope")
    def scope_get(name: str):
        """The consent as a rule table - what the settings panel edits. A file
        that does not fully load is a 400 naming it, never a guess."""
        from .scope import load_rules

        proj = project_or_404(name)
        try:
            rules = load_rules(proj.scope_path)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {
            "rules": [
                {
                    "kind": r.kind,
                    "value": r.value,
                    "in_scope": r.in_scope,
                    "note": r.note or "",
                }
                for r in rules
            ]
        }

    @app.put("/api/projects/{name}/scope")
    def scope_put(name: str, body: ScopeIn):
        """Replace scope.toml from the rule table. Human only, and validated
        before it lands: the consent must never be broken syntax."""
        from .scope import Rule, save_rules

        proj = project_or_404(name)
        rules = [
            Rule(kind=r.kind, value=r.value, in_scope=r.in_scope, note=r.note or None)
            for r in body.rules
        ]
        try:
            save_rules(proj.scope_path, rules)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    @app.get("/api/projects/{name}/config")
    def project_config_get(name: str):
        """The project's own config.toml as it stands: the [access] lists and
        the egress headers, plus the account nicks they can pick from - names
        only, never a credential. A file that does not fully load is a 400
        naming it."""
        from . import config as config_mod

        proj = project_or_404(name)
        try:
            access = config_mod.load(proj.config_path)
            ws = config_mod.load_workspace()
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {
            "identities": sorted(access.identities),
            "mailboxes": sorted(access.mailboxes),
            "oast": sorted(access.oast),
            "egress_headers": access.egress_headers,
            "proxy": access.egress_proxy,
            "roster": {
                "identities": sorted(ws.identities),
                "mailboxes": sorted(ws.mailboxes),
                "oast": sorted(ws.oast),
                "proxies": sorted(ws.proxies),
            },
        }

    @app.put("/api/projects/{name}/config")
    def project_config_put(name: str, body: ProjectConfigIn):
        """Replace config.toml from the access lists and headers. Human only:
        the project references global accounts by nick and never defines one,
        so there is no credential here to write."""
        from . import config as config_mod

        proj = project_or_404(name)
        # [project] tz is set in the file, not the panel; a save rewrites the
        # whole file, so carry the existing tz forward or it would be dropped.
        existing_tz = ""
        if proj.config_path.exists():
            try:
                existing_tz = config_mod.load(proj.config_path).tz
            except ValueError:
                existing_tz = ""
        access = config_mod.ProjectAccess(
            path=proj.config_path,
            identities=frozenset(body.identities),
            mailboxes=frozenset(body.mailboxes),
            oast=frozenset(body.oast),
            egress_headers=dict(body.egress_headers),
            egress_proxy=body.proxy,
            tz=existing_tz,
        )
        try:
            config_mod.save(access)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True}

    @app.post("/api/projects/{name}/engine/start")
    def engine_start(name: str, body: EngineIn):
        proj = project_or_404(name)
        stale = engines.get(name)
        if stale is not None:
            if not getattr(stale, "finished", False):
                raise HTTPException(409, f"engine already running on {name}")
            engines.pop(name)  # a self-closed tour frees the slot
        from . import runconfig
        from .egress import Egress
        from .engine import Engine, EngineConfig
        from .llmpool import build_llm
        from .oast import pool_for

        try:
            rs = runconfig.merge(proj.run_settings(), body.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc  # names its own file
        from . import config as config_mod

        # the models are nicks into the global roster; a bad nick names the
        # global file (planner, worker and the tool filter all resolve there)
        try:
            roster = config_mod.load_workspace().llm
            from .tool_filter import build as build_filter

            planner_llm = build_llm(rs.planner, roster)
            worker_llm = build_llm(rs.worker, roster)
            # the optional tool-output filter; None when run.toml names no model
            result_filter = build_filter(
                rs.tool_filter, rs.tool_filter_min_chars, roster
            )
        except ValueError as exc:
            raise HTTPException(400, f"{exc} in {config_mod.config_path()}") from exc
        # identities and headers are the project's own
        try:
            cfg = proj.config()
        except ValueError as exc:
            raise HTTPException(400, f"{exc} in {proj.config_path}") from exc
        # pin the process timezone before the engine stamps the store, so the
        # store, the UI and the agent read one clock ([project] tz, else system)
        config_mod.apply_timezone(cfg.tz)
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
        engines[name] = engine
        runconfig.save(proj.run_config_path, rs)  # what started is what stays
        return {
            "run_id": run_id,
            "planner": rs.planner,
            "worker": rs.worker,
            "workers": rs.workers,
        }

    @app.get("/api/projects/{name}/run-config")
    def run_config_get(name: str):
        """The saved dial plus the choices it can take: model nicks from the
        global roster (names only - never a key or a base_url). A broken config,
        global or project, is surfaced as config_error so the panel can warn."""
        from dataclasses import asdict

        from . import config as config_mod
        from . import runconfig

        proj = project_or_404(name)
        try:
            settings = asdict(proj.run_settings())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        try:
            profiles, config_error = sorted(config_mod.load_workspace().llm), None
        except ValueError as exc:
            profiles, config_error = [], str(exc)
        if config_error is None:  # the roster is fine; is the project config?
            try:
                proj.config()
            except ValueError as exc:
                config_error = str(exc)
        return {
            "settings": settings,
            "llm_profiles": profiles,
            "noise_profiles": list(runconfig.NOISE_PROFILES),
            "config_error": config_error,
        }

    @app.put("/api/projects/{name}/run-config")
    def run_config_put(name: str, body: EngineIn):
        """Save the dial as the human changes it, so a reload shows it.
        Validated first; the file is never left holding a dial that cannot
        start a tour."""
        from dataclasses import asdict

        from . import runconfig

        proj = project_or_404(name)
        try:
            rs = runconfig.merge(proj.run_settings(), body.model_dump())
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        runconfig.save(proj.run_config_path, rs)
        return {"settings": asdict(rs)}

    @app.post("/api/projects/{name}/engine/stop")
    def engine_stop(name: str, state: str = "stopped"):
        engine = engines.pop(name, None)
        if engine is None:
            raise HTTPException(409, f"no engine running on {name}")
        engine.stop(state)
        return {"ok": True, "state": state}

    @app.post("/api/projects/{name}/findings/{finding_id}/triage")
    def finding_triage(name: str, finding_id: int, body: TriageIn):
        return operator_write(
            name, "finding_triage", {"finding_id": finding_id, **body.model_dump()}
        )

    @app.post("/api/projects/{name}/findings/{finding_id}/retest")
    def retest_open(name: str, finding_id: int):
        return operator_write(name, "retest_start", {"finding_id": finding_id})

    @app.post("/api/projects/{name}/retests/{retest_id}/verdict")
    def retest_verdict(name: str, retest_id: int, body: RetestVerdictIn):
        return operator_write(
            name, "retest_verdict", {"retest_id": retest_id, **body.model_dump()}
        )

    @app.get("/api/projects/{name}/findings/{finding_id}/report")
    def report_preview(name: str, finding_id: int):
        proj = project_or_404(name)
        from . import report as report_mod

        with proj.store() as s:
            body = report_mod.render_finding(s, finding_id)
        return {"body": body, "flags": report_mod.lint(body)}

    @app.post("/api/projects/{name}/findings/{finding_id}/report/export")
    def report_export(name: str, finding_id: int):
        proj = project_or_404(name)
        from . import report as report_mod

        with proj.store() as s:
            body = report_mod.render_finding(s, finding_id)
            return report_mod.export(s, proj.reports_path, finding_id, body)

    @app.get("/api/projects/{name}/reports")
    def report_list(name: str):
        proj = project_or_404(name)
        from . import report as report_mod

        with proj.store() as s:
            return report_mod.list_exports(s)

    @app.get("/api/projects/{name}/report/engagement")
    def engagement_preview(name: str):
        proj = project_or_404(name)
        from . import report as report_mod

        with proj.store() as s:
            body = report_mod.render_engagement(s, proj.name)
        return {"body": body, "flags": report_mod.lint(body)}

    @app.post("/api/projects/{name}/report/engagement/export")
    def engagement_export(name: str):
        proj = project_or_404(name)
        from . import report as report_mod

        with proj.store() as s:
            body = report_mod.render_engagement(s, proj.name)
            return report_mod.export(
                s,
                proj.reports_path,
                None,
                body,
                title=f"{proj.name} engagement summary",
            )

    @app.get("/api/projects/{name}/engine")
    def engine_status(name: str):
        project_or_404(name)
        engine = engines.get(name)
        running = engine is not None and not getattr(engine, "finished", False)
        with project_or_404(name).store() as s:
            run = s.db.execute("SELECT * FROM run ORDER BY id DESC LIMIT 1").fetchone()
        run_d = dict(run) if run else None
        if run_d is not None:
            for k in ("started_at", "ended_at"):
                run_d[k] = queries._localts(run_d[k])
        return {
            "running": running,
            "run": run_d,
            "spent_tokens": getattr(engine, "_spent", None) and engine._spent.total,
        }

    @app.get("/api/projects/{name}/events")
    async def events(name: str, after: int = 0):
        """SSE tail of the activity log: what is happening, as it happens."""
        proj = project_or_404(name)

        async def gen():
            with proj.store() as s:
                last = _events_start(s, after)
            while True:
                with proj.store() as s:
                    rows = s.db.execute(
                        "SELECT * FROM activity WHERE id > ? ORDER BY id LIMIT 50",
                        (last,),
                    ).fetchall()
                for r in rows:
                    last = max(last, int(r["id"]))
                    yield f"data: {json.dumps(dict(r), default=str)}\n\n"
                await asyncio.sleep(2)

        return StreamingResponse(gen(), media_type="text/event-stream")

    # ------------------------------------------------------------- MCP: /mcp

    # One static config entry for every harness: http://127.0.0.1:<port>/mcp
    from .mcp_server import create_server

    mcp = create_server(root=root, only=only)
    mcp_app = mcp.streamable_http_app(streamable_http_path="/mcp", stateless_http=True)
    app.state.mcp = mcp
    app.state.mcp_session_manager = getattr(mcp, "session_manager", None)
    app.mount("/", mcp_app)

    return app


class SPAStatic:
    """Serve the built web UI for GETs outside /api and /mcp."""

    def __init__(self, app, web_dir: Path):
        self.app = app
        self.web_dir = web_dir
        self.index = web_dir / "index.html"

    async def __call__(self, scope, receive, send):
        if (
            scope["type"] != "http"
            or scope["method"] not in ("GET", "HEAD")
            or not self.index.is_file()
        ):
            return await self.app(scope, receive, send)
        path = scope["path"]
        if path.startswith("/api") or path.startswith("/mcp"):
            return await self.app(scope, receive, send)
        candidate = (self.web_dir / path.lstrip("/")).resolve()
        if (
            path != "/"
            and candidate.is_file()
            and candidate.is_relative_to(self.web_dir)
        ):
            return await FileResponse(candidate)(scope, receive, send)
        return await FileResponse(self.index)(scope, receive, send)
