"""MCP face of the workbench: the framework boundary.

Any harness (opencode, anything else) talks to these tools; the CLI and the web
UI hit the same store through their own faces. Reads answer "what is known";
writes go through buglight.tools - the same dispatch the engine uses, with the
same gates: findings need evidence, negatives need proof, goals need backing,
and kill/scope-editing exist nowhere here by construction.

Tool contract: every tool takes ``project`` (the folder name under the
workspace root), returns plain dicts, and raises ValueError with a readable
message when the project does not exist.
"""

from __future__ import annotations

from pathlib import Path

from . import queries
from .project import get_project
from .scope import decide


def _make_egress(proj, cfg):
    """One egress for the MCP face of a project: scope + pacing + capture,
    with the configured identities. A seam so tests can wire their own
    transport; production builds the real thing."""
    from .egress import Egress

    return Egress(
        proj.store(),
        proj.scope_rules(),
        blob_dir=proj.blobs_path,
        identities=cfg.identities,
        extra_headers=cfg.egress_headers,
        proxy=cfg.egress_proxy_url,
    )


def create_server(root: Path | None = None, only: str | None = None):
    """Build the MCP server. Optional deps live behind this import so the core
    package stays dependency-free."""
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(
        name="buglight",
        version="0.1.0",
        instructions=(
            "buglight: a bug-hunting workbench over one project folder per "
            "engagement. Two linked graphs - assets (what exists) and "
            "exploration (what was tried) - with a coverage ledger so a negative "
            "result is recorded work. Scope is the consent: check scope_check "
            "before touching anything, and record what you examine "
            "(coverage_record) as faithfully as what you break. Writes are "
            "disciplined: findings need evidence, scores come from CVSS "
            "vectors, intents come from one planner. kill and scope editing "
            "are the human's alone and are not tools here."
        ),
    )

    def store_for(project: str):
        proj = get_project(project, root)
        if proj is None or (only and project != only):
            raise ValueError(f"no project {project!r} under {root or 'the workspace'}")
        return proj

    # one egress per project for the send tool; the process owns them
    _egresses: dict[str, object] = {}

    @server.tool()
    def project_list() -> list[dict]:
        """Projects in the workspace (folders with a config/ or data/ store)."""
        from .project import discover

        return [
            {"name": p.name, "path": str(p.path)}
            for p in discover(root)
            if not only or p.name == only
        ]

    @server.tool()
    def graph_overview(project: str, brief: bool = False) -> dict:
        """The situation: counts, goals, frontier, running work, hypotheses,
        findings, recent activity. brief=true: goals, live work, last
        facts/findings only."""
        with store_for(project).store() as s:
            return queries.overview(s, name=project, brief=brief)

    @server.tool()
    def node_detail(project: str, node_id: int) -> dict:
        """One graph node (goal/intent/fact/finding/hint): lineage (parents,
        yields), anchored assets, evidence, coverage rows."""
        with store_for(project).store() as s:
            return queries.node_detail(s, node_id)

    @server.tool()
    def finding_list(project: str, state: str = "") -> list[dict]:
        """Confirmed findings, worst first. state='' for all (incl. dismissed)."""
        with store_for(project).store() as s:
            return queries.findings(s, state=state)

    @server.tool()
    def asset_list(project: str, type: str = "") -> list[dict]:
        """Assets (root_domain/subdomain/service/app/endpoint), optionally one
        type. Observation only; proof is in traffic."""
        with store_for(project).store() as s:
            return queries.assets(s, type=type)

    @server.tool()
    def coverage_list(project: str, surface: str = "") -> list[dict]:
        """Coverage ledger: examined surface × risk class, negatives included. An
        absent finding is not a clean target."""
        with store_for(project).store() as s:
            return queries.coverage(s, surface=surface)

    @server.tool()
    def traffic_search(
        project: str, url: str = "", host: str = "", limit: int = 20
    ) -> list[dict]:
        """Recorded exchanges, newest first. Check before sending a request."""
        with store_for(project).store() as s:
            return queries.traffic_search(s, url=url, host=host, limit=limit)

    @server.tool()
    def activity_list(project: str, limit: int = 20) -> list[dict]:
        """The run/activity log: every tool call and write-back, newest first."""
        with store_for(project).store() as s:
            return queries.activity(s, limit=limit)

    @server.tool()
    def llm_calls_list(project: str, limit: int = 50) -> list[dict]:
        """Model calls, newest first: what the model saw and did. trace only when
        the tour ran with llm trace; metering always."""
        with store_for(project).store() as s:
            return queries.llm_calls(s, limit=limit)

    @server.tool()
    def llm_stats(project: str, run_id: int | None = None) -> dict:
        """Token spend and its anatomy: per-actor spend, prompt chars by bucket
        (system/tools/history), tool result sizes, prompt growth per intent."""
        with store_for(project).store() as s:
            return queries.llm_stats(s, run_id=run_id)

    @server.tool()
    def scope_check(project: str, target: str) -> dict:
        """One target against the scope. in_scope=false: stop. Exclusions win; no
        match = denied."""
        proj = store_for(project)
        d = decide(target, proj.scope_rules())
        return {"target": target, "in_scope": d.in_scope, "reason": d.reason}

    @server.tool()
    def send(
        project: str,
        method: str,
        url: str,
        headers: dict | None = None,
        body: str = "",
        identity: str = "",
    ) -> dict:
        """One request through workbench egress (scope-enforced, paced, captured).
        identity: configured account to send as; credential injected, never
        shown; different names = cross-account (IDOR, privilege)."""
        from mcp.server.mcpserver.exceptions import ToolError

        from .egress import IdentityUnknown, ScopeViolation
        from .egress import exchange_digest as digest

        proj = store_for(project)
        egress = _egresses.get(project)
        if egress is None:
            try:
                cfg = proj.config()
            except ValueError as exc:
                raise ToolError(f"send refused: {exc}") from exc
            egress = _make_egress(proj, cfg)
            _egresses[project] = egress
        try:
            cap = egress.send(
                method,
                url,
                headers=headers,
                body=body or None,
                actor="harness",
                identity=identity or None,
            )
        except (ScopeViolation, IdentityUnknown) as exc:
            # an anticipated refusal: the message is the answer
            raise ToolError(f"send refused: {exc}") from exc
        return digest(cap, redact=bool(identity))

    @server.tool()
    def report_render(project: str, finding_id: int) -> dict:
        """Submission body for one finding: what broke, what it is worth, the
        proof. No remediation. flags: redaction hits (kind + line, never
        values)."""
        from . import report as report_mod

        with store_for(project).store() as s:
            body = report_mod.render_finding(s, finding_id)
        return {"body": body, "flags": report_mod.lint(body)}

    # ---------------------------------------------------------- write side
    # Same dispatch the engine uses (buglight.tools), same gates. An external
    # harness plays both roles at once; what the discipline forbids is refused
    # here exactly as it is refused inside the engine.

    # The calls that belong to the human alone (the handler demands the
    # operator role). Their MCP face plays the human - same as the UI does -
    # everything else is the harness.
    _HUMAN_CALLS = {"goal_close", "finding_triage", "hint_close"}

    def _write(project: str, name: str, args: dict) -> dict:
        from mcp.server.mcpserver.exceptions import ToolError

        from .tools import ToolRefused, WriteContext, call

        args = {k: v for k, v in args.items() if k != "project"}
        human = name in _HUMAN_CALLS
        with store_for(project).store() as s:
            ctx = WriteContext(
                store=s,
                actor="human" if human else "harness",
                role="operator" if human else "harness",
            )
            try:
                return call(ctx, name, args)
            except ToolRefused as exc:
                # an anticipated refusal: the message is the answer
                raise ToolError(f"{name} refused: {exc}") from exc

    @server.tool()
    def intent_add(
        project: str,
        summary: str,
        priority: int = 0,
        hypothesis: str = "",
        todos: list[str] | None = None,
        parent_ids: list[int] | None = None,
        goal_id: int | None = None,
    ) -> dict:
        """New frontier work. Single generator of intent: facts first, max 4 per
        batch."""
        return _write(project, "intent_add", locals())

    @server.tool()
    def goal_add(
        project: str,
        text: str,
        todos: list[str] | None = None,
        risk_classes: list[str] | None = None,
    ) -> dict:
        """Success criterion. risk_classes: classes the goal obliges (authz,
        injection, ...); the coverage-gap ledger reads them."""
        return _write(project, "goal_add", locals())

    @server.tool()
    def goal_close(project: str, goal_id: int, state: str, proof: str = "") -> dict:
        """Close a goal: state met or abandoned. Human decision, recorded."""
        return _write(project, "goal_close", locals())

    @server.tool()
    def goal_prove(
        project: str,
        goal_id: int,
        proof: str,
        finding_ids: list[int] | None = None,
        coverage_ids: list[int] | None = None,
    ) -> dict:
        """Mark a goal met on recorded backing: confirmed findings and/or coverage
        rows. Zero findings = proved by coverage, not assertion."""
        return _write(project, "goal_prove", locals())

    @server.tool()
    def asset_record(
        project: str,
        type: str,
        key: str,
        parent_id: int | None = None,
        data: dict | None = None,
    ) -> dict:
        """Record what exists: root_domain|subdomain|service|app|endpoint|param.
        Observation only."""
        return _write(project, "asset_record", locals())

    @server.tool()
    def fact_record(
        project: str,
        summary: str,
        detail: str = "",
        source: str = "inference",
        confidence: str = "inferred",
        asset_ids: list[int] | None = None,
        parent_ids: list[int] | None = None,
        intent_id: int | None = None,
    ) -> dict:
        """One observation; repeats refused. source:
        target_response|inference|operator|tool. confidence:
        observed|inferred|assumed. Untriggered suspicion = fact, never finding."""
        return _write(project, "fact_record", locals())

    @server.tool()
    def finding_report(
        project: str,
        title: str,
        vuln_class: str,
        evidence: list[dict],
        cvss_vector: str = "",
        detail: str = "",
        impact: str = "",
        proof_basis: str = "",
        asset_ids: list[int] | None = None,
        parent_ids: list[int] | None = None,
        intent_id: int | None = None,
        force_register: bool = False,
    ) -> dict:
        """Triggered, evidenced vulnerability. evidence: mandatory; ref → captured
        exchange. cvss_vector: sole severity source; impact: measured numbers +
        denominator; proof_basis: executed|static. Duplicates refused:
        finding_update extends, force_register only for a distinct defect."""
        return _write(project, "finding_report", {**locals(), "class": vuln_class})

    @server.tool()
    def finding_update(
        project: str,
        finding_id: int,
        evidence: list[dict] | None = None,
        detail_add: str = "",
        impact: str = "",
        proof_basis: str = "",
    ) -> dict:
        """Extend an existing finding: more evidence/detail (rediscovery lands
        here)."""
        return _write(project, "finding_update", locals())

    @server.tool()
    def finding_compose(
        project: str,
        title: str,
        vuln_class: str,
        chain_of: list[int],
        evidence: list[dict],
        cvss_vector: str = "",
        detail: str = "",
        impact: str = "",
        proof_basis: str = "",
        asset_ids: list[int] | None = None,
        intent_id: int | None = None,
        force_register: bool = False,
    ) -> dict:
        """Proven chain: two or more recorded findings/facts (chain_of, in order)
        composed into one higher-impact finding. Same evidence rule as
        finding_report; cvss_vector is the chained end state, never a sum."""
        return _write(project, "finding_compose", {**locals(), "class": vuln_class})

    @server.tool()
    def finding_triage(
        project: str, finding_id: int, triage: str, reason: str = ""
    ) -> dict:
        """Human verdict: confirmed|dismissed. Agents refused by role."""
        return _write(project, "finding_triage", locals())

    @server.tool()
    def retest_start(
        project: str, finding_id: int, constraints: dict | None = None
    ) -> dict:
        """Open a retest of a finding's proof (snapshot frozen at creation). One
        active per finding."""
        return _write(project, "retest_start", locals())

    @server.tool()
    def retest_verdict(
        project: str,
        retest_id: int,
        verdict: str,
        summary: str,
        evidence: str,
        verification_level: int | None = None,
        finding_id: int | None = None,
    ) -> dict:
        """Conclude a retest. verdict: reproduced|fixed|inconclusive (inconclusive:
        checks + blocker). A second, different verdict is refused."""
        return _write(project, "retest_verdict", locals())

    @server.tool()
    def report_export(project: str, finding_id: int | None = None) -> dict:
        """Write submission file (reports/<slug>-v<N>.md), snapshot body in store.
        finding_id omitted = engagement summary. Returns path + redaction flags
        (kind + line, never values)."""
        from . import report as report_mod

        proj = store_for(project)
        with proj.store() as s:
            if finding_id is None:
                body = report_mod.render_engagement(s, proj.name)
                return report_mod.export(
                    s,
                    proj.reports_path,
                    None,
                    body,
                    title=f"{proj.name} engagement summary",
                )
            body = report_mod.render_finding(s, finding_id)
            return report_mod.export(s, proj.reports_path, finding_id, body)

    @server.tool()
    def report_list(project: str) -> list[dict]:
        """Exported submissions, newest first (version, subject, title, redaction
        flags). Files in reports/."""
        from . import report as report_mod

        with store_for(project).store() as s:
            return report_mod.list_exports(s)

    @server.tool()
    def coverage_record(
        project: str,
        surface: str,
        risk_area: str,
        outcome: str,
        evidence: str = "",
        reason: str = "",
        asset_id: int | None = None,
        intent_id: int | None = None,
        exhausted: bool = False,
        discovery: dict | None = None,
    ) -> dict:
        """Surface × risk class examined. outcome:
        reported|no_issue_found|ruled_out|not_applicable|needs_follow_up
        (no_issue_found: evidence; ruled_out/not_applicable: reason).
        exhausted=true → discovery artifact (enumeration) required."""
        return _write(project, "coverage_record", locals())

    @server.tool()
    def hint_add(project: str, text: str, context: str = "") -> dict:
        """Operator steering entered into the store (a human's voice)."""
        return _write(project, "hint_add", locals())

    @server.tool()
    def hint_close(project: str, hint_id: int, state: str) -> dict:
        """Close a hint: consumed|abandoned; steering stops. Operator only."""
        return _write(project, "hint_close", locals())

    @server.tool()
    def ask_operator(project: str, question: str, context: str = "") -> dict:
        """Flag what only the human can resolve. Recorded in Activity for the
        operator; no in-run reply - the operator acts between runs."""
        return _write(project, "ask_operator", locals())

    @server.tool()
    def activity_note(
        project: str,
        summary: str,
        detail: str = "",
        kind: str = "decision",
        node_id: int | None = None,
    ) -> dict:
        """Audit-trail decision: why this direction, why not that one."""
        return _write(project, "activity_note", locals())

    @server.tool()
    def oob_alloc(project: str, server: str = "default", note: str = "") -> dict:
        """OOB callback (interactsh): blind XSS/SSRF/XXE, DNS exfil. Plant the
        returned URL/host, poll oob_events. Fresh per plant."""
        return _write(project, "oob_alloc", locals())

    @server.tool()
    def oob_events(project: str, server: str = "default", note: str = "") -> dict:
        """Poll OOB callbacks; destructive server-side. Poll after planting, before
        settling an intent awaiting a hit. Interaction = proof: attach to a
        finding."""
        return _write(project, "oob_events", locals())

    @server.tool()
    def mailbox_check(
        project: str, identity: str, note: str = "", limit: int = 25
    ) -> dict:
        """Pull + store mail for an identity. Returns metadata (oldest first, new
        flagged); mailbox_read for a body. Name the identity, never secrets."""
        return _write(project, "mailbox_check", locals())

    @server.tool()
    def mailbox_read(project: str, message_id: int) -> dict:
        """Stored message in full: body, links, one-time codes. Quote like any
        evidence."""
        return _write(project, "mailbox_read", locals())

    return server
