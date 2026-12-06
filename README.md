# buglight

<p align="center">
  <img src="docs/assets/buglight.jpg" alt="buglight" width="360">
</p>

<p align="center">
  <img src="docs/assets/map.png" alt="the map: the goal as the sun, intents and everything they yielded under gravity" width="820">
  <img src="docs/assets/findings.png" alt="findings: severity, class, score and proof state straight from the store" width="820">
</p>

A local, pip-installable bug-hunting workbench: a CLI, an MCP server and a web UI over
one project folder per engagement. Nothing to install but Python.

```bash
pip install buglight
buglight init acme            # creates ~/bugbounty/acme/ with its own store
buglight serve                # web UI + MCP on localhost; switch projects in the UI
```

The method: an event-driven planner emits exploration intents, workers execute them
against the target, and every result lands in two linked graphs - what exists (assets)
and what was tried (exploration) - so a finding always carries the path that found it.

- `docs/DESIGN.md` - architecture, data model, engine loop, tool surface
- `docs/METHOD.md` - behavior inventory: what the engine enforces, what was left out
- `src/buglight/schema.sql` - the whole store: one SQLite file per project

Scope is the consent: what the project's `scope.toml` excludes is refused, what it
includes needs no further permission.

## Install

```bash
pip install buglight          # CLI + engine + project store
pip install "buglight[serve]" # + web UI and MCP server (fastapi, uvicorn, mcp)
```

Python 3.12+. The web UI ships inside the wheel - there is no Node step at install
time.

## Quickstart

```bash
buglight init acme
$EDITOR ~/.config/buglight/config.toml        # models + API keys (shared, secrets)
$EDITOR ~/bugbounty/acme/config/scope.toml    # what is in and out of scope
$EDITOR ~/bugbounty/acme/config/config.toml   # identities, mailboxes, H1 header (secrets)
buglight serve                                # http://127.0.0.1:8733
```

Then run the engine from the web UI (Overview → engine panel), or drive the store
yourself through MCP. Both paths share one dispatch: the engine's tools are the MCP
tools, and the same discipline applies to both.

## The surfaces

**CLI** - `buglight init|serve|run|report`. `run <project>` executes the engine in
the foreground (same engine as `serve`); `report` renders or exports the engagement
report from the store.

**Web UI** (`http://127.0.0.1:8733`) - Overview (engine control, goals, hints,
budgets), Surface (what exists), Findings (drawer with evidence, CVSS, triage,
retests, exports), Traffic, Activity, Reports. The UI writes where the human may
write - scope, hints, goals, engine control, retests - through the same endpoints
the CLI uses.

**MCP** (`http://127.0.0.1:8733/mcp`, streamable HTTP) - read tools
(`project_list`, `graph_overview`, `node_detail`, `finding_list`, `asset_list`,
`coverage_list`, `traffic_search`, `activity_list`, `scope_check`,
`report_render`, `report_list`), the egress probe (`send` - scope-enforced,
lands in traffic; `identity: "<nick>"` sends as a configured account), and
write tools (`intent_add`, `goal_add`, `goal_close`, `goal_prove`,
`asset_record`, `fact_record`, `finding_report`, `finding_update`,
`finding_triage`, `retest_start`, `retest_verdict`, `report_export`,
`hint_add`, `hint_close`, `ask_operator`, `activity_note`, `oob_alloc`, `oob_events`,
`mailbox_check`, `mailbox_read`), each role-gated. `oob_alloc`/`oob_events`
are the out-of-band channel for blind bugs (blind XSS, SSRF, XXE): plant a
callback, then collect the interactions as evidence.
`mailbox_check`/`mailbox_read` are the mail channel: pull what is waiting
for a named identity (confirmations, password resets) and read one message
with its links and one-time codes. Attach a harness:

```json
{
  "mcpServers": {
    "buglight": {
      "type": "http",
      "url": "http://127.0.0.1:8733/mcp"
    }
  }
}
```

## Config

Two files, split by owner. The global `~/.config/buglight/config.toml` (override
with `$BUGLIGHT_CONFIG`, created 0600 by `buglight init`) holds what is *yours*,
shared by every engagement: the workspace root and the model roster with its API
keys. Paste a key once, not per program.

```toml
[workspace]
root = "~/bugbounty"

[llm.default]                 # the model the planner and workers run on
provider = "openai"
model = "..."
base_url = "https://api.openai.com/v1"
api_key = "..."               # secret: this file, 0600

[llm.local]                   # a local model on any OpenAI-compatible API
model = "qwen3:8b"
base_url = "http://127.0.0.1:11434/v1"
```

Everything an engagement *reaches out with* lives in that project's
`config/config.toml` (created 0600 by `buglight init`, every section commented
out). Nothing is inherited between projects; an `[llm.*]` left here is an error
(the roster is global), and an `[identity]` left in the global file is too.

```toml
[egress.headers]               # rides on every request this project sends
User-Agent = "hackerone/yourname"

[identity.acme-user-a]         # named accounts - the agent names them, never
kind = "bearer"                # sees the values; two are the point (IDOR etc.)
password = "..."               # secret: this file only
email = "acme-a@buglight.test" # where this identity's mail arrives
mailbox = "default"            # which [mailbox.<nick>] reads it

[identity.acme-user-b]
kind = "form"                  # form: the workbench logs in and keeps the session
url = "https://app.acme.test/login"
user_field = "email"
pass_field = "password"
login = "bob@buglight.test"
password = "..."               # secret: this file only

[tool_filter]                 # optional: a local model cuts tool-output noise
llm = "local"                 # names an [llm.<nick>] from the global roster

[oast.default]                # interactsh server for out-of-band callbacks
url = "https://oast.pro"      # empty/missing: this public default
token = ""                    # only for own servers that ask for it

[mailbox.default]             # IMAP behind the identities' mail
host = "imap.buglight.test"
port = 993
user = "post@buglight.test"
password = "..."              # secret: this file only
folder = "INBOX"              # ssl defaults to true
```

Both files hold secrets and stay 0600; the store keeps fingerprints, never
values. Copying a project folder copies its secrets with it.

## The store

One folder per project, two subfolders: `config/` holds the files you edit -
`config.toml` (identities, headers), `scope.toml` (the consent), `run.toml` (the
engine dial the panel last saved; `buglight run` flags override it) - and `data/`
holds `db.sqlite` (WAL) and `blobs/`. The SQLite file is the single source of
truth; markdown and reports are generated views rendered from it on demand.

Findings carry two independent axes: a machine verification
(`unverified/verified/blocked/not_assessed/false_positive`, level 0-4) and a human
triage (`confirmed/dismissed/accepted_risk/fixed`). Retests are snapshot-frozen and
upgrade verification upward only; `fixed` moves triage in the same transaction.
Reports score CVSS from the vector alone and include no remediation section - the
store holds the bug, the vendor fixes it.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - how it works, in diagrams: the
  surfaces, where config lives, the planner/worker loop, the graph, a tool call
  end to end, and how to add a tool.
- [docs/DESIGN.md](docs/DESIGN.md) - the architecture in prose.
- [docs/METHOD.md](docs/METHOD.md) - the behavioral inventory (what the system
  does, point by point).

## Development

```bash
git clone <repo> && cd buglight
pip install -e ".[dev]"

ruff check src tests           # lint
pytest                         # tests

cd web && npm install && npm run build   # UI → src/buglight/web/ (shipped in the wheel)
cd .. && python -m build                 # wheel + sdist in dist/
pip install dist/buglight-*.whl          # install what you just built
```

The UI build output is committed so the wheel needs no Node toolchain.
Conventions - typing, docstrings, the tool discipline, known traps - live in
[AGENTS.md](AGENTS.md); the human workflow is in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Acknowledgements

Heavily inspired by [ARTEX](https://github.com/Autumn-27/artex) - its
architecture and method shaped how buglight thinks about the exploration
graph, coverage and the planner/worker split. buglight is an independent
implementation with its own code, schema, prompts and names; no ARTEX source
is included.

## Disclaimer

buglight is a tool for **authorized security testing only** - against systems you
own or have explicit permission to test (for example, within a bug bounty
program's defined scope). You alone are responsible for how you use it and for
complying with all applicable laws.

The author and contributors provide buglight "as is", without warranty, and
accept **no liability or responsibility** for any misuse, damage, or unlawful
activity carried out with it. Using it to access or attack systems without
authorization is solely your responsibility.

## License

**AGPL-3.0-only** - see [LICENSE](LICENSE). Free software with a network
clause: commercial use is welcome, but if you offer buglight to others over
a network - a hosted workbench, a SaaS, an API - you owe them your source,
under the same license. Fork it, fix it, sell your time with it; just don't
close the source.
