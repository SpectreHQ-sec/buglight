<h1 align="center">buglight</h1>

<p align="center">
  A local, pip-installable bug-hunting workbench. Point it at a target in scope -
  the planner/worker engine hunts, proves what it finds, and writes up each bug
  with evidence, from a CLI, an MCP server or the web UI. Nothing to install but Python.
</p>

<p align="center">
  <a href="https://pypi.org/project/buglight/"><img alt="PyPI" src="https://img.shields.io/pypi/v/buglight?color=e8a33d"></a>
  <a href="https://pypi.org/project/buglight/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/buglight"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
</p>

https://github.com/user-attachments/assets/276aac81-708a-4449-8153-b6ecffbe5e2c

```bash
pip install buglight
buglight init acme            # creates ~/bugbounty/acme/ with its own store
buglight serve                # web UI + MCP on localhost; switch projects in the UI
```

The method: an event-driven planner emits exploration intents, workers execute them
against the target, and every result lands in two linked graphs - what exists (assets)
and what was tried (exploration) - so a finding always carries the path that found it.

<p align="center">
  <img src="docs/assets/findings-1.png" alt="" width="820">
  <img src="docs/assets/findings-2.png" alt="" width="820">
</p>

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
$EDITOR ~/bugbounty/acme/config/config.toml   # which identities, mailboxes, headers
buglight serve                                # http://127.0.0.1:8733
```

Then dial the run settings and scope from the web UI (Settings), start the engine
(Overview → engine panel), or drive the store yourself through MCP. Both paths
share one dispatch: the engine's tools are the MCP tools, and the same discipline
applies to both.

## The surfaces

**CLI** - `buglight init|serve|run|report`. `run <project>` executes the engine in
the foreground (same engine as `serve`); `report` renders or exports the engagement
report from the store.

**Web UI** (`http://127.0.0.1:8733`) - Overview (engine control, goals, hints),
Surface (what exists), Findings (drawer with evidence, CVSS, triage,
retests, exports), Traffic, Activity, Reports, and Settings (the project's own
files - the run dial, the scope consent, the access lists and egress headers -
edited as forms, with models and accounts picked from the global roster by
name). The UI writes where the human may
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
with `$BUGLIGHT_CONFIG`, created 0600 by `buglight init`) holds every definition
and secret, shared by every engagement: the workspace root, the model roster,
and the accounts (identities, mailboxes, OAST). Paste a credential once, not per
program.

```toml
[workspace]
root = "~/bugbounty"

[llm.default]                  # the model the planner and workers run on
provider = "openai"
model = "..."
base_url = "https://api.openai.com/v1"
api_key = "..."                # secret

[identity.acme-user-a]         # the agent names it, never sees the value
kind = "bearer"                # bearer | basic | cookie | api | form
password = "..."               # secret
email = "acme-a@buglight.test" # where this identity's mail arrives
mailbox = "acme-imap"          # which [mailbox.<nick>] reads it

[mailbox.acme-imap]            # IMAP behind the identities' mail
host = "imap.buglight.test"
user = "post@buglight.test"
password = "..."               # secret

[oast.default]                 # interactsh server for out-of-band callbacks
url = "https://oast.pro"       # empty/missing: this public default
token = ""                     # only for own servers that ask for it
```

A project holds **no credentials**. Its `config/config.toml` (created 0600 by
`buglight init`) only references, by nick, what the engagement may use - and
lists nothing by default, so a fresh project may use nothing until you say so.
An account defined here (or an `[access]` in the global file) is an error.

```toml
[access]                       # which global accounts this project may use
identities = ["acme-user-a"]   # names into the global [identity.*]
mailboxes = ["acme-imap"]      # names into the global [mailbox.*]
oast = ["default"]             # names into the global [oast.*]

[egress.headers]               # rides on every request this project sends
User-Agent = "hackerone/yourname"
```

Secrets live only in the global file, 0600; the store keeps fingerprints, never
values. A project may touch only the accounts its `[access]` lists (deny-by-
default) and only the scope `scope.toml` allows.

Which models run is a dial, not an account, so it lives in `config/run.toml`
(nicks into the global roster):

```toml
planner = "default"            # the planner's model (nick or chain "a,b")
worker  = "cheap"              # the worker's model
tool_filter = "local"          # optional; filters tool-output, unset = off
# tool_filter_min_chars = 1500
```

## The store

One folder per project, two subfolders: `config/` holds the files you edit -
`config.toml` (access + headers), `scope.toml` (the consent), `run.toml` (the
engine dial - models per role, budgets - the panel last saved; `buglight run`
flags override it) - and `data/`
holds `db.sqlite` (WAL) and `blobs/`. The SQLite file is the single source of
truth; markdown and reports are generated views rendered from it on demand.

Findings carry two independent axes: a machine verification (set only from
checked proof - `verified` once the wire backs the claim, `unverified` until it
does) and a human triage (`confirmed` or `dismissed`, your call - agents never
touch it, and you can toggle it freely). Retests are snapshot-frozen and only
ever raise verification. Reports score CVSS from the vector alone and include no
remediation section - the store holds the bug, the vendor fixes it.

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

python -m build                # wheel + sdist in dist/; builds the UI (needs Node)
pip install dist/buglight-*.whl  # install what you just built
```

The wheel build renders the UI itself (a hatch hook runs `npm run build`) and
bundles the result, so installing a built wheel needs no Node. `src/buglight/web/`
is a build artifact, not committed. For live UI work run `cd web && npm run dev`
(vite on 5173, proxying the API and MCP to a running `buglight serve`).
Conventions - typing, docstrings, the tool discipline, known traps - live in
[AGENTS.md](AGENTS.md); the human workflow is in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Support

buglight is free and AGPL-3.0. If it has saved you time, you can support my work
via [GitHub Sponsors](https://github.com/sponsors/SpectreHQ-sec). Thank you.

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
