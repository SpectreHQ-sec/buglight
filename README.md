<h1 align="center">buglight</h1>

<p align="center">
  A local bug-hunting workbench: point it at an in-scope target and a planner/worker
  engine hunts, proves what it finds, and writes each bug up with evidence - from a
  CLI, an MCP server, or the web UI.
</p>

<p align="center">
  <a href="https://pypi.org/project/buglight/"><img alt="PyPI" src="https://img.shields.io/pypi/v/buglight?color=e8a33d"></a>
  <a href="https://pypi.org/project/buglight/"><img alt="Python" src="https://img.shields.io/pypi/pyversions/buglight"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
</p>

https://github.com/user-attachments/assets/276aac81-708a-4449-8153-b6ecffbe5e2c

## Install

Two ways to run buglight. Either way you edit two files: a **global** config
(`~/.config/buglight/config.toml`, shared across engagements, holds the models,
API keys and accounts, created `0600`) and a per-project **scope**
(`scope.toml`, the consent). `buglight init` writes both with every option
present but commented out - uncomment what you need. The minimum to hunt is one
model with an API key and one in-scope rule.

### With pip

Python 3.12+:

```bash
pip install "buglight[serve]"   # engine + CLI + web UI + MCP
buglight init acme              # writes the global config and ~/bugbounty/acme/

$EDITOR ~/.config/buglight/config.toml        # a [llm.*] model + its API key
$EDITOR ~/bugbounty/acme/config/scope.toml    # one in-scope rule

buglight serve                  # web UI + MCP on http://127.0.0.1:8733
buglight run acme               # or the same engine, headless in the foreground
```

### With Docker

The image is on GHCR - you need nothing but Docker. The container reads the
global config from `/config` and keeps projects in `/data`, so mount both from
the host (your edits and the store persist) and run as your own user (the
created files stay yours):

```bash
mkdir -p ~/.config/buglight ~/bugbounty

# create a project - writes the commented config templates into the mounts:
docker run --rm \
  -v ~/.config/buglight:/config -v ~/bugbounty:/data --user $(id -u):$(id -g) \
  ghcr.io/spectrehq-sec/buglight:latest init acme

# edit the same two files on the host, then serve:
$EDITOR ~/.config/buglight/config.toml
$EDITOR ~/bugbounty/acme/config/scope.toml

docker run --rm -p 8733:8733 \
  -v ~/.config/buglight:/config -v ~/bugbounty:/data --user $(id -u):$(id -g) \
  ghcr.io/spectrehq-sec/buglight:latest        # web UI on http://127.0.0.1:8733
```

The default command is `serve --host 0.0.0.0`; any trailing argument
(`init acme`, `run acme`, ...) runs that buglight subcommand instead.

The image bundles `bubblewrap` and the host tools (`jq`, `ripgrep`, `openssl`,
plus Python JOSE/Ethereum libs) that the opt-in sandbox runs. Using the sandbox
inside the container needs `--privileged` - bubblewrap builds a nested namespace
and mounts its own `/proc`, which Docker blocks by default. From a plain pip
install on the host the sandbox runs cleanly with no such flag.

## How it works

An event-driven planner emits exploration intents; workers execute them against
the target; every result lands in two linked graphs - what exists (assets) and
what was tried (exploration) - so a finding always carries the path that found
it. Scope is the consent: what `scope.toml` excludes is refused, what it includes
needs no further permission.

<p align="center">
  <img src="docs/assets/findings-1.png" alt="" width="820">
  <img src="docs/assets/findings-2.png" alt="" width="820">
</p>

## Getting started

**CLI** - `buglight init|serve|run|report`. `run <project>` runs the engine in
the foreground (the same engine as `serve`); `report` renders or exports the
engagement report from the store.

**Web UI** (`:8733`) - Overview (engine control, goals, hints), Surface,
Findings (evidence, CVSS, triage, retests, exports), Traffic, Activity, Reports,
and Settings (the project's own files as forms). It writes only where a human may
- scope, hints, goals, engine control, retests - through the same endpoints the
CLI uses.

**MCP** (`:8733/mcp`, streamable HTTP) - the engine's own tools, role-gated: read
tools (graph, findings, assets, coverage, traffic, activity, scope check,
reports), the scope-enforced egress probe (`send`, optionally as a configured
identity), and write tools (intents, goals, assets/facts, findings with triage
and retests, reports, hints). Two evidence channels: OAST
(`oob_alloc`/`oob_events`) for blind bugs (XSS/SSRF/XXE) and mailbox
(`mailbox_check`/`mailbox_read`) for confirmations and one-time codes. Full list
in [docs/DESIGN.md](docs/DESIGN.md). Attach a harness:

```json
{ "mcpServers": { "buglight": { "type": "http", "url": "http://127.0.0.1:8733/mcp" } } }
```

## Config

Two files, split by owner.

**Global** `~/.config/buglight/config.toml` (override with `$BUGLIGHT_CONFIG`)
holds every secret, shared by every engagement - the workspace root, the model
roster, and the accounts. Paste a credential once, not per program.

```toml
[workspace]
root = "~/bugbounty"

[llm.default]                  # a model nick; define as many as you like
provider = "openai"
model = "..."
base_url = "https://api.openai.com/v1"
api_key = "..."                # secret

[identity.acme-user-a]         # the agent names it, never sees the value
kind = "bearer"                # bearer | basic | cookie | api | form
password = "..."               # secret
email = "acme-a@buglight.test" # where this identity's mail arrives
mailbox = "acme-imap"          # which [mailbox.<nick>] reads it

[mailbox.acme-imap]
host = "imap.buglight.test"
user = "post@buglight.test"
password = "..."               # secret

[oast.default]                 # interactsh server for out-of-band callbacks
url = "https://oast.pro"       # empty/missing: this public default
```

**Project** `config/config.toml` holds no secrets - it only references, by nick,
what the engagement may use (deny-by-default: nothing until you list it), plus
the headers every request carries.

```toml
[access]
identities = ["acme-user-a"]   # nicks into the global [identity.*]
mailboxes = ["acme-imap"]
oast = ["default"]

[egress.headers]
User-Agent = "hackerone/yourname"
```

Which models run is a dial, not an account, so it lives in `config/run.toml`
(nicks into the global roster; `buglight run` flags override it):

```toml
planner = "default"            # the planner's model (nick or chain "a,b")
worker  = "cheap"              # a cheaper nick for the bulk of the work
tool_filter = "local"          # optional; filters tool output, unset = off
```

The store keeps fingerprints, never secret values.

## The store

One folder per project: `config/` (the files you edit) and `data/` (`db.sqlite`
in WAL, plus `blobs/`). The SQLite file is the single source of truth; markdown
and reports are views rendered from it on demand.

Findings carry two independent axes: a machine **verification** (set only from
checked proof) and a human **triage** (`confirmed`/`dismissed`, your call).
Retests are snapshot-frozen and only ever raise verification. CVSS is scored from
the vector alone; reports carry no remediation - the store holds the bug, the
vendor fixes it.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) - how it works, in diagrams.
- [docs/DESIGN.md](docs/DESIGN.md) - the architecture in prose, data model, full tool surface.
- [docs/METHOD.md](docs/METHOD.md) - the behavioral inventory, point by point.

## Development

```bash
git clone <repo> && cd buglight
pip install -e ".[dev]"
ruff check src tests           # lint
pytest                         # tests
python -m build                # wheel + sdist (builds the UI, needs Node)
```

The wheel build renders the UI itself (a hatch hook runs `npm run build`) and
bundles it, so a built wheel needs no Node. For live UI work: `cd web && npm run
dev` (vite on 5173, proxying to a running `buglight serve`). Conventions live in
[AGENTS.md](AGENTS.md); the workflow in [CONTRIBUTING.md](CONTRIBUTING.md).

## Support

buglight is free and AGPL-3.0. If it has saved you time, you can support my work
via [GitHub Sponsors](https://github.com/sponsors/SpectreHQ-sec). Thank you.

## Acknowledgements

Heavily inspired by [ARTEX](https://github.com/Autumn-27/artex) - its
architecture and method shaped how buglight thinks about the exploration graph,
coverage and the planner/worker split. buglight is an independent implementation
with its own code, schema, prompts and names; no ARTEX source is included.

## Disclaimer

buglight is for **authorized security testing only** - against systems you own or
have explicit permission to test (for example, within a bug bounty program's
scope). You alone are responsible for how you use it and for complying with
applicable law. It is provided "as is", without warranty; the author and
contributors accept no liability for misuse.

## License

**AGPL-3.0-only** - see [LICENSE](LICENSE). Free software with a network clause:
commercial use is welcome, but if you offer buglight to others over a network - a
hosted workbench, a SaaS, an API - you owe them your source under the same
license.
