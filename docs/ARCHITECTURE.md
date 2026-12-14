# buglight architecture

A visual tour of how buglight is put together and how it runs. For the written
depth see [DESIGN.md](DESIGN.md) (architecture) and [METHOD.md](METHOD.md) (the
behavioral inventory); for day-to-day use see the [README](../README.md).

The shape in one sentence: three faces (CLI, web UI, MCP) drive one engine that
plans and runs an exploration over a target, and everything the engine does
goes through a single tool dispatch into a per-project SQLite store, with the
only way to the wire being a scope-enforced, captured egress.

## 1. System overview

```mermaid
flowchart LR
  subgraph FACES["Faces - human and agent"]
    CLI["CLI<br/>init / serve / run / report"]
    WEB["Web UI<br/>localhost:8733"]
    MCP["MCP server<br/>for external agents"]
  end

  subgraph ENGINE["Engine - one per project"]
    PLAN["Planner<br/>adds intents"]
    WORK["Workers<br/>run one intent each"]
  end

  TOOLS["tools.py<br/>one dispatch = the MCP tools"]
  STORE[("SQLite store<br/>single source of truth")]
  EGRESS["Egress - httpx<br/>scope-enforced, paced, captured"]
  OAST["OAST<br/>interactsh callbacks"]
  LLM["LLM pool<br/>planner / worker / filter"]
  TARGET(["Target<br/>in scope only"])

  CLI --> TOOLS
  WEB --> TOOLS
  MCP --> TOOLS
  PLAN --> TOOLS
  WORK --> TOOLS
  TOOLS --> STORE
  WORK --> EGRESS
  EGRESS -->|scope ok| TARGET
  EGRESS --> STORE
  WORK <--> OAST
  TARGET -.blind callback.-> OAST
  PLAN <--> LLM
  WORK <--> LLM
```

Key ideas:

- **The store is the single source of truth.** Reports and Markdown are views
  rendered from it on demand, never a second copy.
- **Every write goes through `tools.py`.** The engine's tools *are* the MCP
  tools: one dispatch, one discipline. No handler, CLI command or engine path
  writes to the store directly.
- **One door out.** The only way to the target is the egress: scope-enforced,
  paced, and captured. There is no second path to the wire.
- **Scope is the consent.** Anything out of scope is refused before the wire;
  anything in scope needs no further approval.

## 2. Where configuration lives

Config is split by owner. The global file holds every definition and secret,
shared by every engagement - the workspace root, the model roster and the
accounts. The project folder holds no credential: it only references, by nick,
which accounts the engagement may use. There is no inheritance between projects.

```mermaid
flowchart TB
  subgraph GLOBAL["~/.config/buglight/config.toml - mode 0600<br/>every definition and every secret"]
    direction TB
    W["#91;workspace#93;<br/>workspace root"]
    L["#91;llm.*#93;<br/>model roster - base_url, api_key"]
    A["#91;identity.*#93; #91;mailbox.*#93; #91;oast.*#93;<br/>accounts - passwords, tokens"]
  end

  subgraph PROJ["project folder - one per engagement, no credentials"]
    direction TB
    C["config/config.toml<br/>#91;access#93;: which accounts may be used, by nick<br/>plus egress headers"]
    R["config/run.toml<br/>engine dial - model nicks, workers,<br/>noise, budgets, trace"]
    S["config/scope.toml<br/>the consent - in / out of scope"]
    DB[("data/db.sqlite<br/>the store - fingerprints, never values")]
    BLOB["data/blobs/<br/>request and response bodies"]
  end

  W -.->|"projects live under the root"| PROJ
  L -.->|"models referenced by nick"| R
  A -.->|"accounts referenced by nick"| C
```

- **Secrets** (API keys, identity and mailbox passwords, OAST tokens) live only
  in the global file at mode `0600`. Never in a project file, never in the
  store, never in the repo. The store keeps fingerprints, never values.
- **`[access]`** is deny-by-default: a project may use only the identities,
  mailboxes and OAST servers it lists by nick. The effective config is the
  intersection of the global accounts with that list, so an un-listed account
  is refused by the tool's normal "no such identity" path.
- **`run.toml`** is the engine dial and persists per project, so the UI shows
  your last settings on reload.
- **`scope.toml`** is the consent boundary the egress enforces.

## 3. The planner / worker loop

A tour alternates planning and work until the goals are met or the budget runs
out. The planner never explores; the worker never plans.

```mermaid
flowchart TB
  START(["Tour starts<br/>buglight run / UI"]) --> PLAN["Planner reads the situation<br/>goals, frontier, facts, coverage, budget"]
  PLAN --> Q{"Uncovered direction?"}
  Q -->|yes| ADD["Add intents, at most 4<br/>summary + hypothesis + lineage"]
  Q -->|covered / waiting| DONE(["Goals met or budget spent"])
  ADD --> CLAIM["Worker claims an open intent<br/>lease + heartbeat"]
  CLAIM --> EXPLORE["Worker explores<br/>http_request / dns_resolve / sandbox_exec<br/>reads traffic and nodes first"]
  EXPLORE --> WRITE["Write back as you discover<br/>assets, facts, findings, coverage"]
  WRITE --> SETTLE["Settle intent<br/>done / exhausted / blocked"]
  SETTLE --> FOLD["Cold settled nodes fold into digests<br/>to keep planner context small"]
  FOLD --> B{"Budget left?"}
  B -->|yes| PLAN
  B -->|no| DONE
```

- **Intents are the unit of work:** one question about the target, with todos a
  worker can act on. Depth over coverage - a few routes with different
  mechanisms in parallel, a serial chain as todos on one intent.
- **Claims are leases:** a worker holds an intent with a heartbeat; a sweeper
  reopens intents whose lease went stale.
- **Budget** is turns, tokens and wall-clock per intent and per tour. Wrap-up
  signals make the worker land what it holds before the wire closes.

## 4. The exploration graph (data model)

Work is a graph of typed nodes joined by lineage edges. Nothing is deleted or
rewritten; old settled areas fold into digests but every member stays readable.

```mermaid
flowchart TB
  GOAL["goal<br/>what success means"]
  INTENT["intent<br/>one question to answer"]
  FACT["fact<br/>one observation"]
  FIND["finding<br/>demonstrated defect"]
  HINT["hint<br/>operator steering"]
  DIGEST["digest<br/>folded cold nodes"]
  COV["coverage<br/>surface x risk examined"]
  ASSET["asset<br/>endpoint / param / service"]
  TRAF["traffic<br/>captured exchange"]

  GOAL -->|spawns| INTENT
  INTENT -->|yields| FACT
  INTENT -->|yields| FIND
  INTENT -->|records| COV
  FACT -->|leads to a new| INTENT
  HINT -.steers.-> INTENT
  DIGEST -.covers.-> FACT
  FACT -->|anchored to| ASSET
  FIND -->|evidence refs| TRAF
```

- Node kinds: `goal`, `intent`, `fact`, `finding`, `hint`, `digest`.
- **Findings keep two axes apart:** verification is the machine's (set only from
  checked proof), triage is the human's. CVSS is computed from the vector alone.
- **Coverage is a result too:** a clean surface is recorded, so an absent
  finding is not mistaken for an untested one.

## 5. A worker tool call, end to end

Why a request to the target is safe by construction: it passes the scope gate,
gets its credential injected by the workbench (never held by the agent), is
captured, and is optionally cut of noise before the model sees it.

```mermaid
sequenceDiagram
  participant W as Worker - LLM
  participant T as tools.py dispatch
  participant E as Egress
  participant DB as Store
  participant F as tool_filter - local LLM

  W->>T: http_request(method, url, identity)
  T->>E: send
  E->>E: scope check - refuse if out of scope
  E->>E: inject identity credential, pace via Governor
  E->>DB: capture request + response (traffic + blob)
  E->>F: filter target-sourced body (cut-only)
  F-->>W: result - body cut at birth, address for the rest
  W->>T: fact_record / finding_report / coverage_record
  T->>DB: write - dedup, verify quotes against captured traffic
```

- **The credential is never in the agent's hands.** The worker names the
  identity; the egress injects the secret at the wire. No tool result carries a
  secret or a live session cookie.
- **The filter only ever cuts**, and only target-sourced output. Fragments
  verify verbatim against the source or the body rides whole; `traffic_get` (the
  address door) is never filtered.

## 6. Extending buglight (adding a tool)

Every capability the worker or planner has is one typed tool in `tools.py`.
The one place arbitrary code runs is the opt-in sandbox, and only inside a
no-network jail; everywhere else a capability is a tool or it does not exist.

- **Open-ended host compute** (crypto, encoding, building or reading a checkout)
  is not one tool per operation: the opt-in `[sandbox]` gives the worker
  `sandbox_exec`, a shell command run in a no-network bubblewrap jail that
  reaches the host's own tools. See `sandbox_exec` in `tools.py` and
  `sandbox.py`.
- **A new tool is:** a schema in `tools.py` (name, fields, a short spec-only
  description) and a handler. Model-facing text is dry and length-capped -
  `tests/test_prompts.py::test_model_facing_text_is_dry` enforces it.
- **The discipline lives in the tool and the store, not in prompts.** A rule
  enforced only by prompt text is not enforced.

```mermaid
flowchart LR
  SCHEMA["schema in tools.py<br/>name + fields + spec"] --> DISPATCH["one dispatch<br/>engine loop and MCP"]
  HANDLER["handler<br/>validates, writes, refuses"] --> DISPATCH
  DISPATCH --> ENGINE["worker / planner<br/>in-process"]
  DISPATCH --> MCPFACE["MCP server<br/>external agents"]
```

Start with [CONTRIBUTING.md](../CONTRIBUTING.md) for the workflow and
[AGENTS.md](../AGENTS.md) for the conventions the code already follows.
