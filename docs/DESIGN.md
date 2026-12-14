# buglight design

One project folder per engagement. One SQLite file per project. One process
(`buglight serve`) for the whole collection. Everything below is what exists in
this repository - modules, schema, engine loop, tool surface.

## 1. Shape on disk

```
~/.config/buglight/config.toml        global: [workspace], roster [llm.*], accounts (0600)
~/bugbounty/<name>/                   one project = one folder
  config/config.toml                  [access] lists + egress headers/proxy + [project] tz (no secrets)
  config/scope.toml                   what may be touched; the consent
  config/run.toml                     engine dial: models per role, workers, noise, budgets
  data/db.sqlite                      the whole store (this schema)
  data/blobs/                         content-addressed bodies
  reports/                            exported submissions
```

The framework itself is one repo and one wheel: `web/` holds the React UI
source, `npm run build` compiles into `src/buglight/web/`. That output is a
build artifact, not committed - the wheel build renders it (`hatch_build.py`
runs the npm build) and ships it, so `pip install buglight` needs no Node.
`buglight serve` hands it all out on one port: UI at `/`, REST at `/api/*`,
MCP at `/mcp`.

A folder is a project once it has a `config/config.toml` or a `data/db.sqlite`.
`buglight init` creates both subfolders; discovery is a directory scan, not a
registry table. Copy the folder to move the engagement, delete it to forget it.

Config is split by owner. The global file holds every definition and secret,
shared by every engagement: `[workspace]` (the project root - the one thing that
cannot live in a project, since it is how projects are found), the model roster
`[llm.<nick>]` (provider, model, base_url, api_key), and the accounts -
`[identity.<nick>]` (passwords), `[mailbox.<nick>]` (IMAP, passwords),
`[oast.<nick>]` (tokens) and `[proxy.<nick>]` (an egress proxy url, which may
embed credentials). A credential is pasted once, not per program. The
project's own `config/config.toml` holds *no credential*: an `[access]` section
lists, by nick, what this engagement may use (`identities`, `mailboxes`, `oast`),
plus `[egress.headers]` and `[egress] proxy` (a nick into the global
`[proxy.*]`; the target's traffic rides through it, for a WAF that blocks
datacenter IPs). A proxy is a transport hop, not a consent change - the scope
gate still runs on every URL before anything reaches it; and an undefined proxy
nick is a hard error, never a silent fall-back to direct (which would leak the
host's real IP). None of these is a secret in the project file. A `[project]`
section holds the engagement's own non-secret dials: `tz` pins the IANA zone the
engine stamps the store in (unset = the system zone), applied to the process at
run start so the store, the UI and the agent all read one local clock - the
store keeps no UTC and the display layer shifts nothing. Which models run
is a dial, not an account, so it lives in `run.toml`, not here. Access is deny-by-default - a kind
`[access]` does not list is a
kind the project may not use - and the effective config a tool sees is the
*intersection* of the global accounts with the access-lists, so a reference to
an account the project may not use is simply absent and the tool's existing "no
such identity" refusal fires. Each file refuses the other's sections, naming
where they belong: an `[identity]` (or any account) in a project file, or an
`[access]` in the global file, is an error - and so is a section a file does not
hold at all, since the three project files are rewritten whole when saved. The
web UI's Settings tab is where they are edited: forms and pickers over the same
three files, with the models and accounts picked from the global roster by name.
The global file holds the secrets and stays 0600; the store holds fingerprints,
never values. A tool holding only a store finds the project config from it
(`store.path.parent.parent / config`), then resolves it against the global
accounts.

`run.toml` is the engine dial - the model per role (`planner`, `worker`, each a
nick or a failover chain), an optional `tool_filter` model, workers, noise
profile, token/turn/second budgets, patrol, trace. The planner and worker run on
their own models; the planner's also drives cold-digest compression. The
Settings tab edits it as a form and saves it whole; engine start saves the dial
it ran, and `buglight run` takes it for any flag not given and never writes it.
Missing is the defaults; out of range is refused, never clamped. It holds no
secrets: each model is a nick into the global roster.

## 2. Two graphs, one anchor table

The store separates *what exists* from *what was tried* and links them:

| Graph | Question | Tables |
|---|---|---|
| Asset | what exists? | `asset` - root_domain → subdomain → service/app → endpoint |
| Exploration | what was tried, what it produced, why? | `node`, `edge` |
| Link | which direction touched which thing? | `anchor` |
| Coverage | what was examined for which risk class? | `coverage` |

**Asset** rows are deduplicated by a code-computed key (host, `METHOD url`,
`ip:port/service`) and carry structured attributes in `data` (ports, params,
technologies). Assets are per project; a second engagement against the same
target is a second graph, and that is deliberate - engagements must not pollute
each other's history.

**Nodes** are one of five kinds, each with its own state machine:

| kind | states | meaning |
|---|---|---|
| `goal` | open / met / abandoned | what would count as success |
| `intent` | open / running / paused / done / blocked / exhausted / stopped / deleted | one exploration direction |
| `fact` | confirmed / dismissed | one consolidated observation |
| `finding` | confirmed / dismissed | a triggered, evidenced vulnerability |
| `hint` | active / consumed | a human's steer |

**Edges** carry the lineage: `spawns` (goal → intent), `derived_from`
(facts → intent), `yields` (intent → fact/finding), `proves` (finding → goal).
This is the layer a flat list of notes cannot give: which direction produced
which facts, and which facts synthesized into a new direction.

**Anchors** tie any node to the assets it concerns. From them: coverage per asset
(tested / untested, by which intent, with which outcome).

## 3. Write-back discipline (the rules the schema cannot enforce)

Three kinds of write-back, never crossed:

- **new asset → `asset`** (with `anchor` to the intent): subdomains, endpoints,
  parameters, fingerprints. Never conclusions.
- **conclusion → `fact`**: one intent produces one fact by default - summary is
  one sentence, detail holds the evidence. Only split into several facts when
  conclusions are genuinely independent. Write the delta only: re-recording an
  existing fact in new words is a bug, not diligence. Every fact declares
  `source` (target_response / tool_output / third_party / operator / inference)
  and `confidence` (observed / inferred).
- **triggered vulnerability → `finding`**: only what was actually triggered this
  run, with reproducible evidence. A CVE match, "looks injectable", or an
  external database is never a finding - it is a `fact` with `source=inference`.
  Same root cause + endpoint + parameter again means more evidence on the
  existing finding, never a duplicate.

A negative result is real work: `coverage` records "class X tested on surface Y,
clean" with its evidence, so an absent finding never reads as an untested target.

### Two axes, one finding

Verification and triage are orthogonal and never overwrite each other:

- **verification** (machine): `unverified / verified / blocked / not_assessed /
  false_positive` with level 0-4. Only a retest verdict moves it - upward only.
  `reproduced`/`fixed` upgrade the level; nothing demotes it and nothing
  un-false-positives a finding.
- **triage** (human): `confirmed / dismissed`. The operator's axis
  (`finding_triage`), and the operator's alone - agents are refused by role and a
  retest never writes it. It toggles freely between the two.

A retest freezes a snapshot at creation (finding + assets + constraints) so a
later edit cannot rewrite history, one active retest per finding, and a second,
different verdict on the same retest is refused. Restart seals stale retests
as `stopped`.

## 4. Engine loop

Event-driven, one planner and N workers per open run:

```
graph write ──> debounced wake ──> planner round
                                     │ reads graph overview + coverage + todos
                                     │ judges goals
                                     └─> emits 0..N intents (max 4, batch)
                                            │
                              worker claims one (lease + fencing token)
                                            │ executes real tools through
                                            │ the egress governor
                                            └─> write-back (asset/fact/finding)
                                                     │
                                                     └──> graph write ──> wake ...
```

- **Planner** is the sole intent generator. A round with zero intents is normal
  but needs a reason (everything covered / waiting on a dependency). A round with
  no open or running intents at all is a stall and must produce at least one.
  It never executes: at most a few read-only probes at the very start, only to
  make the first intents concrete.
- **Workers** claim one intent each. The claim is a lease: `unclaim_token` fences
  the previous claimer, `heartbeat_at` renews it, a sweeper reopens intents whose
  lease expired. A worker does the one intent, writes back, stops. A clue beyond
  the intent goes into the fact as a note for the planner - not into work.
  Outward it has `http_request` (one request per turn) and `dns_resolve` (a
  batch: resolve a candidate list in one call, then probe only the live hosts -
  enumeration is high-fan-out, and one request per turn is billed against the
  tour). `ct_subdomains` feeds that batch from the front: a Certificate
  Transparency lookup (crt.sh) for an in-scope domain returns the subdomains to
  resolve. Its destination is fixed in `ct.py`, not an argument - a CT lookup is
  not the target, so it does not ride the scope-gated egress; the queried domain
  is scope-checked (apex allowed when a `*.x` wildcard covers its subdomains) and
  only parsed names come back, so the fixed path is never an exfil channel. A
  run of probes that never reach the wire trips a backstop
  (`DEAD_PROBES`) so a hostname sweep cannot grind to the turn cap one dead
  guess at a time. For compute it has `crypto` (one op-dispatch tool: sign and
  inspect JWS/JWE, generate keys, convert JWK/PEM, encode, hash) - pure local
  maths on the already-present `cryptography`, no network and no side effect, so
  a protocol target that mandates a signed client attestation, DPoP or encrypted
  request object can be *executed*, not just described. New compute capability
  is a new `op`, never a new tool: the schema cost is paid once. For open-ended
  host compute - `jq`, `openssl`, building or reading an OSS checkout - a project
  may opt in to `[sandbox]`, which puts `sandbox_exec` on the worker roster: a
  shell command run in an unprivileged bubblewrap jail with the host's tools
  read-only, project `source` at /src and `work` at /work, and no network
  namespace. The allowlist (not a mask) leaves the operator's home and keys
  absent by construction; the missing network keeps `http_request` the one exit.
- **Todos** survive wake-ups (the model's own scratchpad), so a serial chain
  (find injection → get credentials → move sideways) dispatches one step at a
  time, never in parallel. Parallel intents are for genuinely independent
  directions (2-3 routes with different mechanisms).
- **Budgets**: per-run token and turn caps with a forced wrap-up near the limit -
  land what is collected, do not open new work. A budget exhausted mid-direction
  ends the intent `exhausted`, and the planner resumes from the trace.
- **Quiet mode**: an unchanged open-goal fingerprint suppresses redundant rounds
  while work is in flight.

## 5. Egress: capture, scope, pacing

Everything that touches a target goes through one place - a Python HTTP client
that records each exchange into `traffic` + `blob` and checks `scope.toml` before
sending. There is no MITM in the default path: the client knows the request and
the response by definition, so the capture *is* the record. An optional
`buglight proxy` (for browser-driven traffic) exists on the side, not in the
core loop.

- **The transport wears a browser.** The real client is httpx over
  curl_cffi (libcurl-impersonate), so every request carries a current Chrome
  TLS/HTTP2 fingerprint - a plain httpx handshake is fingerprinted and blocked
  by Cloudflare-class bot management before a single header is read. It is the
  only transport a real run uses; tests inject their own. The scope gate still
  runs on the URL first, and a proxy is a transport hop inside this client, not
  a consent change. See `impersonate.py`.
- **Scope is the consent.** `scope.toml` excludes → refused. Includes → no
  further permission, no per-action approval.
- **Pacing** lives in the same place: per-host token bucket, jitter, in-flight
  caps, backoff on 429/503 honoring `Retry-After`, brief GET caching and
  in-flight dedup. Profiles: `quiet` (2 rps), `balanced` (5 rps), `aggressive`
  (20 rps). A 429 seen by one agent slows everyone, because there is one
  governor. Daily request counts per host land in `coverage`-adjacent accounting
  (the ledger), so a program's stated limits are enforceable numbers.
- **Identity** is injected here and nowhere else. A request may name an
  account from `[identity.<nick>]` (`bearer` / `basic` / `cookie` / `api` are
  header injection; `form` is a real login flow whose session is cached and
  re-established once on 401/403). The agent names the account and never sees
  the credential; a fresh `set-cookie` in a tool result is fingerprinted,
  because sessions are the workbench's business. Two identities are the point:
  cross-account tests (IDOR, privilege) switch mid-conversation and every row
  of `traffic` carries `identity_id` - who sent it - as a fingerprint row.
  The login request itself is captured with a redacted body: the exchange is
  evidence ("a login happened"), the credential is not.
- **Out-of-band callbacks** (OAST) cover effects no response body can show:
  blind XSS, blind SSRF, XXE, DNS exfiltration. An interactsh session gives
  the workbench a callback subdomain; the agent plants it (`oob_alloc`), and
  whatever touches it arrives as an `oob_event` row - evidence like a traffic
  row, with who planted it. Polling is destructive server-side, so the store
  is the record: `serve` drains quietly in the background and `oob_events`
  reports the stored events whether or not the poller got there first. Any
  interactsh server works - the public `oast.pro` by default, own servers
  under `[oast.<nick>]`.
- **The mailbox** is the mail channel: a named identity can receive mail.
  IMAP lives under `[mailbox.<nick>]`; a message belongs to the identity
  whose address (`email`, or `login` when it is one) it was sent to. The
  agent pulls with `mailbox_check` and reads with `mailbox_read` - a
  confirmation link or one-time code is how a flow finishes (registration,
  password reset). Messages land as `mail_message` rows: evidence like
  traffic, deduped by Message-ID. The IMAP credential is config-only and
  never appears in a tool result.

## 6. Tool surface (MCP)

The MCP server is the framework boundary: any harness (opencode, anything else)
talks to it; the CLI talks to the same store directly. Tools the agents get:

| Tool | Writes | Notes |
|---|---|---|
| `graph_overview` | - | goals, intents, facts, findings, lineage, coverage, todos - one call |
| `asset_upsert` | asset | raw observations only; dedup by key in code |
| `fact_record` | fact | one intent → one fact; delta only; source + confidence |
| `finding_report` | finding | adversarial gate in the prompt, evidence required |
| `finding_update` | finding | extend evidence, never fork |
| `coverage_record` | coverage | negatives count; discovery artifact when claiming exhausted |
| `intent_add` | intent | planner only; max 4 per round, one batch; a stub summary is refused |
| `intent_withdraw` | intent | planner only; retracts an unclaimed intent (-> `deleted`); a claimed or settled one is refused |
| `goal_prove` | goal | evidence-backed; last met goal closes the run |
| `hint_add` | hint | the human's steer |
| `finding_triage` | finding | operator only - the human axis (confirmed/dismissed) |
| `retest_start` | retest | freezes a snapshot; one active per finding |
| `retest_verdict` | retest | reproduced/fixed/inconclusive with checked proof; upgrades verification upward only |
| `node_detail` / `fact_list` / `finding_list` / `asset_list` | - | paginated reads |
| `traffic_search` / `traffic_get` | - | check recorded traffic before sending again |
| `send` | traffic | one request through the governor; lands in traffic; `identity: "<nick>"` sends it as a configured account |
| `oob_alloc` | oob | a fresh out-of-band callback (interactsh) per plant - blind XSS, blind SSRF, XXE; the nonce says which plant got hit |
| `oob_events` | oob | poll the callbacks and store the interactions as evidence; returns stored events even when a background poller drained the server first |
| `mailbox_check` | mail | pull the mail waiting for a named identity and store it; returns the stored messages (metadata only) - the store is the record |
| `mailbox_read` | mail | one stored message in full, links and one-time codes surfaced; the body is evidence, the IMAP credential is never in a result |
| `scope_check` | - | exit 0 or stop |
| `report_render` / `report_export` / `report_list` | report | submissions as generated views; score from the vector, no remediation; redaction flags are kind+line, never values |
| `run_start` / `run_end` | run | budgets, traces |
| `ask_operator` | - | records a blocker for the operator to read between runs; no in-run reply, the worker settles and moves on |

Write tools refuse what the discipline forbids (duplicate findings, findings
without evidence, unbacked goal proofs) - the schema and the tool, not the
prompt, are the enforcement point.

Two ways to drive the workbench, one store. The built-in engine (§4) runs the
planner/worker loop itself against the `[llm.*]` profiles - `pip install` plus
a key is a complete hunting rig, no external agent needed. Alternatively any
external harness (opencode, anything else) drives the same work through these
MCP tools. The engine's write tools are the MCP write tools; there is one
discipline either way.

## 7. What this is not

No multi-user auth (localhost tool). No per-action approval gates (scope is the
consent). No remediation in reports (the report says what is broken and what it
is worth; the fix is the vendor's job). No container orchestration - `pip
install` and one command. No second store of truth: Markdown and exports are
generated views of `db.sqlite`, never edited in place.
