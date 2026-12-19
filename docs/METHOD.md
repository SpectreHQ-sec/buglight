# Method notes - what we take from the reference architecture, and what we do not

Read alongside `docs/DESIGN.md`. This is the behavior inventory behind the engine:
each item says carry / trim / drop, so the implementation pass has a checklist and
nothing gets ported by inertia. Idea-level only - no code, no prompts verbatim, no
their identifiers (their table names, log prefixes and ports are known signatures;
ours are `node`/`edge`/`anchor`/`coverage` and "buglight").

## 1. Planner discipline (carry, trimmed)

- **Sole intent generator.** Workers never spawn work. A clue beyond an intent's
  reach becomes a fact-note for the planner, not a side quest. The planner is
  also the only retractor: `intent_withdraw` moves an intent it created in error
  to `deleted` (the frontier and cold-digest filter it out), fenced like settle
  so only an *unclaimed* intent withdraws - a claimed one is the worker's story.
- **Admission refuses a stub.** `intent_add` rejects a summary that carries no
  work (blank or a filler like "placeholder"/"tbd") before it enters the
  frontier, so a planner slip never becomes a dead intent a worker must claim to
  clear. *(Pairs with the hypothesis duplicate-block below - both are admission
  gates on intent generation.)*
- **Hard floor:** goal unmet + zero open/running intents ⇒ this round produces at
  least one intent. A round with zero intents is valid *only* with a stated reason
  (all directions exhausted / waiting on a dependency).
- **Batch cap:** at most 4 intents per round, generated as one batch. Serial chains
  (inject → creds → lateral) dispatch one step; parallel only for genuinely
  independent mechanisms.
- **Todos survive wake-ups** (payload field on the goal node): the planner's own
  scratchpad so a multi-step chain is not re-derived every round.
- **Judges goals** each round: an evidenced proof marks the goal met; the last met
  goal settles the run. *(Trim: no separate goal-verifier LLM layer - the proof
  gate on `goal_prove` is enough for hunting; revisit if goals get gamed.)*
- **Hypotheses** as a fact subtype (`status open/closed`, `close_reason`,
  `reopen_reason`+`new_evidence` to reopen): a closed hypothesis blocks near-duplicate
  intents at admission. *(Carry - this is exactly the "don't retest the same dead
  lead every round" control, cheap to implement in `intent_add`.)**
- **Quiet mode:** fingerprint of open goals + last write; unchanged ⇒ suppress the
  redundant round. *(Carry.)*

## 2. Worker discipline (carry)

- One intent, one run. Do the intent even if parallel work looks tempting; note
  clues, don't chase them.
- Fatigue rules: a filtered payload / 404 / no-echo injection is a setback, not a
  conclusion - exhaust the intent's bypass means before settling.
- **Task brief** instead of reading peer traces: goals, live intents + holders,
  open hypotheses, last 5 facts/findings in the first context. *(Carry - saves
  turns; ours is `graph_overview` with a `brief: true` shape.)**
- Claim is a lease: heartbeat + fencing token + sweeper (already in `graph.py`).
- **Enumeration is a batch, not a turn each.** Host/route sweeps resolve a
  candidate list in one `dns_resolve` call (scope-enforced, A/AAAA only, not
  captured), then `http_request` only the live hosts - one probe per turn is
  billed against the tour, so guessing hostnames one at a time is the measured
  waste this prevents. Backstop: after `PROBE_FAIL_NUDGE` probes in a row that
  never reach the wire, the engine injects `DEAD_PROBES` once and logs the
  steer, so a sweep cannot grind to the turn cap one dead guess at a time.
  **Passive source first:** `ct_subdomains` (crt.sh) turns an in-scope domain
  into a candidate list before any active probe - the destination is fixed in
  code (not the scope-gated egress, like OAST's own server), the query domain is
  scope-checked (a `*.x` wildcard lets the apex through to find its subdomains),
  and only parsed names return, so the recon source is never a path the agent
  can redirect or exfiltrate through.
- **The sandbox is compute the worker runs, not maths it must fake - and it is
  kept off the wire.** A target that gates on a signed client attestation, DPoP
  proof, proof-of-possession, encrypted (JWE) request object or an EIP-712 web3
  signature is unreachable by a model signing by hand; so is `jq` over a
  captured corpus, building or reading an OSS checkout, or ad-hoc key and wallet
  generation. For all of it the worker runs a shell command via `sandbox_exec`,
  reaching the host's own tooling (`openssl`, `python`, `jq`, a language
  toolchain - whatever the host has). The alternative measured on a wallet/OIDC
  target was a worker stuck replaying documented samples, every crypto-gated
  direction dead-ended at "invalid signature". It is opt-in and gated: on the
  roster only when the project's `config/config.toml` sets
  `[sandbox] enabled = true`, and fixed for the run so the tools array stays
  prefix-cache stable. The command runs in a bubblewrap jail built from an
  allowlist (the host's tools read-only, project `source` read-only at /src,
  `work` read-write at /work that persists between calls) with no network
  namespace, so the operator's home, keys and the global config are absent by
  construction and nothing the command does reaches the wire - `http_request`
  stays the one audited door to the target. No image, no daemon, no root: an
  unprivileged user namespace, the mechanism Flatpak uses.

## 3. Write-back gates (carry - these are the anti-slop core)

- **`record_coverage` gate (discovery artifact):** a "route space exhausted" claim
  is refused without five checks: (a) real wordlist run ≥ 50 entries with counts,
  (b) nested paths under discovered routes, (c) parameter discovery, (d) HTTP
  method matrix, (e) static docs/JS review. Missing pieces are returned as gaps,
  not silently accepted. *(Carry as `coverage.discovery` JSON + a validator;
  trimmed regex detection of "exhaustion claims" - we gate the explicit
  `outcome='ruled_out'` path instead of parsing free text.)**
- **Evidence requirement** for `no_issue_found`, reason for `ruled_out` (done).
- **Finding gates:** evidence required; duplicate ⇒ extend, never fork (done);
  verdict vocabulary on retest below.
- **Proof standard** (from their finding quality gates, our words): the PoC must
  show the attacker's goal achieved end to end, with a measured impact ("3 of 20
  payloads returned other-tenant rows"). Mechanism firing while a downstream
  control blocks the goal is a hardening note, not a finding. *(Carry as the
  finding gate text - this is the standard, not scaffolding.)**
- **Composite findings (chains):** the pros do not find criticals, they compose
  them - a low-impact oracle feeding a bypass, a leak feeding a pivot. A chain is
  a first-class finding (`finding_compose`, payload `composite`/`chain`), not a
  flat note: it links two or more already-confirmed findings/facts by
  `derived_from` edges and scores from the *chained end state* (one CVSS vector,
  never a sum of the parts). The crux is that it earns verification the same way
  any finding does - from the composite's own end-to-end evidence, checked quote
  by quote - so a plausible-but-unproven chain is a planner hypothesis
  (dispatched as an intent to prove), never a stamped finding. The dedup
  fingerprint folds in the chain set: two distinct chains do not collide, the
  same chain re-reported extends. The planner proposes chains in its normal round
  over the confirmed findings it already sees; the worker that proves one records
  it. *(Carry - this is the "manufacture the critical from the smalls" control,
  enforced in the store like every other finding gate. Trim: a dedicated
  frontier-cooling synthesis pass with its own trigger - the normal round plus
  the method text is enough; add the scheduled pass if chains go unproposed.)**

## 4. Budgets + endgame (carry, simplified)

- Hierarchical: task → worker run → planner round; a child gets `min(own,
  parent_remaining − reserve)`. Reserve = max(5 % of task budget, floor).
- When the task cannot afford another worker: dispatch stops, one **forced
  wrap-up round** lands what is collected (no new work), run settles.
- Wrap-up blocks exploratory tools but never write-back tools (facts, findings,
  coverage must still land). *(Carry exactly this asymmetry.)*
- *(Trim: no wall-clock task clock / endgame scheduler in v1 - token+turn budgets
  and a CLI `stop` are enough. Add wall clock later if runs wander.)*

## 5. Finding verification + retest (carry, trimmed)

Two separate axes - this separation is the point:
- **verification** (machine): `unverified / verified / blocked / not_assessed /
  false_positive` + evidence level 0-4 + note. Set only by checked proof.
- **triage** (human): confirmed / dismissed. Never touched by agents; toggles
  freely.

Retest run (our `buglight prove`):
- **Snapshot at creation** (finding + assets + constraints JSON) so a later edit
  can't rewrite what was retested. *(Carry - one `snapshot` blob column.)**
- **One active retest per finding** (dedupe under a row lock); identical retry of
  the result is safe, a **second verdict is refused**.
- Verdicts: `reproduced / fixed / inconclusive` (ours: Still reproducible / Fixed /
  Cannot confirm). Summary + evidence both required - an inconclusive must describe
  the actual checks and the blocker.
- A completed reproduced/fixed upgrades verification **only from
  unverified/not_assessed/blocked** - never demotes an already-verified finding;
  inconclusive/failed/stopped never changes anything.
- A retest never writes triage - the human axis is the human's alone.
- **Recovery on restart:** stale `pending/running` retests are sealed as stopped,
  and a load failure seals by conversation handle so nothing wedges as "retesting".
  *(Carry both - the wedge they describe is real.)**
- *(Drop: retest-as-conversation machinery, notification pushes on status change,
  lessons learned sync. Ours is a `run` row with agent='prover'.)*

## 6. Egress noise (carry)

- One governor, per-host token bucket + burst + in-flight cap + jitter; backoff on
  429/503 honoring `Retry-After`; a 429 seen once slows everyone (single choke
  point). Brief GET cache + in-flight dedup. Named profiles quiet/balanced/
  aggressive, injected into agent prompts as code-owned block (not editable text).
- *(Their "host mutation lease" serializes state-changing requests per host across
  workers - carry as a v2 nicety; for hunting, per-host rate limits cover most of
  it.)*

## 7. Explicitly dropped

Multi-user/JWT; per-action approval gates (scope is the consent); chat bridges;
notification channels; task archives + gzip tarballs; bbot/tool-output ingestion
framework (keep only our markdown ingest idea as an add-on later); capability
claim tokens (YAGNI until two workers collide in practice); prompt
self-modification from reflection; judge-per-tool-call; post-exploitation and
destructive skills; their goal "proof package" model (ours: evidence rows +
traffic binding on `goal_prove`).

## 8. Naming (IoC hygiene)

Their identifiers are signatures of a known tool - we use none of them. Our words:
`node`, `edge`, `anchor`, `coverage`, `intent`, `fact`, `finding`, `hint`, "buglight".
Prompts are written fresh in our voice; the *standards* above (proof standard,
measured impact, delta-only facts) survive, the sentences do not.
