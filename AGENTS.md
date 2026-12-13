# AGENTS.md - how this repository is worked on

These are the conventions the codebase already follows. Read this before
changing anything; if a change would break one of these, say so instead of
quietly breaking it. `docs/DESIGN.md` (architecture) and `docs/METHOD.md`
(the behavioral inventory) are the source of truth for *what* the system does;
this file is *how* we write it down.

## Language

- Everything stored or shipped is **English**: code, comments, docstrings,
  prompts, docs, database content, report text, commit messages.
- Polish is for talking to the human in chat only. It never enters the repo.
- Use a plain hyphen `-`, never the long em or en dash (`—` / `–`), in
  comments, docstrings, prompts, docs and commit messages. The long dashes
  read as machine-written and most contributors do not type them; `-` is the
  house style.

## What this project is allowed to be

- One project folder per engagement, two subfolders: `config/` holds the
  files a human edits (`config.toml`, `scope.toml`, `run.toml`) and `data/`
  holds the store (`db.sqlite`) and its `blobs/`. The per-project SQLite store
  is the **single source of truth**; Markdown and reports are generated views
  rendered from it on demand - never a second source of truth. A folder is a
  project once it has a `config/config.toml` or a `data/db.sqlite`.
- **Scope is the consent.** Out of scope is refused before the wire; what is
  in scope needs no further permission. There is no per-action approval flow.
- **Every write goes through `buglight/tools.py`.** The engine's tools *are*
  the MCP tools: one dispatch, one discipline. Never write to the store from
  a server handler, a CLI command, or an engine path directly.
- The discipline lives in the tool and the store, **not in prompts**. A rule
  enforced only by prompt text is not enforced.
- Things that are human faces - `kill`, scope editing - exist as CLI/UI only.
  They are deliberately **not** tools and must never become tools.
- Config is split by owner. `~/.config/buglight/config.toml` (global, 0600)
  holds every definition and secret, shared by every engagement: `[workspace]`,
  the model roster `[llm.*]`, and the accounts - `[identity.*]` (passwords),
  `[mailbox.*]` (passwords), `[oast.*]` (tokens). A project's
  `config/config.toml` holds **no credentials**: an `[access]` section
  references, by nick, what the engagement may use (`identities`, `mailboxes`,
  `oast` - lists), plus `[egress.headers]` (not a secret). Which models run
  (`planner`, `worker`, optional `tool_filter`) is a dial, not an account: it
  lives in `run.toml` as nicks into the roster, never in `config.toml`.
  **Deny-by-default**: a kind `[access]` does not list is a kind the project
  may not use. The effective config a tool sees is the intersection of the
  global accounts with the project's access-lists, so the gate is enforced by
  the tool's existing "no such identity" refusal, not decorative. Each file
  refuses the other's sections, naming where they belong - an `[identity]` (or
  any account) in a project file is an error (projects reference, never
  define); an `[access]` in the global file is an error. The store keeps
  fingerprints, never values. No `.env`, no generated secrets, nothing secret
  in the repo. The agent names the identity nick (`identity: "acme-user-a"`),
  the egress injects the credential, and no tool result ever carries a secret
  or a live session cookie.
- Findings keep their two axes apart: **verification** is the machine's
  (set only from checked proof), **triage** is the human's. Retests freeze
  their snapshot and only ever upgrade verification. CVSS is computed from
  the vector alone - a caller-supplied score is never trusted. Reports carry
  no remediation advice (the store holds the bug; the fix is the vendor's).
- No third-party source, prompts, table names, log prefixes or ports copied
  in - ideas only, never expression. Our names are our own: `node`/`edge`/
  `anchor`/`coverage`, the port is 8733.

## Model-facing text

- **The reader is a model, not a human.** Every character is paid twice:
  in the meter and in the reader's context window. Prose that sounds good
  is waste; "reads nicely" is a defect here.
- **Tool descriptions are spec**: what the tool does, what its fields mean,
  what values they take. Two or three short sentences at most. No second
  person, no encouragement, no narration of the product, no restating a
  rule a prompt or another tool already states.
- **The prompt teaches method; the schema states contract** - never both.
  A rule living in both places is a bug (and a tax on every call).
- Numbers beat adjectives: `metadata (oldest first, new flagged)` over
  "returns the metadata, oldest first, with new messages flagged".
- Pinned by `tests/test_prompts.py::test_model_facing_text_is_dry` (length
  caps and banned patterns). A description that regresses fails the suite.

## Python style

- **Typing everywhere.** Every function gets parameter and return
  annotations; use modern syntax (`int | None`, `list[str]`) with
  `from __future__ import annotations` at the top of each module. The
  package ships `py.typed` - annotations are part of the public surface.
- **Docstrings explain why, not what.** Each module opens with a docstring
  naming the problem the module prevents or the contract it enforces.
  Comments likewise: the code says *what*, the comment says *why*.
  `# the difference is why S:C scores are not comparable with S:U ones` -
  like that.
- Line length **88**. Lint with `ruff` (`E,F,W,I,UP,B`, config in
  `pyproject.toml`); `ruff check src tests` must pass before a commit.
  `tests/**` carries documented `per-file-ignores` - do not widen them.
- Errors that are "the discipline said no" are `ToolRefused` with a message
  that says **why** - the refusal text is read by agents and humans.
- Standard library first; runtime dependencies are `httpx` (the one door
  out), `cryptography` (interactsh event envelopes are RSA-OAEP + AES-CTR
  and stdlib has no AES - the reason this dep exists at all), and `curl_cffi`
  (libcurl-impersonate: the real egress transport, so every request carries a
  Chrome TLS/HTTP2 fingerprint - a plain httpx handshake is fingerprinted and
  blocked by Cloudflare-class bot management before any header is read), plus
  the `serve` extra. A new dependency needs a reason in the commit message.

## Concurrency and the store

- `Store` gives **each thread its own sqlite3 connection** (the `db`
  property). Never stash `store.db` in a variable across threads or await
  points that may hop threads - the connection is thread-local by design.
- Write-then-`commit()` in the same synchronous block. WAL serializes
  writers; the bug this replaces was a shared connection and nested
  transactions.
- Long-lived engine state (`_end_run` and friends) must be **exactly-once**:
  a later human action must not overwrite what the engine already closed.

## FastAPI

- **Request/response models live at module level.** With
  `from __future__ import annotations`, a locally declared Pydantic model
  degrades into query parameters and returns 422 - this has bitten us once.
- The UI writes where the human may write through the same endpoints and the
  same dispatch as the CLI (role `operator`). No privileged UI-only path.

## Web UI (`web/`)

- Vite + React + TypeScript, hand-rolled CSS (no Tailwind), `lucide-react`
  icons. Neutral dark panel style; quiet transitions over flashy ones.
- Build output goes to `src/buglight/web/` and is **not committed** - it is
  git-ignored. `hatch_build.py` (a hatch build hook) runs `npm run build` when
  the wheel is built and force-includes the result, so the wheel ships the UI
  and `pip install` of a built wheel needs no Node. Building a wheel (or
  installing from an sdist) needs Node; editable installs skip the build, so a
  dev checkout has no bundle until `npm run build` (or `npm run dev`). The
  reviewed source is `web/`; there is no committed blob to drift from it.
- CSS gotchas: a kind badge returns `"badge badge-<color>"` (the base class
  is load-bearing), buttons are `.button`/`.button small`.

## Tests

- `pytest`; `tests/` mirrors behavior, and each test module's docstring
  names the contract it pins down. Many tests are one sentence from
  `docs/METHOD.md` made executable - keep that correspondence.
- **The suite is green and it stays green.** Run
  `pytest` (or `uv run --with pytest --with pytest-cov --with httpx
  --with fastapi --with uvicorn --with 'mcp>=2' -- pytest tests/`) before
  finishing. Coverage (branch, floor in `pyproject.toml`) is part of the
  gate: `pytest --cov=buglight --cov-report=term-missing` must stay over
  the floor - CI runs exactly this.
- Tests are where the discipline is proven: refusal tests, role gates,
  retest semantics and CVSS edge cases are not optional coverage.
- Fixtures are local to the test module that needs them; a `Store` fixture
  closes the store on teardown.

## Packaging

- Version is **single-sourced** in `src/buglight/__init__.py`
  (`__version__`, read by hatch) - never edit it in `pyproject.toml`.
- Build: `python -m build` → wheel + sdist; `twine check dist/*` must pass.
  Building the wheel needs Node (the hook renders the UI). The wheel must
  contain `buglight/schema.sql`, `buglight/py.typed` and `buglight/web/`
  (CI asserts this); the sdist carries `web/` sources, not the built bundle.
- After touching packaging, verify in a clean venv: `pip install` the wheel,
  then `buglight --version`, `buglight init`, `buglight serve` with the UI
  reachable.

## Commits and publishing

- [Conventional Commits](https://www.conventionalcommits.org): `type:`
  (`feat`/`fix`/`docs`/`refactor`/`chore`/...) + imperative subject; body says
  **why** and what contract changed. Tests and the behavior they pin are one
  commit together. Link the issue in the pull request when one exists
  (`Closes #N`).
- **Finished work is pushed.** Branch, push, open a pull request into `main` -
  no need to ask. `main` itself is never pushed to directly; the required CI
  checks are the gate. Authenticate with the `gh` CLI (its token lives in the
  keyring, never in the repo or a log).
- Tags and PyPI stay the human's call: a merge is not a release. A release is a
  tag `vX.Y.Z` (pushing it needs write access, so only maintainers cut one);
  `.github/workflows/release.yml` checks the tag matches `__version__`, runs the
  suite, builds wheel + sdist, publishes them to PyPI via Trusted Publishing
  (OIDC on the `pypi` environment - no token in the repo or keyring), and
  publishes a GitHub Release with notes grouped by `.github/release.yml`. PyPI
  rejects a version it already holds, so a botched release is fixed by bumping
  `__version__` and tagging again, never by reuploading.

## Known traps (already paid for)

- The tools array rides the provider's prefix cache (OpenAI-compatible
  chat calls render tool schemas before the history): a roster that
  changes inside a conversation re-prices the whole prompt at full input
  rate. Rosters change between conversations; a visibility gate is only
  affordable for doors that stay shut for a tour's whole life.
- Pointer economies that replace content (dedup notes, body extracts)
  were measured and lost: less content at birth means more rereads later,
  and a fold that invites a reread turns each reread into the next one.
  The pointer that survives measurement is an address, not a substitute:
  a body rides whole up to BODY_LIMIT, a bigger one as its whole head plus
  where the rest lives, the tail on demand via traffic_get(id, offset),
  and the cut is made at insertion - never by rewriting history.
- The optional local filter (`tool_filter` nick in run.toml) cuts noise from
  target-sourced tool output at birth. Cut-only is mechanical, not
  promised: fragments verify verbatim against the source or the result
  rides whole; an empty keep is the honest maximal cut - the body goes to
  one marker carrying the address of the full record. traffic_get - the
  address door - is never filtered. A filter that only ever fails towards
  more content cannot repeat the pointer loss above.
- `pkill -f` on a pattern that appears in the shell's own command line kills
  the shell. Split kill and start into separate calls or use a bracket
  pattern like `buglight serv[e]`.
- `GET /mcp` hangs (SSE endpoint). POST JSON-RPC to test MCP.
- Processes that must outlive the shell: `setsid nohup ... &`.
- Tool names change late: the store schema is migrated **in place**
  (`Store._migrate`), old rows are preserved, and both shapes of a query
  result stay supported until the UI is rebuilt.
- Green locally, red in CI is dependency drift until proven otherwise: the
  local venv froze what the day installed, CI resolves PyPI fresh. Diff the
  resolved versions first - a scratch venv with `pip install -e ".[dev]"`
  reproduces CI exactly (fastapi 0.165 × opentelemetry-api 1.46 broke
  `get_logger` this way; the pin lives in pyproject).
