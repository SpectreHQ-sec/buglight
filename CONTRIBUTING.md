# Contributing to buglight

Short version for humans. The full set of conventions — typing, docstrings,
the tool discipline, known traps — lives in [AGENTS.md](AGENTS.md); this file
is the workflow around them.

## Set up

```bash
git clone <repo> && cd buglight
pip install -e ".[dev]"          # or: uv pip install -e ".[dev]"
```

For the web UI: `cd web && npm install && npm run build` (output goes to
`src/buglight/web/` and is committed — the wheel ships the UI).

## Before you commit

```bash
ruff check src tests             # must pass
pytest                           # all green — they stay green
pytest --cov=buglight --cov-report=term-missing
                                 # branch coverage over the floor (pyproject)
```

If you touched packaging (`pyproject.toml`, entry points, static assets):
build with `python -m build`, run `twine check dist/*`, and install the wheel
into a clean venv to smoke-test `buglight --version`, `init` and `serve`.

## Making changes

- **Every function is typed** — parameter and return annotations, modern
  syntax. The package ships `py.typed`.
- **Docstrings and comments say why**, not what. If you find yourself writing
  a comment that restates the code, delete the comment or make the code say it.
- **One write dispatch**: everything that changes a project store goes through
  `buglight/tools.py`, role-gated and scope-enforced. There is no second way in.
- **Tests travel with behavior.** A contract change updates its test in the
  same commit. Many tests are single sentences from `docs/METHOD.md` — keep
  that correspondence when you add rules.
- English in everything that lands in the repo. Polish is fine in chat.

## Commits

Imperative subject, and a body that says *why*: what problem the change
solves, what contract moved. Small commits that carry their tests with them
beat one large one.

## Branches and MRs (gitops)

- **Branch names** carry their kind and, when one exists, the issue:
  `feat/3-proxy-mitm`, `fix/...`, `docs/...`, `chore/...`. Short-lived — one
  concern per branch, gone after merge.
- **Every branch lands as an MR into `main`**, squash-merged: `main` reads as
  one commit per concern, the branch's stop-and-go history stays out of it.
  Say `Closes #N` in the MR description and the board moves itself.
- **`main` is protected**: no direct pushes, no force-push. The MR is the only
  door in; deleting your branch after merge is part of the job.
- **A merge needs a green pipeline.** The checks run on the MR and the merge
  button stays shut until they pass. Approvals are welcome but advisory:
  required approval rules are a Premium feature and the Free tier does not
  enforce them, so the honest gate here is the pipeline plus the maintainer's
  own eyes. A bot account and a real approval rule go in when they exist.
- **Tests run where the product changes.** Product code (`src/`, `tests/`,
  the web UI in `web/`, `pyproject.toml`) triggers the full gate — and a web
  change triggers the python tests too, because the server serves that UI.
  Docs and repo furniture trigger nothing but lint. A release is tag-only
  and never runs tests at all.
- **The board mirrors the work**: moving a card to `status::doing` is
  picking work up, a merged MR is `status::done` (usually automatic via
  `Closes #N`). `kind::*` says what it is, `priority::*` how soon.
- **Releases are a separate, explicit step**: tags and PyPI publishing stay
  the maintainer's call. A merged commit is not a release. A `vX.Y.Z` tag is:
  the pipeline checks the tag against the version and publishes to the GitLab
  package registry. Nothing runs on merge — the green MR is the gate.

## What is not yours to do

- Branches and MRs are the normal flow — but `main` itself, tags and any
  publication (PyPI, releases) are the maintainer's call, made explicitly.
- No third-party source, prompts, table names, log prefixes or ports copied
  in. Ideas are fine; expression and identifiers are not.
- No secrets anywhere in the repo. They live in each project's
  `.buglight/config.toml` and nowhere else.
