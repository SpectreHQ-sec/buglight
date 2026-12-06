# Contributing to buglight

Short version for humans. The full set of conventions - typing, docstrings,
the tool discipline, known traps - lives in [AGENTS.md](AGENTS.md); this file
is the workflow around them.

## Set up

```bash
git clone <repo> && cd buglight
pip install -e ".[dev]"          # or: uv pip install -e ".[dev]"
```

For live web UI work: `cd web && npm run dev` runs vite on 5173, proxying the
API and MCP to a running `buglight serve`. The production bundle builds into
`src/buglight/web/`, which is a build artifact and not committed - the wheel
build (`python -m build`) renders it via `hatch_build.py` and ships it, so a
built wheel needs no Node.

## Before you commit

```bash
ruff check src tests             # must pass
pytest                           # all green - they stay green
pytest --cov=buglight --cov-report=term-missing
                                 # branch coverage over the floor (pyproject)
```

If you touched packaging (`pyproject.toml`, entry points, static assets):
build with `python -m build`, run `twine check dist/*`, and install the wheel
into a clean venv to smoke-test `buglight --version`, `init` and `serve`.

## Making changes

- **Every function is typed** - parameter and return annotations, modern
  syntax. The package ships `py.typed`.
- **Docstrings and comments say why**, not what. If you find yourself writing
  a comment that restates the code, delete the comment or make the code say it.
- **One write dispatch**: everything that changes a project store goes through
  `buglight/tools.py`, role-gated and scope-enforced. There is no second way in.
- **Tests travel with behavior.** A contract change updates its test in the
  same commit. Many tests are single sentences from `docs/METHOD.md` - keep
  that correspondence when you add rules.
- English in everything that lands in the repo. Polish is fine in chat.

## Commits

Imperative subject, and a body that says *why*: what problem the change
solves, what contract moved. Small commits that carry their tests with them
beat one large one.

## Branches and pull requests

- **Branch names** carry their kind and, when one exists, the issue:
  `feat/3-proxy-mitm`, `fix/...`, `docs/...`, `chore/...`. Short-lived - one
  concern per branch, gone after merge.
- **Every branch lands as a pull request into `main`**, squash-merged: `main`
  reads as one commit per concern, the branch's stop-and-go history stays out
  of it. Say `Closes #N` in the PR description to link and close the issue on
  merge.
- **`main` is protected**: no direct pushes, no force-push. The pull request
  is the only door in; deleting your branch after merge is part of the job.
- **A merge needs green CI.** The required checks run on every pull request and
  the merge button stays shut until they pass. Branch protection is not enforced
  on a private free repo - it takes effect once the repo is public. Required
  review from CODEOWNERS goes in when a second maintainer exists; you cannot
  approve your own pull request.
- **Tests run on every pull request** via GitHub Actions (`.github/workflows/`):
  lint, the python suite with its coverage floor, the package build, and the
  web build. A release is tag-driven and runs its own checks.
- **Releases are a separate, explicit step**: tags and PyPI publishing stay
  the maintainer's call. A merged commit is not a release. A `vX.Y.Z` tag drives
  a GitHub Release and the PyPI publish; the tag must match the version it
  carries. Nothing publishes on merge - the green pull request is the gate.


## Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org): a type
prefix classifies every change, issue or no issue, and keeps the history
scannable. It also leaves the door open to automated release notes later.

- **Format:** `type: imperative subject`, around 50 characters, no trailing
  period. Optional scope: `type(scope): ...`. A breaking change is `type!:` or a
  `BREAKING CHANGE:` footer.
- **Types:** `feat` (new capability), `fix` (bug fix), `docs`, `refactor` (no
  behavior change), `perf`, `test`, `build`, `ci`, `chore` (tooling / upkeep).
- **Body** (blank line, wrap ~72) says *why* and what contract changed - not
  what the diff already shows. Tests and the behavior they pin go in the same
  commit.
- **Link the issue when one exists:** `Closes #N` (or `Fixes #N`) in the pull
  request description - on squash-merge that is the commit that lands on `main`.
  No issue? No link; the type prefix still classifies it.
- Use the same convention for **PR titles** - with squash-merge the PR title
  becomes the commit on `main` and the source of release notes.

Good:

    feat: add crypto tool for minting JWT/JWE
    fix: guard an empty scope file
    docs: add architecture diagrams
    refactor: fold the web build into the CI workflow
    chore: bump ruff to 0.8

Not ok:

    added crypto tool.     no: no type, past tense, trailing period
    crypto                 no: no type, no verb, no context
    fix: bug               no: which bug?
    update engine.py       no: no type, names the file not the change

A full message:

    feat: add dns_resolve batch tool for the worker

    One call resolves a candidate host list before probing, so enumeration
    stops guessing hostnames one request per turn.

## What is not yours to do

- Branches and pull requests are the normal flow - but `main` itself, tags and any
  publication (PyPI, releases) are the maintainer's call, made explicitly.
- No third-party source, prompts, table names, log prefixes or ports copied
  in. Ideas are fine; expression and identifiers are not.
- No secrets anywhere in the repo. They live in the global
  `~/.config/buglight/config.toml` (accounts and keys) and nowhere else.

## Releasing (maintainers)

A release is a git tag - and pushing a tag needs write access, so only
maintainers can cut one (a fork PR can never carry a tag in).

1. Bump `__version__` in `src/buglight/__init__.py` (the single source) and
   merge it through a normal PR.
2. Tag the merged commit and push the tag:
   ```
   git tag -s v0.2.0 -m "v0.2.0"
   git push origin v0.2.0
   ```
3. `.github/workflows/release.yml` runs on the tag: it checks the tag matches
   `__version__`, runs the suite, builds the wheel + sdist, and publishes a
   GitHub Release with notes grouped by `.github/release.yml`. A pre-release
   suffix (`v0.2.0-rc1`) publishes a pre-release.

PyPI is not automated yet - publishing there stays a manual, deliberate step
until the package goes public.
