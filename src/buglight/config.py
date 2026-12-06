"""Config is split by owner: what is yours, and what is the engagement's.

``~/.config/buglight/config.toml`` (global) holds the two things that are
*yours* and shared across every engagement: ``[workspace]`` (where projects
live - the one thing that cannot sit inside a project, because it is how
projects are found) and the model roster ``[llm.*]`` (provider, model,
base_url, api_key). A key is pasted once, not per program.

Everything an engagement *reaches out with* lives in its own
``<project>/config/config.toml``: identities, mailboxes, OAST servers, the
headers a program demands on the wire, the tool filter. Nothing is inherited
between projects - two programs never share an account or a header by accident,
because there is no shared project layer.

The two files refuse each other's sections, loudly, naming where the section
belongs: an ``[llm.*]`` left in a project file would send with no model
configured; an ``[identity]`` left in the global file would leak one program's
account into another. Silence either way is the one thing we never do.

The store holds fingerprints, never values. ``buglight init`` writes the
project config 0600 with every section commented out, and scaffolds the global
file the same way; both hold secrets (identity passwords, API keys) and stay
0600.

On-disk layout of a project (no hidden folder - the files a human edits are in
plain sight)::

    <project>/
      config/
        config.toml    # this file: the engagement's reach
        scope.toml     # the consent
        run.toml       # the engine dial
      data/
        db.sqlite      # the store - the single source of truth
        blobs/         # content-addressed bodies
      reports/         # generated views

Global shape (``~/.config/buglight/config.toml``)::

    [workspace]
    root = "~/bugbounty"            # projects are folders under here

    [llm.default]
    provider = "openai"             # anything the engine speaks
    model = "gpt-5"
    base_url = "https://api.openai.com/v1"
    api_key = "..."                 # secret: this file, 0600

    [llm.local]                     # a local model on any OpenAI-compatible API
    model = "qwen3:8b"
    base_url = "http://127.0.0.1:11434/v1"
    api_key = ""                    # local servers rarely check it

Project shape (``<project>/config/config.toml``)::

    [identity.acme-user-a]
    kind = "bearer"                 # bearer | basic | cookie | api | form
    password = "..."                # secret: this file only
    email = "acme-a@buglight.test"  # where this identity's mail arrives
    mailbox = "default"             # which [mailbox.<nick>] reads it

    [identity.acme-user-b]
    kind = "form"                   # form: the workbench logs in itself
    url = "https://app.acme.test/login"
    user_field = "email"            # defaults: username / password
    pass_field = "password"
    login = "bob@buglight.test"
    password = "..."                # secret: this file only

    [oast.default]                  # interactsh server for out-of-band events
    url = "https://oast.pro"        # empty/missing: the public default
    token = ""                      # only for own servers that ask for it

    [mailbox.default]               # IMAP account behind the identities' mail
    host = "imap.buglight.test"
    port = 993
    user = "acme-a@buglight.test"
    password = "..."                # secret: this file only
    folder = "INBOX"                # ssl defaults to true

    [egress.headers]                # optional: ride on EVERY request sent
    User-Agent = "hackerone/yourname"  # researcher identification some
                                       # programs expect on the wire

    [tool_filter]                   # optional: a local model cuts noise out of
    llm = "local"                   # target-sourced tool output at birth; the
    min_chars = 1500                # nick names an [llm.<nick>] in the global file

The global path can be overridden with $BUGLIGHT_CONFIG (used by tests and by
anyone keeping config elsewhere). A missing file, global or project, is not an
error: the defaults are usable and a project without config simply has no
identities, no mailboxes and no extra headers.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_WORKSPACE = "~/bugbounty"


class ConfigError(ValueError):
    """A config file that must not be guessed at. The message names the file."""


def _parse(p: Path) -> dict:
    try:
        return tomllib.loads(p.read_text())
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{p}: {exc}") from exc


@dataclass(frozen=True)
class Identity:
    nick: str
    kind: str = "form"  # form | api | basic | bearer | cookie
    login: str = ""
    password: str = ""
    email: str = ""  # where this identity's mail arrives (login when it is an address)
    mailbox: str = ""  # which [mailbox.<nick>] reads that mail
    data: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ToolFilterConfig:
    """The local noise filter's switch and dial. The section's presence IS
    the switch: absent, every result rides as it always has. ``llm`` names an
    [llm.<nick>] from the global roster."""

    llm: str = ""  # which global [llm.<nick>] runs the filter
    min_chars: int = 1500  # below this a result rides unfiltered


@dataclass(frozen=True)
class MailboxProfile:
    """One IMAP account behind one or more identities' mail. The password
    is this file only - the agent names the identity and never sees it."""

    nick: str
    host: str = ""
    port: int = 993
    user: str = ""
    password: str = ""
    folder: str = "INBOX"
    ssl: bool = True


@dataclass(frozen=True)
class LLMProfile:
    nick: str
    provider: str = ""
    model: str = ""
    api_key: str = ""
    base_url: str = ""
    data: dict = field(default_factory=dict)


@dataclass(frozen=True)
class OASTProfile:
    """One interactsh server. A missing url is the public default - the
    point is zero setup; own or public, any interactsh server works."""

    nick: str
    url: str = ""
    token: str = ""  # for self-hosted servers that ask for Authorization


@dataclass(frozen=True)
class Workspace:
    """The global file's whole content: where projects live, and the model
    roster shared by every engagement (with its API keys)."""

    path: Path
    root: Path
    llm: dict[str, LLMProfile] = field(default_factory=dict)


@dataclass(frozen=True)
class Config:
    """One project's outward reach. ``path`` is the file it was read from
    (``<project>/config/config.toml``), named in every error about it. The
    model roster is not here - it is global (see ``Workspace.llm``)."""

    path: Path
    identities: dict[str, Identity] = field(default_factory=dict)
    oast: dict[str, OASTProfile] = field(default_factory=dict)
    mailboxes: dict[str, MailboxProfile] = field(default_factory=dict)
    # headers every egress request carries, whatever the model asks for:
    # researcher identification some programs want (or demand) on the wire
    egress_headers: dict[str, str] = field(default_factory=dict)
    # the optional local filter on target-sourced tool output; None = off
    tool_filter: ToolFilterConfig | None = None


CONFIG_DIR = "config"  # the project's visible config folder
CONFIG_FILE = "config.toml"  # inside <project>/config/

# the sections a project owns (refused in the global file)
PROJECT_SECTIONS = ("identity", "oast", "mailbox", "egress", "tool_filter")
# the sections the global file owns (refused in a project file)
GLOBAL_SECTIONS = ("workspace", "llm")

GLOBAL_TEMPLATE = """\
# ~/.config/buglight/config.toml - shared across every engagement.
#
# This file holds the two things that are YOURS, not an engagement's: where
# projects live, and the model roster (with API keys). A project's own
# config.toml holds its identities, mailboxes and headers. This file is
# created 0600 - keep it that way, it holds keys.

[workspace]
root = "~/bugbounty"                # projects are folders under here

# [llm.default]                     # the model the planner and workers use
# provider = "openai"
# model = "gpt-5"
# base_url = "https://api.openai.com/v1"
# api_key = "..."

# [llm.local]                       # a local model, any OpenAI-compatible API
# model = "qwen3:8b"
# base_url = "http://127.0.0.1:11434/v1"
"""

PROJECT_TEMPLATE = """\
# config/config.toml - how THIS engagement reaches out. Secrets live here.
#
# Models live in the global ~/.config/buglight/config.toml, not here. Every
# section below is optional; uncomment what the program needs. This file is
# created 0600 - keep it that way.

# [egress.headers]                  # rides on EVERY request sent
# User-Agent = "hackerone/yourname" # researcher identification the program asks for

# [identity.user-a]                 # the agent names it, never sees the secret
# kind = "bearer"                   # bearer | basic | cookie | api | form
# password = "..."
# email = "user-a@example.test"     # where this identity's mail arrives
# mailbox = "default"               # which [mailbox.<nick>] reads it

# [tool_filter]                     # a local model cuts noise from tool output
# llm = "local"                     # an [llm.<nick>] from the GLOBAL config
# min_chars = 1500

# [mailbox.default]                 # IMAP behind the identities' mail
# host = "imap.example.test"
# user = "user-a@example.test"
# password = "..."

# [oast.default]                    # interactsh; missing = public oast.pro
# url = "https://oast.pro"
"""


def config_path() -> Path:
    """The global file: workspace and the model roster."""
    env = os.environ.get("BUGLIGHT_CONFIG")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".config" / "buglight" / "config.toml"


def project_config_path(project_root: Path) -> Path:
    """A project's config file, given the project folder."""
    return Path(project_root) / CONFIG_DIR / CONFIG_FILE


def _parse_llm(doc: dict) -> dict[str, LLMProfile]:
    known = {"provider", "model", "api_key", "base_url"}
    out: dict[str, LLMProfile] = {}
    for nick, raw in doc.get("llm", {}).items():
        out[nick] = LLMProfile(
            nick=nick,
            provider=str(raw.get("provider", "")),
            model=str(raw.get("model", "")),
            api_key=str(raw.get("api_key", "")),
            base_url=str(raw.get("base_url", "")),
            data={k: v for k, v in raw.items() if k not in known},
        )
    return out


def load_workspace(path: Path | None = None) -> Workspace:
    """Read the global file: the workspace root and the model roster. Missing →
    defaults. A project section here is an error naming where it belongs:
    honoring it silently would leak one program's accounts into another."""
    p = path or config_path()
    if not p.exists():
        return Workspace(path=p, root=Path(DEFAULT_WORKSPACE).expanduser())
    doc = _parse(p)
    stray = [s for s in PROJECT_SECTIONS if s in doc]
    if stray:
        names = ", ".join(f"[{s}]" for s in stray)
        raise ConfigError(
            f"{p}: {names} belong to a project, not the global config - move "
            f"them into <project>/{CONFIG_DIR}/{CONFIG_FILE} of each engagement "
            "that uses them; the global file keeps [workspace] and [llm.*]"
        )
    ws = doc.get("workspace", {})
    return Workspace(
        path=p,
        root=Path(str(ws.get("root", DEFAULT_WORKSPACE))).expanduser(),
        llm=_parse_llm(doc),
    )


def _write_private(p: Path, body: str) -> Path:
    """Create a 0600 file, never clobbering: an existing one holds secrets the
    operator typed. The parent is created if missing."""
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(body)
    return p


def write_template(project_root: Path) -> Path:
    """Create the project config, commented out and 0600."""
    return _write_private(project_config_path(project_root), PROJECT_TEMPLATE)


def write_global_template(path: Path | None = None) -> Path:
    """Create the global config, commented out and 0600 - so the operator sees
    where the workspace root and the model keys go."""
    return _write_private(path or config_path(), GLOBAL_TEMPLATE)


def load(path: Path) -> Config:
    """Read one project's config. Missing file → empty (no identities, no
    mailboxes, no headers); malformed file → error (a typo in a secret-bearing
    file should never be papered over)."""
    p = Path(path)
    if not p.exists():
        return Config(path=p)

    doc = _parse(p)
    for section in GLOBAL_SECTIONS:
        if section in doc:
            raise ConfigError(
                f"{p}: [{section}] is global - the workspace root and the model "
                f"roster live in {config_path()}, shared by every project"
            )

    identities: dict[str, Identity] = {}
    for nick, raw in doc.get("identity", {}).items():
        known = {"kind", "login", "password", "email", "mailbox"}
        identities[nick] = Identity(
            nick=nick,
            kind=str(raw.get("kind", "form")),
            login=str(raw.get("login", "")),
            password=str(raw.get("password", "")),
            email=str(raw.get("email", "")),
            mailbox=str(raw.get("mailbox", "")),
            data={k: v for k, v in raw.items() if k not in known},
        )

    oast: dict[str, OASTProfile] = {}
    for nick, raw in doc.get("oast", {}).items():
        oast[nick] = OASTProfile(
            nick=nick,
            url=str(raw.get("url", "")),
            token=str(raw.get("token", "")),
        )

    mailboxes: dict[str, MailboxProfile] = {}
    for nick, raw in doc.get("mailbox", {}).items():
        mailboxes[nick] = MailboxProfile(
            nick=nick,
            host=str(raw.get("host", "")),
            port=int(raw.get("port", 993)),
            user=str(raw.get("user", "")),
            password=str(raw.get("password", "")),
            folder=str(raw.get("folder", "INBOX")),
            ssl=bool(raw.get("ssl", True)),
        )

    # [egress.headers] rides on every request the workbench sends. Name
    # and value are both strings - a table here is a typo, not a header
    egress_headers: dict[str, str] = {}
    for name, value in doc.get("egress", {}).get("headers", {}).items():
        if not isinstance(value, str):
            raise ConfigError(f"{p}: egress.headers.{name}: value must be a string")
        egress_headers[str(name)] = value

    # [tool_filter] is the switch: present, a local model cuts noise out of
    # target-sourced tool output at birth; absent, nothing changes anywhere
    tool_filter: ToolFilterConfig | None = None
    if "tool_filter" in doc:
        raw = doc["tool_filter"]
        llm_nick = str(raw.get("llm", ""))
        if not llm_nick:
            raise ConfigError(
                f"{p}: tool_filter.llm is required - which [llm.<nick>] runs the filter"
            )
        tool_filter = ToolFilterConfig(
            llm=llm_nick,
            min_chars=int(raw.get("min_chars", 1500)),
        )

    return Config(
        path=p,
        identities=identities,
        oast=oast,
        mailboxes=mailboxes,
        egress_headers=egress_headers,
        tool_filter=tool_filter,
    )
