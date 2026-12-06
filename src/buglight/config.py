"""Config: where projects live (global), and how one engagement reaches out
(per project). The split is the contract.

``~/.config/buglight/config.toml`` names the workspace and nothing else - it is
the one thing that cannot live inside a project, because it is how projects
are found. Everything an engagement sends or spends with lives in
``<project>/.buglight/config.toml``: identities, LLM profiles (a local model
included), mailboxes, OAST servers, the headers a program demands on the wire,
the tool filter. Two programs never share a credential or a header by
accident, because there is no shared layer to inherit from.

A section that belongs to a project found in the global file is an error,
not a fallback: silently ignoring it would send without the H1 header the
operator believes is configured; silently using it would leak one program's
accounts into another.

The store holds fingerprints, never values - a credential appears in its
project's config file and nowhere else. ``buglight init`` creates that file
0600 with every section commented out.

Global shape::

    [workspace]
    root = "~/bugbounty"            # projects are folders under here

Project shape (``<project>/.buglight/config.toml``)::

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

    [llm.default]
    provider = "openai"             # anything the engine speaks
    model = "gpt-5"
    api_key = "..."                 # secret: this file only

    [llm.local]                     # a local model on any OpenAI-compatible API
    model = "qwen3:8b"
    base_url = "http://127.0.0.1:11434/v1"
    api_key = ""                    # local servers rarely check it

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
    llm = "local"                   # target-sourced tool output at birth
    min_chars = 1500                # smaller results ride unfiltered

The global path can be overridden with $BUGLIGHT_CONFIG (used by tests and by
anyone keeping config elsewhere). A missing file, global or project, is not an
error: the defaults are usable and a project without config simply has no
identities, no LLM and no extra headers.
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
    the switch: absent, every result rides as it always has."""

    llm: str = ""  # which [llm.<nick>] runs the filter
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
    """The global file's whole content: where projects live."""

    path: Path
    root: Path


@dataclass(frozen=True)
class Config:
    """One project's outward reach. ``path`` is the file it was read from
    (``<project>/.buglight/config.toml``), named in every error about it."""

    path: Path
    identities: dict[str, Identity] = field(default_factory=dict)
    llm: dict[str, LLMProfile] = field(default_factory=dict)
    oast: dict[str, OASTProfile] = field(default_factory=dict)
    mailboxes: dict[str, MailboxProfile] = field(default_factory=dict)
    # headers every egress request carries, whatever the model asks for:
    # researcher identification some programs want (or demand) on the wire
    egress_headers: dict[str, str] = field(default_factory=dict)
    # the optional local filter on target-sourced tool output; None = off
    tool_filter: ToolFilterConfig | None = None


PROJECT_FILE = "config.toml"  # inside <project>/.buglight/, next to the store

# the sections a project owns
PROJECT_SECTIONS = ("identity", "llm", "oast", "mailbox", "egress", "tool_filter")

PROJECT_TEMPLATE = """\
# .buglight/config.toml - how THIS engagement reaches out. Secrets live here.
#
# Nothing is inherited from ~/.config/buglight/config.toml (that file only
# names the workspace). Every section below is optional; uncomment what the
# program needs. This file is created 0600 - keep it that way.

# [egress.headers]                  # rides on EVERY request sent
# User-Agent = "hackerone/yourname" # researcher identification the program asks for

# [identity.user-a]                 # the agent names it, never sees the secret
# kind = "bearer"                   # bearer | basic | cookie | api | form
# password = "..."
# email = "user-a@example.test"     # where this identity's mail arrives
# mailbox = "default"               # which [mailbox.<nick>] reads it

# [llm.default]                     # buglight run --llm default
# model = "gpt-5"
# base_url = "https://api.openai.com/v1"
# api_key = "..."

# [llm.local]                       # a local model, any OpenAI-compatible API
# model = "qwen3:8b"
# base_url = "http://127.0.0.1:11434/v1"

# [tool_filter]                     # a local model cuts noise from tool output
# llm = "local"
# min_chars = 1500

# [mailbox.default]                 # IMAP behind the identities' mail
# host = "imap.example.test"
# user = "user-a@example.test"
# password = "..."

# [oast.default]                    # interactsh; missing = public oast.pro
# url = "https://oast.pro"
"""


def config_path() -> Path:
    """The global file: workspace only."""
    env = os.environ.get("BUGLIGHT_CONFIG")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".config" / "buglight" / "config.toml"


def project_config_path(marker: Path) -> Path:
    """A project's config, given its ``.buglight/`` folder (= the store's
    parent, which is how a tool holding only a store finds it)."""
    return Path(marker) / PROJECT_FILE


def load_workspace(path: Path | None = None) -> Workspace:
    """Read the global file. Missing → defaults. A project section here is an
    error naming where it belongs: it used to be honored, so ignoring it
    would quietly change what goes on the wire."""
    p = path or config_path()
    if not p.exists():
        return Workspace(path=p, root=Path(DEFAULT_WORKSPACE).expanduser())
    doc = _parse(p)
    stray = [s for s in PROJECT_SECTIONS if s in doc]
    if stray:
        names = ", ".join(f"[{s}]" for s in stray)
        raise ConfigError(
            f"{p}: {names} belong to a project, not the global config - move "
            f"them into <project>/.buglight/{PROJECT_FILE} of each engagement "
            "that uses them; the global file keeps only [workspace]"
        )
    ws = doc.get("workspace", {})
    return Workspace(
        path=p, root=Path(str(ws.get("root", DEFAULT_WORKSPACE))).expanduser()
    )


def write_template(marker: Path) -> Path:
    """Create the project config, commented out and 0600. Never clobbers:
    an existing file holds secrets the operator typed."""
    p = project_config_path(marker)
    if not p.exists():
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(PROJECT_TEMPLATE)
    return p


def load(path: Path) -> Config:
    """Read one project's config. Missing file → empty (no identities, no
    LLM, no headers); malformed file → error (a typo in a secret-bearing file
    should never be papered over)."""
    p = Path(path)
    if not p.exists():
        return Config(path=p)

    doc = _parse(p)
    if "workspace" in doc:
        raise ConfigError(
            f"{p}: [workspace] is global - it is how projects are found, so "
            f"it lives in {config_path()}"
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

    llm: dict[str, LLMProfile] = {}
    for nick, raw in doc.get("llm", {}).items():
        known = {"provider", "model", "api_key", "base_url"}
        llm[nick] = LLMProfile(
            nick=nick,
            provider=str(raw.get("provider", "")),
            model=str(raw.get("model", "")),
            api_key=str(raw.get("api_key", "")),
            base_url=str(raw.get("base_url", "")),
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
        llm=llm,
        oast=oast,
        mailboxes=mailboxes,
        egress_headers=egress_headers,
        tool_filter=tool_filter,
    )
