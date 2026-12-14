"""Config is split by owner: the accounts are yours, the access is the project's.

``~/.config/buglight/config.toml`` (global) holds every definition and every
secret, shared across engagements: ``[workspace]`` (where projects live - the
one thing that cannot sit inside a project, because it is how projects are
found), the model roster ``[llm.*]`` (provider, model, base_url, api_key), the
identities ``[identity.*]`` (with passwords), the mailboxes ``[mailbox.*]``
(IMAP, with passwords) and the OAST servers ``[oast.*]`` (with tokens). A
credential is pasted once, not per program.

A project does not hold credentials. Its ``<project>/config/config.toml`` only
*references* what the engagement may use, by nick, in an ``[access]`` section:
``identities``, ``mailboxes`` and ``oast`` are lists of names into the global
roster. Plus ``[egress.headers]`` (researcher identification on the wire) - the
project's own, and no secret. Which models the engine runs (planner, worker,
tool filter) is a dial, not an account: it lives in ``run.toml``, not here.

Access is **deny-by-default**: a kind the ``[access]`` section does not list is
a kind the project may not use, the same way scope refuses anything it does not
include. The effective config a tool sees is the *intersection* of the global
definitions with the project's access-lists, so a reference to an account the
project may not use (or that is undefined) is simply absent, and the tool's
existing "no such identity/mailbox" refusal fires. The gate is enforced, not
decorative. (OAST keeps its zero-setup public default: an empty ``oast`` list
still reaches public ``oast.pro``, which carries no credential - the access
list gates your own token-bearing servers.)

The two files refuse each other's sections, loudly, naming where a section
belongs: an ``[identity]`` (or any account) in the global file is right; in a
project file it is an error (the project references, never defines). An
``[access]`` in the global file is an error (there is nothing project-specific
to scope there). A section a file does not hold at all is refused the same way:
the schema is closed, and a rewrite - the settings panel writes these files as
forms and rewrites them whole - must never drop what it does not understand.

``buglight init`` writes the project config 0600 with every section commented
out, and scaffolds the global file the same way; both hold secrets and stay
0600.

On-disk layout of a project (no hidden folder)::

    <project>/
      config/
        config.toml    # [access] lists + [egress.headers]
        scope.toml     # the consent
        run.toml       # the engine dial (incl. which models run each role)
      data/
        db.sqlite      # the store - the single source of truth
        blobs/         # content-addressed bodies
      reports/         # generated views

Global shape (``~/.config/buglight/config.toml``)::

    [workspace]
    root = "~/bugbounty"

    [llm.default]
    provider = "openai"
    model = "gpt-5"
    base_url = "https://api.openai.com/v1"
    api_key = "..."                 # secret: this file, 0600

    [identity.acme-user-a]
    kind = "bearer"                 # bearer | basic | cookie | api | form
    password = "..."                # secret: this file, 0600
    email = "acme-a@buglight.test"  # where this identity's mail arrives
    mailbox = "acme-imap"           # which [mailbox.<nick>] reads it

    [mailbox.acme-imap]
    host = "imap.buglight.test"
    user = "acme-a@buglight.test"
    password = "..."                # secret: this file, 0600
    folder = "INBOX"                # ssl defaults to true

    [oast.default]
    url = "https://oast.pro"        # empty/missing: the public default
    token = ""                      # only for own servers that ask for it

Project shape (``<project>/config/config.toml``)::

    [access]                        # what THIS engagement may use, by nick
    identities = ["acme-user-a"]    # into the global [identity.*]
    mailboxes = ["acme-imap"]       # into the global [mailbox.*]
    oast = ["default"]              # into the global [oast.*]

    [egress.headers]                # optional: rides on EVERY request sent
    User-Agent = "hackerone/yourname"

The global path can be overridden with $BUGLIGHT_CONFIG (used by tests and by
anyone keeping config elsewhere). A missing file, global or project, is not an
error: a project with no ``[access]`` simply may use nothing, and a missing
global file leaves every roster empty.
"""

from __future__ import annotations

import os
import re
import time
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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
class MailboxProfile:
    """One IMAP account behind one or more identities' mail. The password
    is the global file only - the agent names the identity and never sees it."""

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
class ProxyProfile:
    """One egress proxy the target's traffic can ride through - a different IP
    than the workbench host, for a target whose WAF blocks datacenter ranges.
    The url may embed credentials (``socks5://user:pass@host:port``), so like
    every account it lives in the global file only; a project selects it by
    nick. A proxy is a transport hop, not a consent change: the scope gate
    still decides what may be sent before anything reaches the proxy."""

    nick: str
    url: str = ""


@dataclass(frozen=True)
class Workspace:
    """The global file's whole content: where projects live, and every account
    and key the engagements draw on (the roster, identities, mailboxes, OAST)."""

    path: Path
    root: Path
    llm: dict[str, LLMProfile] = field(default_factory=dict)
    identities: dict[str, Identity] = field(default_factory=dict)
    mailboxes: dict[str, MailboxProfile] = field(default_factory=dict)
    oast: dict[str, OASTProfile] = field(default_factory=dict)
    proxies: dict[str, ProxyProfile] = field(default_factory=dict)


@dataclass(frozen=True)
class ProjectAccess:
    """One project file as written: not credentials, but references to the
    global ones (by nick) plus the project's own non-secret settings. ``path``
    is the file it was read from, named in every error about it."""

    path: Path
    identities: frozenset[str] = field(default_factory=frozenset)
    mailboxes: frozenset[str] = field(default_factory=frozenset)
    oast: frozenset[str] = field(default_factory=frozenset)
    egress_headers: dict[str, str] = field(default_factory=dict)
    egress_proxy: str = ""  # nick into the global [proxy.*]; "" = direct
    tz: str = ""  # IANA zone the engine stamps timestamps in; "" = system
    sandbox_container: str = ""  # a no-net container the worker execs into; "" = none
    sandbox_runtime: str = "docker"  # the CLI buglight shells out to: docker | podman


@dataclass(frozen=True)
class Config:
    """One project's *effective* reach: the global accounts, intersected with
    what this project's [access] lists allow. This is what the tools consume;
    an account the project may not use is simply absent. ``path`` is the
    project config file, named in errors about it."""

    path: Path
    identities: dict[str, Identity] = field(default_factory=dict)
    mailboxes: dict[str, MailboxProfile] = field(default_factory=dict)
    oast: dict[str, OASTProfile] = field(default_factory=dict)
    # headers every egress request carries, whatever the model asks for:
    # researcher identification some programs want (or demand) on the wire
    egress_headers: dict[str, str] = field(default_factory=dict)
    # resolved proxy url the target's traffic rides through ("" = direct); the
    # secret stays in the global file, this is the value the egress client uses
    egress_proxy_url: str = ""
    # IANA zone the engine stamps the store in ("" = system); applied to the
    # process at run start, so the store, the UI and the agent read one clock
    tz: str = ""
    # the project's sandbox: a no-net container the worker runs host tools in.
    # container "" means no sandbox (its tools are not offered); runtime is the
    # CLI the workbench execs with (docker | podman)
    sandbox_container: str = ""
    sandbox_runtime: str = "docker"


CONFIG_DIR = "config"  # the project's visible config folder
CONFIG_FILE = "config.toml"  # inside <project>/config/

# the sections the global file owns (refused in a project file)
GLOBAL_SECTIONS = ("workspace", "llm", "identity", "mailbox", "oast", "proxy")
# the sections a project owns (refused in the global file)
PROJECT_SECTIONS = ("access", "egress", "project", "sandbox")

GLOBAL_TEMPLATE = """\
# ~/.config/buglight/config.toml - every account and key, shared across
# engagements. A project references these by nick in its [access]; it never
# holds a credential of its own. This file is created 0600 - keep it that way.

[workspace]
root = "~/bugbounty"                # projects are folders under here

# [llm.default]                     # the planner's model (and any role's default)
# provider = "openai"
# model = "gpt-5"
# base_url = "https://api.openai.com/v1"
# api_key = "..."

# [llm.cheap]                       # a cheaper model for the bulk of worker runs;
# provider = "openai"               # nicks are arbitrary - add as many as you like
# model = "gpt-5-mini"              # and wire them to roles in run.toml
# base_url = "https://api.openai.com/v1"
# api_key = "..."

# [llm.local]                       # a local model, any OpenAI-compatible API
# model = "qwen3:8b"
# base_url = "http://127.0.0.1:11434/v1"

# [identity.acme-user-a]            # the agent names it, never sees the secret
# kind = "bearer"                   # bearer | basic | cookie | api | form
# password = "..."
# email = "acme-a@example.test"     # where this identity's mail arrives
# mailbox = "acme-imap"             # which [mailbox.<nick>] reads it

# [mailbox.acme-imap]               # IMAP behind the identities' mail
# host = "imap.example.test"
# user = "acme-a@example.test"
# password = "..."

# [oast.default]                    # interactsh; missing = public oast.pro
# url = "https://oast.pro"
# token = ""                        # only for own servers that ask for it

# [proxy.res1]                      # egress proxy: a non-datacenter IP for a
# url = "http://user:pass@host:8080"  # WAF that blocks datacenter ranges
#                                   # (socks5:// also works with httpx[socks])
"""

PROJECT_TEMPLATE = """\
# config/config.toml - what THIS engagement may use. No credentials here: the
# accounts live in the global ~/.config/buglight/config.toml, and this file
# only references them by nick. Nothing listed = nothing usable (deny-by-default).

# [access]                          # which global accounts this project may use
# identities = ["acme-user-a"]      # names into the global [identity.*]
# mailboxes = ["acme-imap"]         # names into the global [mailbox.*]
# oast = ["default"]                # names into the global [oast.*]

# [egress]                          # project-wide egress settings (not secret)
# proxy = "res1"                    # a nick into the global [proxy.*]; "" = direct

# [egress.headers]                  # rides on EVERY request sent (not a secret)
# User-Agent = "hackerone/yourname" # researcher identification the program asks for

# [project]                         # this engagement's own non-secret dials
# tz = "Europe/Warsaw"              # IANA zone for stored timestamps; unset = system
#
# Which models run (planner, worker, tool filter) is a dial, not an account:
# set it in config/run.toml, not here.

# [sandbox]                         # a no-net container the worker runs host
# container = "buglight-sbx-acme"   # tools in (jq, keygen, build an OSS checkout)
# runtime = "docker"                # docker | podman; the operator runs it
"""


def config_path() -> Path:
    """The global file: workspace, the model roster and every account."""
    env = os.environ.get("BUGLIGHT_CONFIG")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".config" / "buglight" / "config.toml"


def project_config_path(project_root: Path) -> Path:
    """A project's config file, given the project folder."""
    return Path(project_root) / CONFIG_DIR / CONFIG_FILE


def _parse_llm(doc: dict) -> dict[str, LLMProfile]:
    known = {"provider", "model", "api_key", "base_url"}
    return {
        nick: LLMProfile(
            nick=nick,
            provider=str(raw.get("provider", "")),
            model=str(raw.get("model", "")),
            api_key=str(raw.get("api_key", "")),
            base_url=str(raw.get("base_url", "")),
            data={k: v for k, v in raw.items() if k not in known},
        )
        for nick, raw in doc.get("llm", {}).items()
    }


def _parse_identities(doc: dict) -> dict[str, Identity]:
    known = {"kind", "login", "password", "email", "mailbox"}
    return {
        nick: Identity(
            nick=nick,
            kind=str(raw.get("kind", "form")),
            login=str(raw.get("login", "")),
            password=str(raw.get("password", "")),
            email=str(raw.get("email", "")),
            mailbox=str(raw.get("mailbox", "")),
            data={k: v for k, v in raw.items() if k not in known},
        )
        for nick, raw in doc.get("identity", {}).items()
    }


def _parse_mailboxes(doc: dict) -> dict[str, MailboxProfile]:
    return {
        nick: MailboxProfile(
            nick=nick,
            host=str(raw.get("host", "")),
            port=int(raw.get("port", 993)),
            user=str(raw.get("user", "")),
            password=str(raw.get("password", "")),
            folder=str(raw.get("folder", "INBOX")),
            ssl=bool(raw.get("ssl", True)),
        )
        for nick, raw in doc.get("mailbox", {}).items()
    }


def _parse_oast(doc: dict) -> dict[str, OASTProfile]:
    return {
        nick: OASTProfile(
            nick=nick,
            url=str(raw.get("url", "")),
            token=str(raw.get("token", "")),
        )
        for nick, raw in doc.get("oast", {}).items()
    }


def _parse_proxies(doc: dict) -> dict[str, ProxyProfile]:
    return {
        nick: ProxyProfile(nick=nick, url=str(raw.get("url", "")))
        for nick, raw in doc.get("proxy", {}).items()
    }


def load_workspace(path: Path | None = None) -> Workspace:
    """Read the global file: the workspace root and every account. Missing →
    defaults. A project section here is an error naming where it belongs:
    there is nothing project-specific to scope in the shared file."""
    p = path or config_path()
    if not p.exists():
        return Workspace(path=p, root=Path(DEFAULT_WORKSPACE).expanduser())
    doc = _parse(p)
    stray = [s for s in PROJECT_SECTIONS if s in doc]
    if stray:
        names = ", ".join(f"[{s}]" for s in stray)
        raise ConfigError(
            f"{p}: {names} belong to a project, not the global config - they "
            f"live in <project>/{CONFIG_DIR}/{CONFIG_FILE}; the global file keeps "
            "[workspace], [llm.*] and the accounts "
            "([identity]/[mailbox]/[oast]/[proxy])"
        )
    ws = doc.get("workspace", {})
    return Workspace(
        path=p,
        root=Path(str(ws.get("root", DEFAULT_WORKSPACE))).expanduser(),
        llm=_parse_llm(doc),
        identities=_parse_identities(doc),
        mailboxes=_parse_mailboxes(doc),
        oast=_parse_oast(doc),
        proxies=_parse_proxies(doc),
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
    where the workspace root, model keys and accounts go."""
    return _write_private(path or config_path(), GLOBAL_TEMPLATE)


def _str_list(table: dict, key: str, p: Path) -> frozenset[str]:
    val = table.get(key, [])
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ConfigError(f"{p}: access.{key} must be a list of nicks")
    return frozenset(val)


def _table(p: Path, doc: dict, key: str, where: str) -> dict:
    """A section that must be a table. `access = [...]` is a typo, not access."""
    t = doc.get(key, {})
    if not isinstance(t, dict):
        raise ConfigError(f"{p}: [{where}] must be a table")
    return t


def _known(p: Path, table: dict, where: str, known: set[str]) -> None:
    """A key outside the schema is refused, not ignored - the settings panel
    rewrites the file whole, and a rewrite must never drop what the reader
    silently skipped."""
    stray = sorted(set(table) - known)
    if stray:
        raise ConfigError(f"{p}: {where}: unknown {', '.join(stray)}")


def load(path: Path) -> ProjectAccess:
    """Read one project's config: its access-lists and its own non-secret
    settings. Missing file → empty access (the project may use nothing);
    malformed file → error. A credential section here is an error naming the
    global file - the project references accounts, it never defines them."""
    p = Path(path)
    if not p.exists():
        return ProjectAccess(path=p)

    doc = _parse(p)
    # the tool filter is a dial, not a project section any more: it moved to
    # run.toml. Name the move rather than silently ignore a stale section.
    if "tool_filter" in doc:
        raise ConfigError(
            f'{p}: [tool_filter] moved to run.toml - set tool_filter = "<nick>" '
            "(and tool_filter_min_chars) in config/run.toml"
        )
    for section in GLOBAL_SECTIONS:
        if section in doc:
            raise ConfigError(
                f"{p}: [{section}] is global - the workspace, the model roster "
                f"and the accounts live in {config_path()}; a project only "
                "references them by nick in [access]"
            )
    stray = sorted(set(doc) - set(PROJECT_SECTIONS))
    if stray:
        names = ", ".join(f"[{s}]" for s in stray)
        raise ConfigError(
            f"{p}: {names}: a project config holds [access], [egress] and [project]"
        )

    access = _table(p, doc, "access", "access")
    _known(p, access, "access", {"identities", "mailboxes", "oast"})
    identities = _str_list(access, "identities", p)
    mailboxes = _str_list(access, "mailboxes", p)
    oast = _str_list(access, "oast", p)

    # [egress.headers] rides on every request the workbench sends. Name
    # and value are both strings - a table here is a typo, not a header
    egress = _table(p, doc, "egress", "egress")
    _known(p, egress, "egress", {"headers", "proxy"})
    headers = _table(p, egress, "headers", "egress.headers")
    egress_headers: dict[str, str] = {}
    for name, value in headers.items():
        if not isinstance(value, str):
            raise ConfigError(f"{p}: egress.headers.{name}: value must be a string")
        egress_headers[str(name)] = value

    # [egress] proxy names one [proxy.<nick>] from the global file; "" is
    # direct. One per project, like the headers - not something the agent picks.
    proxy = egress.get("proxy", "")
    if not isinstance(proxy, str):
        raise ConfigError(f"{p}: egress.proxy: value must be a string (a nick)")

    # [project] holds the engagement's own non-secret dials. tz pins the zone
    # the engine stamps the store in (and so what the UI and agent read back);
    # "" leaves it to the system. Validated here so a typo stops the run, not a
    # run that silently stamps the wrong clock.
    project = _table(p, doc, "project", "project")
    _known(p, project, "project", {"tz"})
    tz = project.get("tz", "")
    if not isinstance(tz, str):
        raise ConfigError(f"{p}: project.tz: value must be a string (an IANA zone)")
    if tz:
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ConfigError(
                f"{p}: project.tz: unknown timezone {tz!r} "
                "(an IANA name like 'Europe/Warsaw')"
            ) from exc

    # [sandbox] names a no-net container the worker execs host tools in. An
    # empty container means no sandbox - the tools are not offered. runtime is
    # the CLI the workbench shells out to; only docker and podman are accepted.
    sandbox = _table(p, doc, "sandbox", "sandbox")
    _known(p, sandbox, "sandbox", {"container", "runtime"})
    sandbox_container = sandbox.get("container", "")
    if not isinstance(sandbox_container, str):
        raise ConfigError(f"{p}: sandbox.container: value must be a string")
    sandbox_runtime = sandbox.get("runtime", "docker")
    if sandbox_runtime not in ("docker", "podman"):
        raise ConfigError(
            f"{p}: sandbox.runtime: must be 'docker' or 'podman', got "
            f"{sandbox_runtime!r}"
        )

    return ProjectAccess(
        path=p,
        identities=identities,
        mailboxes=mailboxes,
        oast=oast,
        egress_headers=egress_headers,
        egress_proxy=proxy,
        tz=tz,
        sandbox_container=sandbox_container,
        sandbox_runtime=sandbox_runtime,
    )


def apply_timezone(tz: str) -> None:
    """Pin the process timezone so sqlite's datetime('now','localtime') and
    datetime.now() both stamp in it. Called once when a run opens a project;
    an empty tz leaves the system zone in place. No-op off Unix (no tzset)."""
    if not tz:
        return
    os.environ["TZ"] = tz
    if hasattr(time, "tzset"):
        time.tzset()


def resolve(access: ProjectAccess, ws: Workspace) -> Config:
    """The effective config a tool sees: the global accounts restricted to what
    this project's [access] allows. A listed nick that is undefined globally is
    simply dropped - the use is refused later, the same as an unknown nick."""
    # A proxy is the one reference that fails loud, not quiet: an undefined
    # identity nick is refused later at the call (safe), but a dropped proxy
    # would send the target's traffic direct - leaking the host's real IP the
    # operator chose the proxy to hide. A typo must stop the run, not de-anon it.
    proxy_url = ""
    if access.egress_proxy:
        prof = ws.proxies.get(access.egress_proxy)
        if prof is None:
            raise ConfigError(
                f"{access.path}: egress.proxy {access.egress_proxy!r} is not "
                "defined in the global [proxy.*] - refusing to send direct"
            )
        proxy_url = prof.url
    return Config(
        path=access.path,
        identities={
            n: ws.identities[n] for n in access.identities if n in ws.identities
        },
        mailboxes={n: ws.mailboxes[n] for n in access.mailboxes if n in ws.mailboxes},
        oast={n: ws.oast[n] for n in access.oast if n in ws.oast},
        egress_headers=access.egress_headers,
        egress_proxy_url=proxy_url,
        tz=access.tz,
        sandbox_container=access.sandbox_container,
        sandbox_runtime=access.sandbox_runtime,
    )


_ESCAPES = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def toml_str(value: str) -> str:
    """A tomllib-compatible basic string. Escapes what would end it early and
    what a basic string may not hold raw - a header value or a rule note is
    arbitrary text, and it must survive the round trip exactly."""
    out = "".join(
        _ESCAPES.get(c, f"\\u{ord(c):04x}" if ord(c) < 0x20 or ord(c) == 0x7F else c)
        for c in value
    )
    return f'"{out}"'


def _toml_key(name: str) -> str:
    return name if re.fullmatch(r"[\w-]+", name) else toml_str(name)


def _nick_list(nicks: Iterable[str]) -> str:
    # sorted: the file is generated, so it must be deterministic
    return "[" + ", ".join(toml_str(n) for n in sorted(nicks)) + "]"


def _dump_access(access: ProjectAccess) -> str:
    """The canonical body of a project config.toml: what the file holds, and
    all of it. Comments do not survive a rewrite - the panel owns the file."""
    lines = [
        "# config/config.toml - what THIS engagement may use. No credentials",
        "# here: the accounts live in the global config and are referenced by",
        "# nick. Written by the settings panel - a save rewrites the whole file.",
        "",
        "[access]",
        f"identities = {_nick_list(access.identities)}",
        f"mailboxes = {_nick_list(access.mailboxes)}",
        f"oast = {_nick_list(access.oast)}",
    ]
    # [egress] proxy sits directly under [egress]; it must precede the
    # [egress.headers] subtable or TOML folds it into the headers.
    if access.egress_proxy:
        lines += ["", "[egress]", f"proxy = {toml_str(access.egress_proxy)}"]
    if access.egress_headers:
        lines += ["", "[egress.headers]"]
        lines += [
            f"{_toml_key(k)} = {toml_str(v)}"
            for k, v in sorted(access.egress_headers.items())
        ]
    if access.tz:
        lines += ["", "[project]", f"tz = {toml_str(access.tz)}"]
    if access.sandbox_container:
        lines += [
            "",
            "[sandbox]",
            f"container = {toml_str(access.sandbox_container)}",
            f"runtime = {toml_str(access.sandbox_runtime)}",
        ]
    return "\n".join(lines) + "\n"


def save(access: ProjectAccess) -> None:
    """Rewrite a project's config.toml from the access it is given - the
    settings panel's door.

    What lands is checked by the same reader that enforces it, and a file that
    does not fully load is not overwritten: a rewrite must never drop what it
    does not understand. Atomic replace, 0600 like the template it replaces."""
    p = Path(access.path)
    if p.exists():
        load(p)  # a file that does not fully load is not overwritten
    body = _dump_access(access)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".toml.tmp")
    tmp.write_text(body)
    try:
        load(tmp)  # never land what would be refused on the next read
    except ValueError:
        tmp.unlink(missing_ok=True)
        raise
    os.chmod(tmp, 0o600)  # the file may hold account nicks - keep init's mode
    os.replace(tmp, p)
