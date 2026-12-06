"""Run settings: how the last tour was dialed, kept per project.

The engine panel used to forget everything on reload and fall back to
hard-coded defaults, so a program tuned to ``stealth`` and ``cheap`` silently
started its next tour on ``balanced`` and ``default``. The dial now lives in
``<project>/config/run.toml``: the UI writes it on every change and on
start, ``buglight run`` reads it for any flag not given. No secrets here -
the model is a nick into the global ``config.toml`` roster, never a key.

A missing file is the defaults. A malformed one is an error naming the file:
a typo must not quietly turn a stealth program into an aggressive one.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path

from .config import ConfigError
from .egress import Governor

RUN_FILE = "run.toml"  # inside <project>/config/

NOISE_PROFILES = tuple(Governor.PROFILES)  # the governor owns the names

# a nick, or a failover chain of nicks: what build_llm takes
_LLM = re.compile(r"[\w.-]+(,[\w.-]+)*")
# a single nick: the tool filter is one local model, no failover
_NICK = re.compile(r"[\w.-]+")

# Written at init so a fresh project carries every config file. Every dial is
# commented at its default: a commented file parses to the defaults, and the
# panel overwrites the whole file the first time it saves. Keep these in step
# with RunSettings above.
RUN_TEMPLATE = f"""\
# config/run.toml - the engine dial. The panel saves it on every change and on
# start; `buglight run` reads it for any flag not given, and a CLI flag wins. No
# secrets here - the model is a nick into the global roster. Uncomment a line to
# override its default; anything left commented keeps the default shown.

# planner = "default"     # [llm.<nick>] from the global roster, or a failover
#                          # chain "main,backup" tried in order
# worker = "default"       # the worker's model (own nick or chain)
# tool_filter = "local"    # [llm.<nick>] that filters tool-output; unset = off
# tool_filter_min_chars = 1500  # results below this ride unfiltered
# workers = 2              # parallel workers per tour
# noise = "balanced"       # governor profile: {" | ".join(NOISE_PROFILES)}
# budget_tokens = 400000   # token ceiling per tour
# turns = 24               # turn ceiling per intent
# intent_seconds = 1800.0  # wall-clock seconds per intent; 0 disables
# patrol_seconds = 600.0   # seconds between planner rounds when nothing changed
# llm_trace = true         # keep the exchange text in llm_call.trace
"""


@dataclass(frozen=True)
class RunSettings:
    # which model runs each role - a nick into the GLOBAL roster (or a failover
    # chain 'main,backup'); the planner model also compresses cold digests
    planner: str = "default"
    worker: str = "default"
    # the optional tool-output filter: a single nick, "" = no filter
    tool_filter: str = ""
    tool_filter_min_chars: int = 1500  # results below this ride unfiltered
    workers: int = 2
    noise: str = "balanced"
    budget_tokens: int = 400_000  # per tour
    turns: int = 24  # per intent
    intent_seconds: float = 1800.0  # wall clock per intent; 0 disables
    patrol_seconds: float = 600.0  # planner round even when nothing changed
    llm_trace: bool = True  # keep the exchange text in llm_call.trace


_TYPES = {f.name: f.type for f in fields(RunSettings)}


def run_config_path(config_dir: Path) -> Path:
    return Path(config_dir) / RUN_FILE


def write_template(config_dir: Path) -> Path:
    """Create run.toml with every dial commented at its default. Never clobbers:
    an existing file holds the dial the panel saved. No secrets, so 0644."""
    p = run_config_path(config_dir)
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(RUN_TEMPLATE)
    return p


def _coerce(where: str, key: str, value: object) -> object:
    kind = _TYPES[key]
    # bool is an int in Python: check it first so `workers = true` is refused
    if kind == "bool":
        if isinstance(value, bool):
            return value
    elif kind == "int":
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    elif kind == "float":
        if isinstance(value, int | float) and not isinstance(value, bool):
            return float(value)
    elif isinstance(value, str):
        return value
    raise ConfigError(f"{where}: {key} must be {kind}, got {value!r}")


def validate(s: RunSettings, where: str = "run settings") -> RunSettings:
    """The ranges the engine can honestly run with. Refused, not clamped:
    a clamp would start a tour the human did not dial."""
    for role in ("planner", "worker"):
        nick = getattr(s, role)
        if not _LLM.fullmatch(nick):
            raise ConfigError(
                f"{where}: {role} {nick!r} is not a profile nick or chain"
            )
    if s.tool_filter and not _NICK.fullmatch(s.tool_filter):
        raise ConfigError(
            f"{where}: tool_filter {s.tool_filter!r} is not a profile nick"
        )
    if s.tool_filter_min_chars < 1:
        raise ConfigError(f"{where}: tool_filter_min_chars must be positive")
    if s.noise not in NOISE_PROFILES:
        raise ConfigError(
            f"{where}: noise {s.noise!r}; one of {', '.join(NOISE_PROFILES)}"
        )
    if s.workers < 1:
        raise ConfigError(f"{where}: workers must be at least 1")
    if s.budget_tokens < 1:
        raise ConfigError(f"{where}: budget_tokens must be positive")
    if s.turns < 1:
        raise ConfigError(f"{where}: turns must be at least 1")
    if s.intent_seconds < 0 or s.patrol_seconds < 0:
        raise ConfigError(f"{where}: seconds cannot be negative")
    return s


def merge(base: RunSettings, overrides: dict) -> RunSettings:
    """Apply the keys that are set (None = keep the saved value)."""
    unknown = set(overrides) - set(_TYPES)
    if unknown:
        raise ConfigError(f"run settings: unknown {', '.join(sorted(unknown))}")
    given = {
        k: _coerce("run settings", k, v) for k, v in overrides.items() if v is not None
    }
    return validate(replace(base, **given))


def load(path: Path) -> RunSettings:
    p = Path(path)
    if not p.exists():
        return RunSettings()
    try:
        doc = tomllib.loads(p.read_text())
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{p}: {exc}") from exc
    unknown = set(doc) - set(_TYPES)
    if unknown:
        raise ConfigError(f"{p}: unknown {', '.join(sorted(unknown))}")
    return validate(
        replace(RunSettings(), **{k: _coerce(str(p), k, v) for k, v in doc.items()}),
        str(p),
    )


def _toml(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        # tomllib-compatible basic string: escape the two characters that
        # would end it early
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return repr(value)


def save(path: Path, s: RunSettings) -> None:
    """Atomic replace: a reload racing a write sees the old dial or the new
    one, never half a file."""
    p = Path(path)
    validate(s, str(p))
    body = "# run settings - written by the engine panel; flags override\n" + "".join(
        f"{k} = {_toml(v)}\n" for k, v in asdict(s).items()
    )
    tmp = p.with_suffix(".toml.tmp")
    tmp.write_text(body)
    os.replace(tmp, p)
