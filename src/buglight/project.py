"""A project is a folder.

``buglight init <name>`` creates it; ``.buglight/`` inside is what makes a
folder a project (the store, the blobs, ``config.toml`` with the engagement's
identities, LLM profiles and wire headers), ``scope.toml`` is the consent.
There is no registry table: the project list is a directory scan of the
workspace root, the one thing the global config names. Copy the folder to
move the engagement - its secrets travel with it - delete it to forget it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import config as config_mod
from .graph import Store
from .scope import Rule, load_rules

MARKER = ".buglight"

SCOPE_TEMPLATE = """\
# scope.toml - what may be touched. This file is the consent.
#
# What is excluded here is refused. What is included here needs no further
# permission. Rules are checked exclusions-first, then inclusions; a target
# matching no rule is out of scope by default.
#
# kind: domain | wildcard | url | ip | regex

[[rule]]
kind = "domain"
value = "{host}"
note = "replace with the program's in-scope assets"

# [[rule]]
# kind = "wildcard"
# value = "*.{host}"
# note = "all subdomains"

# [[rule]]
# kind = "url"
# value = "https://{host}/admin"
# in_scope = false
# note = "explicitly out of the program"
"""


@dataclass
class Project:
    name: str
    path: Path
    _rules: list[Rule] | None = field(default=None, repr=False)

    @property
    def marker(self) -> Path:
        return self.path / MARKER

    @property
    def store_path(self) -> Path:
        return self.marker / "db.sqlite"

    @property
    def reports_path(self) -> Path:
        return self.path / "reports"

    @property
    def blobs_path(self) -> Path:
        return self.marker / "blobs"

    @property
    def scope_path(self) -> Path:
        return self.path / "scope.toml"

    @property
    def config_path(self) -> Path:
        return config_mod.project_config_path(self.marker)

    def config(self) -> config_mod.Config:
        """Read fresh on every call: an edit to the file applies to the next
        engine start without restarting serve."""
        return config_mod.load(self.config_path)

    @property
    def run_config_path(self) -> Path:
        from .runconfig import run_config_path

        return run_config_path(self.marker)

    def run_settings(self):
        """The engine dial last set for this project (defaults if never)."""
        from . import runconfig

        return runconfig.load(self.run_config_path)

    def scope_rules(self) -> list[Rule]:
        if self._rules is None:
            self._rules = load_rules(self.scope_path)
        return self._rules

    def reload_scope(self) -> list[Rule]:
        self._rules = None
        return self.scope_rules()

    def store(self) -> Store:
        return Store(self.store_path)


def init_project(name: str, root: Path | None = None) -> Project:
    """Create the project folder with its store and a scope template.

    An existing project is returned as-is - init is idempotent, never clobbers
    an existing scope.toml, config or store."""
    root = Path(root or config_mod.load_workspace().root).expanduser()
    path = root / name
    marker = path / MARKER
    marker.mkdir(parents=True, exist_ok=True)
    (marker / "blobs").mkdir(exist_ok=True)
    if not (path / "scope.toml").exists():
        (path / "scope.toml").write_text(SCOPE_TEMPLATE.format(host=f"{name}.test"))
    config_mod.write_template(marker)
    return Project(name=name, path=path)


def discover(root: Path | None = None) -> list[Project]:
    """The project registry: folders under the workspace root holding .buglight/."""
    root = Path(root or config_mod.load_workspace().root).expanduser()
    if not root.is_dir():
        return []
    out: list[Project] = []
    for entry in sorted(os_scandir(root), key=lambda e: e.name):
        if not entry.is_dir(follow_symlinks=False):
            continue
        if (Path(entry.path) / MARKER).is_dir():
            out.append(Project(name=entry.name, path=Path(entry.path)))
    return out


def get_project(name: str, root: Path | None = None) -> Project | None:
    for p in discover(root):
        if p.name == name:
            return p
    return None


def os_scandir(root: Path):
    import os

    with os.scandir(root) as it:
        return list(it)
