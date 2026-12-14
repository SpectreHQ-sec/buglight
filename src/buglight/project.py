"""A project is a folder.

``buglight init <name>`` creates it with two subfolders: ``config/`` holds the
files a human edits (``config.toml`` with the engagement's identities,
mailboxes and wire headers; ``scope.toml``, the consent; ``run.toml``, the
engine dial), and ``data/`` holds the store and its blobs. A folder counts as
a project when it has either - there is no registry table: the project list is
a directory scan of the workspace root, the one thing the global config names.
Copy the folder to move the engagement - its secrets travel with it - delete
it to forget it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import config as config_mod
from .graph import Store
from .scope import Rule, load_rules

CONFIG_DIR = "config"  # the human-edited files: config.toml, scope.toml, run.toml
DATA_DIR = "data"  # the store and its blobs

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

# [[rule]]
# kind = "ip"
# value = "203.0.113.10"
# note = "a specific in-scope address"

# [[rule]]
# kind = "regex"
# value = '^https://[a-z0-9-]+\\.{host}/api/'
# note = "regex over the full URL; a literal string keeps the backslashes"
"""


@dataclass
class Project:
    name: str
    path: Path
    _rules: list[Rule] | None = field(default=None, repr=False)

    @property
    def config_dir(self) -> Path:
        return self.path / CONFIG_DIR

    @property
    def data_dir(self) -> Path:
        return self.path / DATA_DIR

    @property
    def store_path(self) -> Path:
        return self.data_dir / "db.sqlite"

    @property
    def reports_path(self) -> Path:
        return self.path / "reports"

    @property
    def blobs_path(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def scope_path(self) -> Path:
        return self.config_dir / "scope.toml"

    @property
    def sandbox_source_path(self) -> Path:
        """Read-only source the sandbox mounts at /src: the operator clones
        in-scope open-source repos here; the agent never fetches them."""
        return self.path / "source"

    @property
    def sandbox_work_path(self) -> Path:
        """Writable scratch the sandbox mounts at /work; persists between calls."""
        return self.path / "work"

    @property
    def config_path(self) -> Path:
        return config_mod.project_config_path(self.path)

    def config(self) -> config_mod.Config:
        """The project's effective config: its [access] lists resolved against
        the global accounts. Read fresh on every call - an edit to either file
        applies to the next engine start without restarting serve."""
        return config_mod.resolve(
            config_mod.load(self.config_path), config_mod.load_workspace()
        )

    @property
    def run_config_path(self) -> Path:
        from .runconfig import run_config_path

        return run_config_path(self.config_dir)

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


def is_project(path: Path) -> bool:
    """A folder is a project once it has been init'd (its config template) or
    once it holds a store - either is enough, so a project whose config was
    deleted is still found by its data, and vice versa."""
    path = Path(path)
    return (path / CONFIG_DIR / config_mod.CONFIG_FILE).is_file() or (
        path / DATA_DIR / "db.sqlite"
    ).is_file()


def init_project(name: str, root: Path | None = None) -> Project:
    """Create the project folder with its config and data subfolders and a full
    set of config templates: config.toml (access + headers), scope.toml (the
    consent) and run.toml (the engine dial), each commented at its defaults.

    An existing project is returned as-is - init is idempotent, never clobbers
    an existing scope.toml, config, run dial or store."""
    from . import runconfig

    root = Path(root or config_mod.load_workspace().root).expanduser()
    proj = Project(name=name, path=root / name)
    proj.config_dir.mkdir(parents=True, exist_ok=True)
    proj.blobs_path.mkdir(parents=True, exist_ok=True)
    if not proj.scope_path.exists():
        proj.scope_path.write_text(SCOPE_TEMPLATE.format(host=f"{name}.test"))
    config_mod.write_template(proj.path)
    runconfig.write_template(proj.config_dir)
    return proj


def discover(root: Path | None = None) -> list[Project]:
    """The project registry: folders under the workspace root that are projects."""
    root = Path(root or config_mod.load_workspace().root).expanduser()
    if not root.is_dir():
        return []
    out: list[Project] = []
    for entry in sorted(os_scandir(root), key=lambda e: e.name):
        if not entry.is_dir(follow_symlinks=False):
            continue
        if is_project(Path(entry.path)):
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
