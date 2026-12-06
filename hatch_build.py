"""Build hook: render the web UI into the wheel at build time.

The UI bundle in ``src/buglight/web/`` is a generated artifact, not source, so
it is not committed (see ``.gitignore``) - nothing then has to prove a committed
blob matches the reviewed ``web/`` sources, because there is no committed blob.
The wheel still ships the bundle, so ``pip install`` of a built wheel needs no
Node: this hook runs ``npm ci && npm run build`` when the wheel is built, which
vite writes into ``src/buglight/web/``, and force-includes the result.

Building a wheel (or installing from an sdist, which rebuilds the wheel) needs
Node; installing a prebuilt wheel does not. Editable installs skip the build -
``pip install -e`` must stay Node-free for the lint and test jobs - so a dev
checkout has no bundle until ``npm run build`` (or ``npm run dev``) is run by
hand; the server serves the API and MCP without it.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict) -> None:
        # Editable installs stay Node-free: the UI is not needed to lint or test,
        # and requiring npm here would break `pip install -e ".[dev]"`.
        if version == "editable":
            return
        root = Path(self.root)
        web = root / "web"
        if not (web / "package.json").is_file():
            raise RuntimeError(f"UI sources missing at {web} - cannot build the bundle")
        npm = shutil.which("npm")
        if npm is None:
            raise RuntimeError(
                "npm (Node.js 22+) is required to build the UI bundle for the "
                "wheel; install Node, or install a prebuilt wheel which already "
                "carries the bundle"
            )
        subprocess.run([npm, "ci", "--no-audit", "--no-fund"], cwd=web, check=True)
        subprocess.run([npm, "run", "build"], cwd=web, check=True)
        out = root / "src" / "buglight" / "web"
        if not (out / "index.html").is_file():
            raise RuntimeError(f"UI build produced no {out / 'index.html'}")
        # The output is git-ignored; force it into the wheel regardless of VCS.
        build_data["force_include"][str(out)] = "buglight/web"
