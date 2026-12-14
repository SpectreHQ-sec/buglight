"""The sandbox: run a shell command in a no-network bubblewrap jail that reuses
the host's already-installed tools.

Bubblewrap, not a container: no image to ship, no daemon, no root - an
unprivileged user namespace, the mechanism Flatpak uses. An allowlist, not a
mask: the jail is built from nothing and only the roots named here are mounted,
so the operator's home, keys and the global buglight config are absent by
construction, not hidden. The missing network namespace (`--unshare-all`) is the
safety basis - nothing a command does reaches the wire, so egress stays the one
audited door to the target. Source mounts read-only at /src, scratch at /work.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from .tools import ToolRefused

# Host roots mounted read-only so installed tools resolve. All world-readable -
# binaries and system config, no secrets (buglight's own live under ~/.config,
# which is never mounted). -try so split-/usr and merged-/usr hosts both load.
_RO_ROOTS = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc")

OUTPUT_LIMIT = 8000  # chars of combined stdout+stderr kept for the context


def _cap(text: str, limit: int = OUTPUT_LIMIT) -> dict:
    if len(text) <= limit:
        return {"output": text, "truncated": False}
    return {"output": text[:limit], "truncated": True, "total_chars": len(text)}


def _argv(command: str, source: Path, work: Path) -> list[str]:
    argv = ["bwrap", "--unshare-all", "--die-with-parent"]
    for root in _RO_ROOTS:
        argv += ["--ro-bind-try", root, root]
    argv += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        str(source),
        "/src",
        "--bind",
        str(work),
        "/work",
        "--chdir",
        "/work",
        "--setenv",
        "HOME",
        "/work",
        "--setenv",
        "PATH",
        "/usr/bin:/bin:/usr/sbin:/sbin",
        "bash",
        "-lc",
        command,
    ]
    return argv


def run(command: str, *, source: Path, work: Path, timeout: int = 120) -> dict:
    """Run `command` under bwrap: source read-only at /src, work rw at /work
    (both created if absent), no network. Returns exit + capped stdout/stderr,
    or a refusal when the command is empty or bwrap is not installed."""
    if not command or not command.strip():
        raise ToolRefused("sandbox_exec needs a command")
    Path(source).mkdir(parents=True, exist_ok=True)
    Path(work).mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            _argv(command, Path(source), Path(work)),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise ToolRefused(
            "bubblewrap (bwrap) is not installed on the workbench host - "
            "install it to use the sandbox"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        partial = (exc.stdout or "") + (exc.stderr or "")
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", "replace")
        return {"timed_out": True, "timeout_seconds": timeout, **_cap(partial)}
    combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p)
    return {"exit": proc.returncode, **_cap(combined)}
