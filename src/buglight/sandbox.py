"""The sandbox tool: the worker runs host tools in a no-network container.

buglight does not manage the container. The operator starts one (docker or
podman, ``--network none``, the project source read-only at /src and scratch at
/work) and names it in the project's ``[sandbox]``. This module only execs into
it - ``runtime exec <container> bash -lc <command>`` - and returns the exit code
with the combined stdout+stderr. The container's lack of network is the whole
safety basis: nothing the command does reaches the wire, so ``http_request``
stays the one audited door to the target. The command is passed as a single
argv element to the runtime (no host shell), so only the container reads it.
"""

from __future__ import annotations

import subprocess

from .tools import ToolRefused

# stdout+stderr past this many chars returns as a head plus a marker; the agent
# narrows with the command itself (head/sed/grep). The cost this caps is the
# context window, not safety - the container is already offline.
OUTPUT_LIMIT = 8000
TIMEOUT_SECONDS = 120


def run(
    container: str,
    runtime: str,
    command: str | None,
    *,
    timeout: int = TIMEOUT_SECONDS,
    output_limit: int = OUTPUT_LIMIT,
) -> dict:
    """Exec one command in the sandbox container. Returns the exit code and the
    combined output (capped). A missing runtime binary is a refusal the agent
    reads; a stopped or absent container surfaces as the runtime's own nonzero
    exit, not a crash."""
    if not command or not isinstance(command, str):
        raise ToolRefused("sandbox_exec needs a command string")
    argv = [runtime, "exec", container, "bash", "-lc", command]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise ToolRefused(
            f"sandbox runtime {runtime!r} not found on the workbench host"
        ) from None
    except subprocess.TimeoutExpired as exc:
        partial = "\n".join(p for p in (exc.stdout, exc.stderr) if p)
        return {
            "timed_out": True,
            "timeout_seconds": timeout,
            **_cap(partial, output_limit),
        }
    combined = "\n".join(p for p in (proc.stdout, proc.stderr) if p)
    return {"exit": proc.returncode, **_cap(combined, output_limit)}


def _cap(text: str, limit: int) -> dict:
    """Head plus a marker when the output overflows. The address of the cut is
    the command - the agent reruns it narrowed, there is no second read door."""
    if len(text) <= limit:
        return {"output": text, "truncated": False}
    return {"output": text[:limit], "truncated": True, "total_chars": len(text)}
