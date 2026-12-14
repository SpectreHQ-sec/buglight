"""The sandbox runs a command in a no-network bwrap jail built from an
allowlist. These pin the jail's shape - no network namespace, host tools
read-only, source read-only, work read-write - and the result contract, with
subprocess stubbed so the suite needs no bwrap. The config pins pin the opt-in
gate: a project offers the lane only when [sandbox] enabled = true."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from buglight import config as config_mod
from buglight import sandbox
from buglight.tools import ToolRefused


class _Done:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _has_seq(argv: list[str], seq: list[str]) -> bool:
    n = len(seq)
    return any(argv[i : i + n] == seq for i in range(len(argv) - n + 1))


def _capture(monkeypatch, result=None, raises=None):
    seen: dict = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["kwargs"] = kwargs
        if raises is not None:
            raise raises
        return result if result is not None else _Done(stdout="hi\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return seen


def test_jail_is_no_net_with_host_ro_and_project_mounts(monkeypatch, tmp_path):
    seen = _capture(monkeypatch)
    src, work = tmp_path / "source", tmp_path / "work"
    out = sandbox.run("echo hi", source=src, work=work)
    argv = seen["argv"]
    assert argv[0] == "bwrap"
    assert "--unshare-all" in argv  # no network namespace = the safety basis
    assert "--die-with-parent" in argv
    assert argv.count("--ro-bind-try") == len(sandbox._RO_ROOTS)  # host tools ro
    assert _has_seq(argv, ["--ro-bind", str(src), "/src"])  # source read-only
    assert _has_seq(argv, ["--bind", str(work), "/work"])  # scratch read-write
    assert _has_seq(argv, ["--setenv", "HOME", "/work"])
    # the command is one argv element under bash -lc: no host shell interprets it
    assert argv[-3:] == ["bash", "-lc", "echo hi"]
    assert seen["kwargs"]["capture_output"] and seen["kwargs"]["text"]
    assert out == {"exit": 0, "output": "hi\n", "truncated": False}
    assert src.is_dir() and work.is_dir()  # both created if absent


def test_stderr_is_folded_into_the_output(monkeypatch, tmp_path):
    _capture(monkeypatch, result=_Done(returncode=2, stdout="out", stderr="err"))
    out = sandbox.run("x", source=tmp_path / "s", work=tmp_path / "w")
    assert out == {"exit": 2, "output": "out\nerr", "truncated": False}


def test_big_output_is_capped(monkeypatch, tmp_path):
    _capture(monkeypatch, result=_Done(stdout="x" * 9000))
    out = sandbox.run("x", source=tmp_path / "s", work=tmp_path / "w")
    assert out["truncated"] is True
    assert out["total_chars"] == 9000
    assert len(out["output"]) == sandbox.OUTPUT_LIMIT


def test_missing_bwrap_is_a_refusal_not_a_crash(monkeypatch, tmp_path):
    _capture(monkeypatch, raises=FileNotFoundError())
    with pytest.raises(ToolRefused, match=r"bubblewrap"):
        sandbox.run("x", source=tmp_path / "s", work=tmp_path / "w")


def test_timeout_returns_the_partial_output(monkeypatch, tmp_path):
    exc = subprocess.TimeoutExpired(cmd=["bwrap"], timeout=120, output="partial")
    _capture(monkeypatch, raises=exc)
    out = sandbox.run("x", source=tmp_path / "s", work=tmp_path / "w", timeout=120)
    assert out["timed_out"] is True
    assert out["timeout_seconds"] == 120
    assert out["output"] == "partial"


@pytest.mark.parametrize("command", ["", "   ", "\n"])
def test_empty_command_is_refused(monkeypatch, tmp_path, command):
    _capture(monkeypatch)
    with pytest.raises(ToolRefused, match=r"needs a command"):
        sandbox.run(command, source=tmp_path / "s", work=tmp_path / "w")


# ----------------------------------------------------------------- the gate


def _load(tmp_path, text: str) -> config_mod.ProjectAccess:
    p = tmp_path / "config.toml"
    p.write_text(text)
    return config_mod.load(p)


def test_enabled_true_opts_the_project_in(tmp_path):
    assert _load(tmp_path, "[sandbox]\nenabled = true\n").sandbox_enabled is True


def test_absent_section_leaves_it_off(tmp_path):
    assert _load(tmp_path, "[access]\nidentities = []\n").sandbox_enabled is False


def test_enabled_must_be_a_bool(tmp_path):
    with pytest.raises(config_mod.ConfigError, match=r"true or false"):
        _load(tmp_path, "[sandbox]\nenabled = 'yes'\n")


def test_unknown_sandbox_key_is_refused(tmp_path):
    with pytest.raises(config_mod.ConfigError):
        _load(tmp_path, "[sandbox]\ncontainer = 'c'\n")


def test_resolve_carries_the_gate(tmp_path):
    access = _load(tmp_path, "[sandbox]\nenabled = true\n")
    ws = config_mod.Workspace(path=Path("g"), root=tmp_path)
    assert config_mod.resolve(access, ws).sandbox_enabled is True


def test_gate_round_trips_through_dump(tmp_path):
    access = config_mod.ProjectAccess(
        path=tmp_path / "config.toml", sandbox_enabled=True
    )
    body = config_mod._dump_access(access)
    assert "[sandbox]" in body and "enabled = true" in body
    (tmp_path / "config.toml").write_text(body)
    assert config_mod.load(tmp_path / "config.toml").sandbox_enabled is True
