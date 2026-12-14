"""sandbox_exec: the worker runs host tools in a no-network container.

buglight does not manage the container; it execs into one the operator named in
[sandbox]. These pin the contract of that exec: the argv it builds
(runtime exec <container> bash -lc <command>), the exit code and combined
stdout+stderr returned, a big result capped (context-window hygiene, not
safety), a missing runtime a refusal, a timeout a partial - plus the config
round-trip that gates the tool.
"""

from __future__ import annotations

import subprocess

import pytest

from buglight import config as config_mod
from buglight import sandbox
from buglight.tools import ToolRefused


def _completed(argv, code=0, out="", err=""):
    return subprocess.CompletedProcess(argv, code, stdout=out, stderr=err)


def test_exec_builds_runtime_exec_argv(monkeypatch):
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"] = argv
        seen["kw"] = kw
        return _completed(argv, 0, "hi\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = sandbox.run("sbx-acme", "docker", "echo hi")
    assert seen["argv"] == ["docker", "exec", "sbx-acme", "bash", "-lc", "echo hi"]
    assert seen["kw"]["capture_output"] is True and seen["kw"]["text"] is True
    assert out == {"exit": 0, "output": "hi\n", "truncated": False}


def test_exec_honours_podman_runtime(monkeypatch):
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"] = argv
        return _completed(argv)

    monkeypatch.setattr(subprocess, "run", fake_run)
    sandbox.run("c", "podman", "true")
    assert seen["argv"][0] == "podman"


def test_stderr_folded_into_output(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run", lambda a, **k: _completed(a, 1, "out", "err")
    )
    out = sandbox.run("c", "docker", "x")
    assert out["exit"] == 1
    assert "out" in out["output"] and "err" in out["output"]


def test_big_output_is_capped(monkeypatch):
    big = "A" * 20000
    monkeypatch.setattr(subprocess, "run", lambda a, **k: _completed(a, 0, big))
    out = sandbox.run("c", "docker", "x", output_limit=8000)
    assert out["truncated"] is True
    assert out["total_chars"] == 20000
    assert len(out["output"]) == 8000


def test_missing_runtime_is_a_refusal(monkeypatch):
    def boom(argv, **kw):
        raise FileNotFoundError(argv[0])

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(ToolRefused):
        sandbox.run("c", "nope", "x")


def test_timeout_returns_partial(monkeypatch):
    def slow(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw.get("timeout"), output="partial")

    monkeypatch.setattr(subprocess, "run", slow)
    out = sandbox.run("c", "docker", "sleep 999", timeout=1)
    assert out["timed_out"] is True
    assert out["timeout_seconds"] == 1
    assert "partial" in out["output"]


def test_empty_command_refused():
    with pytest.raises(ToolRefused):
        sandbox.run("c", "docker", "")


# ---- config: [sandbox] parses, validates, round-trips, gates ----


def test_sandbox_section_parses(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[sandbox]\ncontainer = "sbx-acme"\nruntime = "podman"\n')
    access = config_mod.load(p)
    assert access.sandbox_container == "sbx-acme"
    assert access.sandbox_runtime == "podman"


def test_sandbox_runtime_defaults_to_docker(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[sandbox]\ncontainer = "c"\n')
    assert config_mod.load(p).sandbox_runtime == "docker"


def test_no_sandbox_section_means_no_sandbox(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text("[access]\nidentities = []\n")
    assert config_mod.load(p).sandbox_container == ""


def test_sandbox_bad_runtime_refused(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[sandbox]\ncontainer = "c"\nruntime = "chroot"\n')
    with pytest.raises(config_mod.ConfigError):
        config_mod.load(p)


def test_sandbox_unknown_key_refused(tmp_path):
    p = tmp_path / "config.toml"
    p.write_text('[sandbox]\ncontainer = "c"\nmounts = "x"\n')
    with pytest.raises(config_mod.ConfigError):
        config_mod.load(p)


def test_sandbox_round_trips_through_save(tmp_path):
    access = config_mod.ProjectAccess(
        path=tmp_path / "config.toml",
        sandbox_container="sbx-acme",
        sandbox_runtime="podman",
    )
    config_mod.save(access)
    reloaded = config_mod.load(tmp_path / "config.toml")
    assert reloaded.sandbox_container == "sbx-acme"
    assert reloaded.sandbox_runtime == "podman"


def test_resolve_carries_sandbox(tmp_path):
    access = config_mod.ProjectAccess(
        path=tmp_path / "c.toml", sandbox_container="c", sandbox_runtime="docker"
    )
    ws = config_mod.Workspace(path=tmp_path / "g.toml", root=tmp_path)
    cfg = config_mod.resolve(access, ws)
    assert cfg.sandbox_container == "c"
    assert cfg.sandbox_runtime == "docker"
