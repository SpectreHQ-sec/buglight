"""Run settings: the engine dial is kept per project in config/run.toml.

A missing file is the defaults; a saved one round-trips exactly; anything
malformed or out of range is refused with the file named - never clamped,
because a clamp starts a tour the human did not dial."""

import pytest

from buglight import runconfig
from buglight.config import ConfigError
from buglight.egress import Governor
from buglight.project import init_project


def test_missing_file_is_the_defaults(tmp_path):
    assert runconfig.load(tmp_path / "run.toml") == runconfig.RunSettings()


def test_save_round_trips(tmp_path):
    p = tmp_path / "run.toml"
    rs = runconfig.RunSettings(
        planner="default",
        worker="cheap,default",
        tool_filter="local",
        tool_filter_min_chars=900,
        workers=3,
        noise="stealth",
        budget_tokens=1_000_000,
        turns=40,
        intent_seconds=0.0,
        patrol_seconds=120.0,
        llm_trace=False,
    )
    runconfig.save(p, rs)
    assert runconfig.load(p) == rs
    assert not (tmp_path / "run.toml.tmp").exists()  # atomic replace


def test_merge_keeps_what_is_not_given():
    """None means 'the saved value' - a partial start never resets the dial."""
    base = runconfig.RunSettings(noise="stealth", planner="cheap")
    out = runconfig.merge(base, {"workers": 4, "noise": None, "llm_trace": False})
    assert (out.noise, out.planner, out.workers, out.llm_trace) == (
        "stealth",
        "cheap",
        4,
        False,
    )
    assert runconfig.merge(base, {"intent_seconds": 60}).intent_seconds == 60.0


@pytest.mark.parametrize(
    "overrides, match",
    [
        ({"noise": "loud"}, "noise 'loud'"),
        ({"workers": 0}, "workers"),
        ({"turns": 0}, "turns"),
        ({"budget_tokens": 0}, "budget_tokens"),
        ({"intent_seconds": -1}, "negative"),
        ({"planner": "a b"}, "not a profile nick"),
        ({"planner": ""}, "not a profile nick"),
        ({"worker": "a,"}, "not a profile nick"),
        ({"tool_filter": "a,b"}, "not a profile nick"),
        ({"tool_filter_min_chars": 0}, "tool_filter_min_chars"),
        ({"workers": True}, "workers must be int"),
        ({"workers": "2"}, "workers must be int"),
        ({"llm_trace": 1}, "llm_trace must be bool"),
        ({"surprise": 1}, "unknown surprise"),
    ],
)
def test_out_of_range_is_refused_not_clamped(overrides, match):
    with pytest.raises(ConfigError, match=match):
        runconfig.merge(runconfig.RunSettings(), overrides)


def test_malformed_file_names_itself(tmp_path):
    p = tmp_path / "run.toml"
    p.write_text("workers = \n")
    with pytest.raises(ConfigError, match=str(p)):
        runconfig.load(p)
    p.write_text('noise = "loud"\n')
    with pytest.raises(ConfigError, match=str(p)):
        runconfig.load(p)
    p.write_text("speed = 9\n")
    with pytest.raises(ConfigError, match="unknown speed"):
        runconfig.load(p)


def test_noise_names_are_the_governors():
    assert runconfig.NOISE_PROFILES == tuple(Governor.PROFILES)


def test_projects_keep_their_own_dial(tmp_path):
    a = init_project("acme", tmp_path)
    b = init_project("globex", tmp_path)
    runconfig.save(a.run_config_path, runconfig.RunSettings(noise="stealth"))
    assert a.run_config_path == a.config_dir / "run.toml"
    assert a.run_settings().noise == "stealth"
    assert b.run_settings() == runconfig.RunSettings()
