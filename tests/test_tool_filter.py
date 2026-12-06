"""The tool-result filter: cut only, never rewrite - and that contract is
mechanical, not a promise. The fragments a local model keeps are verified
verbatim against the source and in source order; anything unverifiable
discards the whole filter result and the source travels unchanged. The
filter may only ever fail towards more content."""

import json

import pytest

from buglight.config import Config, ToolFilterConfig
from buglight.llm import Reply
from buglight.tool_filter import ToolFilter, build

SRC = (
    "<nav>" + "menu-item " * 300 + "</nav>"
    'ERROR: syntax error at or near "\'" - sqlmap-adjacent trace'
    "<footer>" + "legal boilerplate " * 300 + "</footer>"
)


class FakeLLM:
    """One canned answer. ``boom`` simulates the filter model being down -
    the one failure mode that must never reach the wire as data loss."""

    def __init__(self, content=None, boom=False):
        self.content = content
        self.boom = boom
        self.calls = 0

    def chat(self, messages, **kw):
        self.calls += 1
        if self.boom:
            raise RuntimeError("filter model down")
        return Reply(content=self.content)

    def close(self):
        pass


def keep(*frags):
    return json.dumps({"keep": list(frags)})


def test_noise_is_cut_fragments_ride_verbatim():
    llm = FakeLLM(keep('ERROR: syntax error at or near "\'" - sqlmap-adjacent trace'))
    f = ToolFilter(llm, min_chars=10)
    out = f.apply(SRC, where="traffic #7 - traffic_get(id, offset) reads it back")
    assert "ERROR: syntax error" in out  # what matters survives, verbatim
    assert "menu-item" not in out  # chrome is gone
    assert len(out) < len(SRC)  # the cut is real
    assert "traffic #7" in out  # every gap carries the address
    assert "cut " in out  # and says so


def test_unverifiable_fragment_discards_the_whole_filter():
    # one invented fragment = the filter lied = it is not trusted at all
    llm = FakeLLM(keep("ERROR: syntax error", "a finding it made up"))
    f = ToolFilter(llm, min_chars=10)
    assert f.apply(SRC, where="x") == SRC


def test_fragments_must_be_in_source_order():
    src = "AAA " * 50 + "FIRST-MARK" + " BBB " * 50 + "SECOND-MARK" + " CCC " * 50
    llm = FakeLLM(keep("SECOND-MARK", "FIRST-MARK"))
    f = ToolFilter(llm, min_chars=10)
    assert f.apply(src, where="x") == src


def test_a_rewrite_is_not_a_cut():
    # the fragment must exist in the source - a reworded line is not kept
    llm = FakeLLM(keep("ERROR: syntax error with extra words appended"))
    f = ToolFilter(llm, min_chars=10)
    assert f.apply(SRC, where="x") == SRC


def test_empty_keep_is_the_honest_maximal_cut():
    # the prompt's "nothing worth keeping" is a cut, not a shrug: the body
    # goes, the address of the full record stays
    llm = FakeLLM(keep())
    f = ToolFilter(llm, min_chars=10)
    out = f.apply(SRC, where="traffic #7 - traffic_get(id, offset) reads it back")
    assert out.strip().startswith("…[cut")
    assert f"cut {len(SRC)} chars" in out  # the whole body went
    assert "traffic #7" in out  # what is cut stays reachable


def test_a_filter_that_keeps_everything_changes_nothing():
    llm = FakeLLM(keep(SRC))
    f = ToolFilter(llm, min_chars=10)
    assert f.apply(SRC, where="x") == SRC


def test_failure_passes_the_source_through():
    f = ToolFilter(FakeLLM(boom=True), min_chars=10)
    assert f.apply(SRC, where="x") == SRC
    f = ToolFilter(FakeLLM("not json at all"), min_chars=10)
    assert f.apply(SRC, where="x") == SRC
    f = ToolFilter(FakeLLM('{"keep": "not a list"}'), min_chars=10)
    assert f.apply(SRC, where="x") == SRC


def test_small_results_never_leave_for_the_model():
    llm = FakeLLM(keep("whatever"))
    f = ToolFilter(llm, min_chars=10_000)
    assert f.apply(SRC, where="x") == SRC
    assert llm.calls == 0  # no roundtrip, no latency, no question


def test_code_fences_are_tolerated():
    llm = FakeLLM('```json\n{"keep": ["ERROR: syntax error"]}\n```')
    f = ToolFilter(llm, min_chars=10)
    assert "ERROR: syntax error" in f.apply(SRC, where="x")


# ------------------------------------------------------- the config switch


def cfg(**kw):
    return Config(path="x", **kw)


def test_no_section_means_no_filter():
    assert build(cfg(), {}) is None


def test_build_wires_the_profile_and_the_dial():
    from buglight.config import LLMProfile

    # the model nick resolves against the global roster, not the project config
    roster = {"local": LLMProfile(nick="local", model="qwen3", base_url="http://x/v1")}
    c = cfg(tool_filter=ToolFilterConfig(llm="local", min_chars=7))
    f = build(c, roster)
    assert f.min_chars == 7
    assert f.llm.profile.model == "qwen3"
    f.close()


def test_build_names_the_known_profiles_on_a_typo():
    with pytest.raises(ValueError, match="tool_filter.llm"):
        build(cfg(tool_filter=ToolFilterConfig(llm="nope")), {})
