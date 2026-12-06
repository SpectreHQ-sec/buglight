"""LLM failover: the tour keeps going when one endpoint doesn't. Every test
here is a rule of the chain - a member that lies dead must not cost the
intent its claim, and a flapping member must not eat the tour."""

import pytest

from buglight.config import LLMProfile
from buglight.llm import LLMError, Reply
from buglight.llmpool import COOL_OFF_S, FailoverPool, build_llm


def profile(nick):
    return LLMProfile(nick=nick, provider="openai", model=f"m-{nick}", api_key="k")


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class FakeClient:
    """Scripted member: each call pops a step - 'ok' or the error text."""

    def __init__(self, nick, script):
        self.nick = nick
        self.script = list(script)
        self.calls = 0
        self.closed = False

    def chat(self, messages, tools=None, **kw):
        self.calls += 1
        step = self.script.pop(0) if self.script else "ok"
        if step == "ok":
            return Reply(content=f"from {self.nick}", via=f"{self.nick}/m-{self.nick}")
        raise LLMError(step)

    def close(self):
        self.closed = True


def make_pool(scripts: dict, clock=None):
    clock = clock or FakeClock()
    clients = {n: FakeClient(n, s) for n, s in scripts.items()}
    pool = FailoverPool(
        [profile(n) for n in scripts],
        client_factory=lambda p: clients[p.nick],
        clock=clock,
    )
    return pool, clients, clock


def test_failover_moves_to_next_member():
    pool, clients, _ = make_pool(
        {
            "main": ["connection refused", "connection refused", "connection refused"],
            "backup": ["ok"],
        }
    )
    out = pool.chat([{"role": "user", "content": "hi"}])
    assert out.content == "from backup" and out.via == "backup/m-backup"
    assert clients["backup"].calls == 1


def test_breaker_cools_off_and_recovers():
    pool, clients, clock = make_pool({"main": ["boom", "ok"], "backup": ["ok"]})
    pool.chat([])  # main trips (60s cool-off), backup serves
    pool.chat([])  # main still cooling: backup serves again
    assert clients["main"].calls == 1 and clients["backup"].calls == 2
    clock.advance(COOL_OFF_S[0] + 1)  # cool-off over: main is worth trying again
    out = pool.chat([])
    assert out.content == "from main" and clients["main"].calls == 2


def test_cool_off_escalates_with_consecutive_failures():
    pool, clients, clock = make_pool({"main": ["boom", "boom", "ok"], "backup": ["ok"]})
    pool.chat([])  # fail 1 → until 60
    clock.advance(COOL_OFF_S[0] + 1)
    pool.chat([])  # fail 2 → until 300 from now
    clock.advance(COOL_OFF_S[0] + 1)  # 61s later main must STILL be cooling
    pool.chat([])
    assert clients["main"].calls == 2  # skipped: the cool-off grew
    clock.advance(COOL_OFF_S[1] + 1)
    out = pool.chat([])
    assert out.content == "from main"


def test_quota_demotion_is_permanent():
    pool, clients, clock = make_pool(
        {"main": ["t: quota exhausted - fund the account"], "backup": ["ok"]}
    )
    pool.chat([])
    clock.advance(10**6)  # long after any cool-off
    out = pool.chat([])
    assert out.content == "from backup" and clients["main"].calls == 1


def test_context_error_skips_the_member_without_a_trip():
    pool, clients, clock = make_pool(
        {"main": ["400: maximum context length exceeded", "ok"], "backup": ["ok"]}
    )
    out1 = pool.chat([])
    assert out1.content == "from backup"
    out2 = pool.chat([])  # no cool-off: main is retried immediately
    assert out2.content == "from main" and clients["main"].calls == 2


def test_pool_exhausted_names_the_last_error():
    pool, _, _ = make_pool({"main": ["down", "down", "down"], "backup": ["also down"]})
    with pytest.raises(LLMError, match="pool exhausted"):
        pool.chat([])


def test_every_member_dead_says_so():
    pool, _, clock = make_pool({"main": ["down", "down", "down"], "backup": ["down"]})
    with pytest.raises(LLMError):
        pool.chat([])
    clock.advance(0)  # nothing healthy right now
    with pytest.raises(LLMError, match="cooling off|demoted|pool"):
        pool.chat([])


def test_close_closes_every_member():
    pool, clients, _ = make_pool({"main": ["ok"], "backup": ["ok"]})
    pool.close()
    assert all(c.closed for c in clients.values())


def test_build_llm_chain_and_single():
    profiles = {"a": profile("a"), "b": profile("b")}
    one = build_llm("a", profiles, client_factory=lambda p: FakeClient(p.nick, ["ok"]))
    assert isinstance(one, FakeClient) and one.nick == "a"
    chain = build_llm(
        "a, b", profiles, client_factory=lambda p: FakeClient(p.nick, ["ok"])
    )
    assert isinstance(chain, FailoverPool)
    assert chain.chat([]).content == "from a"  # head of the chain serves
    with pytest.raises(ValueError, match="no llm profile 'zz'"):
        build_llm("zz", profiles)
