"""Failover across LLM profiles: the tour keeps going when one endpoint doesn't.

A pool is an ordered list of profiles — the failover chain. Each call walks
the members that are healthy; a member that fails gives the turn to the next
one instead of burying the intent in 'blocked'. What trips a member:

- a transport/parse failure the client's own retries could not save — a
  cool-off that escalates (1 min, 5 min, 30 min), so a flapping endpoint
  costs less than a dead one;
- a quota-exhausted refusal — not transient, the member is demoted for the
  rest of the process (fund it or fix it; retrying buys refusals);
- a context-length refusal — the member's window is too small for this
  conversation; it is skipped for the call only, no trip (a bigger member
  in the chain may still fit).

Safety: our chat() is atomic — an error raises before any part of the reply
is consumed, so a failed turn can always be replayed on the next member.
(Where a stream can fail mid-flight, the rule is 'abandon only before the
first emitted token'; here that boundary is the whole call.)

The breaker is per pool, shared by every thread that calls it — a dead
endpoint is dead for the whole tour, not per worker.
"""

from __future__ import annotations

import threading
import time

from .config import LLMProfile
from .llm import LLMError, Reply


def _default_client(p: LLMProfile):
    # late binding: the test seam monkeypatches buglight.llm.LLMClient
    from . import llm as llm_mod

    return llm_mod.LLMClient(p)


# Escalating cool-off after consecutive failures — a slow backoff against a
# flapping endpoint, a long one against a half-dead one.
COOL_OFF_S = (60.0, 300.0, 1800.0)

# A window too small for the conversation is a sizing fact, not a failure.
_CONTEXT_RE = ("context length", "context window", "maximum context", "too many tokens")


def _is_quota(err: Exception) -> bool:
    return "quota exhausted" in str(err).lower()


def _is_context(err: Exception) -> bool:
    low = str(err).lower()
    return any(m in low for m in _CONTEXT_RE)


class _Member:
    """One profile plus its breaker state."""

    def __init__(self, profile: LLMProfile, client):
        self.profile = profile
        self.client = client
        self.fails = 0
        self.until = 0.0  # monotonic time the cool-off ends
        self.demoted = False  # quota-exhausted: out for this process

    def healthy(self, now: float) -> bool:
        return not self.demoted and now >= self.until


class FailoverPool:
    """The failover chain behind one `chat()` interface. The engine never
    learns which member served a turn — the reply itself says (Reply.via),
    and the metering records it."""

    def __init__(
        self,
        profiles: list[LLMProfile],
        *,
        client_factory=None,
        clock=time.monotonic,
    ):
        if not profiles:
            raise ValueError("a pool needs at least one profile")
        factory = client_factory or _default_client
        self._members = [_Member(p, factory(p)) for p in profiles]
        self._clock = clock
        self._lock = threading.Lock()

    @property
    def profile(self) -> LLMProfile:
        """The head of the chain, for callers that want a nominal identity."""
        return self._members[0].profile

    def chat(self, messages, tools=None, **kw) -> Reply:
        now = self._clock()
        last_err: Exception | None = None
        attempted = 0
        for m in list(self._members):
            if not m.healthy(now):
                continue
            attempted += 1
            try:
                reply = m.client.chat(messages, tools=tools, **kw)
            except LLMError as exc:
                last_err = exc
                self._trip(m, exc)
                continue
            with self._lock:
                m.fails = 0
                m.until = 0.0
            return reply
        if attempted == 0 and last_err is None:
            raise LLMError(
                "pool: every member is cooling off or demoted — "
                + ", ".join(
                    f"{m.profile.nick} ({m.fails} fails)" for m in self._members
                )
            )
        raise LLMError(f"pool exhausted after {attempted} member(s): {last_err}")

    def _trip(self, member: _Member, exc: Exception) -> None:
        with self._lock:
            if _is_quota(exc):
                member.demoted = True
                return
            if _is_context(exc):
                return  # sizing, not health: no trip, skip for the call
            member.fails += 1
            step = min(member.fails - 1, len(COOL_OFF_S) - 1)
            member.until = self._clock() + COOL_OFF_S[step]

    def close(self) -> None:
        for m in self._members:
            try:
                m.client.close()
            except Exception:
                pass


def build_llm(
    spec: str,
    profiles: dict[str, LLMProfile],
    *,
    client_factory=None,
):
    """Build the model side from a spec: one nick, or a comma chain
    ('main,backup') where each entry is a failover member in order. A
    missing profile is a ValueError naming the nick — config errors must
    say which knob to turn."""
    nicks = [n.strip() for n in spec.split(",") if n.strip()]
    chain = []
    for nick in nicks:
        p = profiles.get(nick)
        if p is None:
            raise ValueError(f"no llm profile {nick!r}")
        chain.append(p)
    if not chain:
        raise ValueError("empty llm spec")
    if len(chain) == 1:
        return (client_factory or _default_client)(chain[0])
    return FailoverPool(chain, client_factory=client_factory)
