"""The LLM adapter: one shape for every OpenAI-compatible endpoint.

Profiles live in the project config (``[llm.<nick>]``) with their secrets;
nothing here knows about providers beyond "chat completions with tools".
That covers OpenAI, the opendesign gateway, DeepSeek, GLM, Ollama, vLLM and
the rest of the compatible herd - the engine speaks to this class only.

Usage is counted on every call (prompt + completion tokens) because budgets
are enforced against it, not estimated.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field

import httpx

from .config import LLMProfile


class LLMError(RuntimeError):
    """The endpoint refused, misbehaved, or returned something unparseable."""


# A 429 that means "your balance is gone" is not transient: retrying it
# three times buys nothing but three more refusals and time. It fails
# fast with a message the planner can act on.
_QUOTA_RE = re.compile(
    r"insufficient[_ ]quota|quota[_ ]exceeded|billing_hard_limit"
    r"|exceeded\s+your\s+current\s+quota",
    re.IGNORECASE,
)


def _cached(usage_raw: dict) -> int:
    """Cache hits out of the usage, across provider dialects: OpenAI keeps
    them in prompt_tokens_details.cached_tokens, DeepSeek in
    prompt_cache_hit_tokens, Anthropic-shape gateways in
    cache_read_input_tokens. Whichever a provider speaks, the hit count is
    the number we want - the cache's value is invisible without it."""
    details = usage_raw.get("prompt_tokens_details") or {}
    for key in ("cached_tokens", "prompt_cache_hit_tokens", "cache_read_input_tokens"):
        val = usage_raw.get(key) or details.get(key)
        if val:
            return int(val)
    return 0


# what a cached input token costs against a full-price one: the budget
# meter weighs by it, so a tour is not cut short over tokens the provider
# served at a fraction of the price
CACHE_INPUT_RATE = 0.1


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    # tokens served from the provider's prefix cache - billed at a
    # fraction of input price but counted in prompt_tokens all the same
    cached_tokens: int = 0

    @property
    def total(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @property
    def billed(self) -> float:
        """What the usage costs, in full-price input-equivalent tokens: the
        meter counts what a call costs, not what it mentions. Cached input
        rides the provider's prefix cache at CACHE_INPUT_RATE - a raw total
        blows a tour budget on tokens nobody paid full price for."""
        hits = self.cached_tokens
        return (
            self.prompt_tokens - hits + hits * CACHE_INPUT_RATE + self.completion_tokens
        )

    def add(self, other: Usage) -> None:
        self.prompt_tokens += other.prompt_tokens
        self.completion_tokens += other.completion_tokens
        self.cached_tokens += other.cached_tokens


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass
class Reply:
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    finish_reason: str = ""
    via: str = ""  # which profile/model served this reply (metering)


class LLMClient:
    def __init__(
        self,
        profile: LLMProfile,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep=None,
        timeout: float = 300.0,
    ):
        if not profile.base_url:
            raise LLMError(
                f"llm profile {profile.nick!r} needs base_url "
                "in the global ~/.config/buglight/config.toml (api_key only "
                "where the server checks it)"
            )
        self.profile = profile
        self._sleep = sleep or time.sleep
        self._client = httpx.Client(transport=transport, timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def chat(
        self,
        messages: list[dict],
        tools: list[dict] | None = None,
        *,
        tool_choice: str = "auto",
        temperature: float = 0.2,
        max_tokens: int | None = None,
        attempts: int = 3,
    ) -> Reply:
        """One turn. ``messages`` is the OpenAI chat shape; ``tools`` is the
        JSON-schema tool list. Retries transport errors, unparseable bodies
        and 429/5xx (honoring Retry-After) - a transient wire problem must
        not cost the intent its claim. A quota-exhausted 429 is not
        transient and fails fast. ``attempts`` caps the tries: a caller that
        fails open (the filter) buys nothing by waiting thrice."""
        payload = {
            "model": self.profile.model,
            "messages": messages,
            "temperature": temperature,
        }
        if max_tokens:
            payload["max_tokens"] = max_tokens
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice
        headers = (
            {"Authorization": f"Bearer {self.profile.api_key}"}
            if self.profile.api_key
            else {}
        )

        last_err: Exception | None = None
        for attempt in range(attempts):
            try:
                resp = self._client.post(
                    f"{self.profile.base_url.rstrip('/')}/chat/completions",
                    headers=headers,
                    json=payload,
                )
            except httpx.TransportError as exc:
                last_err = LLMError(f"transport: {exc}")
                self._sleep(min(2.0**attempt, 60.0))
                continue
            if resp.status_code == 429 and _QUOTA_RE.search(resp.text):
                raise LLMError(
                    f"{self.profile.nick}: quota exhausted - fund the account "
                    f"or switch profile: {resp.text[:200]}"
                )
            if resp.status_code == 429 or resp.status_code >= 500:
                wait = _retry_after(resp) or (2.0**attempt)
                self._sleep(min(wait, 60.0))
                last_err = LLMError(f"{resp.status_code}: {resp.text[:200]}")
                continue
            if resp.status_code != 200:
                raise LLMError(
                    f"{self.profile.nick}: {resp.status_code}: {resp.text[:500]}"
                )
            try:
                reply = _parse(resp)
            except LLMError as exc:
                # a 200 whose body does not parse is a wire glitch, not an
                # answer: ask again before giving up on the turn
                last_err = exc
                self._sleep(min(2.0**attempt, 60.0))
                continue
            reply.via = f"{self.profile.nick}/{self.profile.model}"
            return reply

        raise LLMError(f"{self.profile.nick}: giving up: {last_err}")


def _parse(resp: httpx.Response) -> Reply:
    try:
        data = resp.json()
        choice = data["choices"][0]
        msg = choice["message"]
    except (ValueError, KeyError, IndexError) as exc:
        raise LLMError(f"unparseable response: {resp.text[:500]}") from exc

    calls: list[ToolCall] = []
    for raw in msg.get("tool_calls") or []:
        fn = raw.get("function", {})
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except json.JSONDecodeError:
            args = {"_raw": fn.get("arguments")}
        calls.append(
            ToolCall(id=raw.get("id", ""), name=fn.get("name", ""), arguments=args)
        )

    usage_raw = data.get("usage") or {}
    usage = Usage(
        prompt_tokens=int(usage_raw.get("prompt_tokens", 0)),
        completion_tokens=int(usage_raw.get("completion_tokens", 0)),
        cached_tokens=_cached(usage_raw),
    )
    return Reply(
        content=msg.get("content"),
        tool_calls=calls,
        usage=usage,
        finish_reason=choice.get("finish_reason", ""),
    )


def _retry_after(resp: httpx.Response) -> float | None:
    raw = resp.headers.get("retry-after")
    if not raw:
        return None
    try:
        return max(0.0, float(raw))
    except ValueError:
        return None
