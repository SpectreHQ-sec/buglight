"""The optional tool-result filter: a local model that cuts noise out of
target-sourced tool output at birth.

Tool output is the workbench's biggest recurring cost, and much of it is
page chrome a security review never needs. When a [tool_filter] section
names a local model, every fresh http_request body passes through it
before the analyst sees it.

The contract is cut-only, never rewrite - and it is enforced mechanically,
not promised: the fragments the filter returns are verified verbatim
against the source and in source order, and one that does not match
discards the whole filter result. The filter may only ever fail towards
MORE content (an unreachable model, an unparseable answer, an invented
fragment -> the source travels unchanged). A local model is trusted in one
direction only: less, never different.

What is cut stays reachable: every filtered result carries the address of
the full record (traffic #N - traffic_get(id, offset)). traffic_get is
never filtered."""

from __future__ import annotations

import json
from dataclasses import dataclass

from .config import Config, LLMProfile
from .llm import LLMClient

FILTER_SYSTEM = """\
Cut noise out of one captured HTTP response body before it reaches the \
analyst. Keep every fragment that can matter to a security review: errors, \
identifiers, tokens, session and auth fields, versions, code paths, echoed \
input, data records, unusual values. Cut only what cannot matter: page \
chrome, navigation, footers, styling, script bundles, comments, legal \
boilerplate, repeated blocks.

Answer with JSON only: {"keep": ["fragment", ...]} - every fragment copied \
VERBATIM from the source and IN SOURCE ORDER. Fragments are checked against \
the source: one character off and the whole answer is discarded and the \
source travels unchanged. Never rewrite, never summarize, never invent. \
Nothing worth keeping? Return {"keep": []} - the whole body is then cut \
to a marker with the address of the full record."""

# Kept fragments are generated at local-model decode speed (~40 tok/s on a
# 14B at Q6) and the whole body is now prompt: a 36KB body is minutes of
# work, not seconds. 90s failed open on exactly the signal-rich bodies
# worth cutting. Fail open stays - the source travels, nothing is lost.
FILTER_TIMEOUT = 300.0


@dataclass
class ToolFilter:
    llm: LLMClient
    min_chars: int = 1500

    def close(self) -> None:
        self.llm.close()

    def apply(self, text: str, *, where: str) -> str:
        """The cut body - or the text unchanged. ``where`` is the address of
        the full record and lands in every cut marker."""
        if len(text) < self.min_chars:
            return text
        try:
            reply = self.llm.chat(
                [
                    {"role": "system", "content": FILTER_SYSTEM},
                    {"role": "user", "content": text},
                ],
                temperature=0.0,
                attempts=1,  # a timeout is a verdict: fail open now, not thrice
            )
            out = _assemble(text, _fragments(reply.content or ""), where)
        except Exception:
            return text  # the filter failing open is the only safe failure
        return out if out is not None else text


def _fragments(answer: str) -> list[str]:
    """The filter's JSON; code fences tolerated (local models like them)."""
    raw = answer.strip()
    if raw.startswith("```"):
        raw = raw.strip("`")
        if "\n" in raw:
            raw = raw.split("\n", 1)[1]
    data = json.loads(raw)
    keep = data["keep"]
    if not isinstance(keep, list) or not all(isinstance(x, str) for x in keep):
        raise ValueError("keep is not a list of strings")
    return keep


def _assemble(text: str, frags: list[str], where: str) -> str | None:
    """Fragments verified verbatim and in order -> the cut text, with the
    address at every gap. None = anything unverifiable: the caller returns
    the source. An empty keep is the honest maximal cut - the model judged
    the body all noise - and lands as one full-width marker with the
    address: what is cut stays reachable."""
    if not frags:
        return f"\n…[cut {len(text)} chars - {where}]…\n"
    spans: list[tuple[int, int]] = []
    pos = 0
    for frag in frags:
        if not frag:
            return None
        start = text.find(frag, pos)
        if start < 0:  # not verbatim, or not in order: not a cut
            return None
        spans.append((start, start + len(frag)))
        pos = start + len(frag)
    kept = sum(b - a for a, b in spans)
    if kept >= len(text):
        return None  # nothing was won; the source is no worse
    parts: list[str] = []
    cursor = 0
    for a, b in spans:
        if a > cursor:
            parts.append(f"\n…[cut {a - cursor} chars - {where}]…\n")
        parts.append(text[a:b])
        cursor = b
    if cursor < len(text):
        parts.append(f"\n…[cut {len(text) - cursor} chars - {where}]…\n")
    return "".join(parts)


def build(cfg: Config, roster: dict[str, LLMProfile]) -> ToolFilter | None:
    """The feature IS the config key: no [tool_filter] section, no filter. The
    model it names is resolved against the global roster (``Workspace.llm``)."""
    spec = cfg.tool_filter
    if spec is None:
        return None
    profile = roster.get(spec.llm)
    if profile is None:
        known = ", ".join(sorted(roster)) or "none configured"
        raise ValueError(f"tool_filter.llm {spec.llm!r} not in config (known: {known})")
    return ToolFilter(
        LLMClient(profile, timeout=FILTER_TIMEOUT), min_chars=spec.min_chars
    )
