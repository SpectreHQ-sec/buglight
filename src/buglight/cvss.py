"""CVSS 3.1: a vector in, a score out, and both validated.

The columns existed from the first migration and nothing ever wrote to them. The
agents were asked for a CVSS in their output — ``api-hunter``'s example ends with
"CVSS proponowany: 7.5" — and there was no field to put it in, so the number died
in the transcript. A finding without a score cannot be triaged in order against
another finding, which is the only job CVSS has.

Two things are deliberately strict:

**The score is computed, never taken from the caller.** A vector and a score that
disagree is worse than no score: the reader trusts the number and the number is
wrong. The formula below is the CVSS 3.1 base metric equation, which is the part
that does not depend on the environment.

**An incomplete vector is refused.** A vector without all eight base metrics has
no score, and guessing the missing ones would be inventing the finding's severity.

What this module does not do: temporal and environmental metrics. They describe
the deployment, not the bug, and a workbench scoring a bug before knowing where it
runs would be pretending to knowledge it does not have.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

# Base metrics and their allowed values. `X` (not defined) appears in full CVSS vectors
# but not in a base score, so it is not accepted here.
BASE_METRICS: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),  # attack vector
    "AC": ("L", "H"),  # attack complexity
    "PR": ("N", "L", "H"),  # privileges required
    "UI": ("N", "R"),  # user interaction
    "S": ("U", "C"),  # scope
    "C": ("H", "L", "N"),  # confidentiality
    "I": ("H", "L", "N"),  # integrity
    "A": ("H", "L", "N"),  # availability
}

# The order a canonical vector is written in. A vector missing a metric is rejected, so
# this doubles as the completeness check.
ORDER = tuple(BASE_METRICS)

# Weights, from the CVSS 3.1 specification (section 7.4).
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_VECTOR = re.compile(r"^CVSS:3\.[01]/")


class CvssError(ValueError):
    """The vector is malformed, incomplete, or has no base score."""


@dataclass(frozen=True)
class Score:
    vector: str
    score: float
    severity: str

    def __str__(self) -> str:
        return f"{self.score:.1f} ({self.severity})"


def parse(vector: str) -> dict[str, str]:
    """Split a CVSS 3.0/3.1 vector into its base metrics.

    The prefix is optional. A bare ``AV:N/AC:L/...`` is accepted because that is what
    the ``--cvss`` flag documents and what an agent types; requiring the prefix made
    the help text contradict the parser. There is no ambiguity in practice: CVSS 2
    vectors carry ``AU:``, which is not a 3.x metric and is rejected by name below.
    """
    text = vector.strip()
    if not text:
        raise CvssError("empty vector")

    if _VECTOR.match(text):
        text = text[text.index("/") + 1 :]

    metrics: dict[str, str] = {}
    for part in text.split("/"):
        if not part:
            continue
        name, _, value = part.partition(":")
        name = name.upper()
        if name not in BASE_METRICS:
            # Temporal and environmental metrics are valid CVSS but do not change a base
            # score; ignoring them silently would hide a typo in a base metric.
            raise CvssError(
                f"unknown metric {name!r}; base metrics are {', '.join(ORDER)}"
            )
        if value not in BASE_METRICS[name]:
            raise CvssError(
                f"{name}:{value} is not valid (one of: {', '.join(BASE_METRICS[name])})"
            )
        metrics[name] = value

    missing = [name for name in ORDER if name not in metrics]
    if missing:
        raise CvssError(
            f"incomplete vector, missing {', '.join(missing)}; "
            f"a base score needs all of {', '.join(ORDER)}"
        )
    return metrics


def score(metrics: dict[str, str]) -> float:
    """The CVSS 3.1 base score, rounded up to one decimal as the spec requires."""
    changed = metrics["S"] == "C"

    iss = 1 - (
        (1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * (1 - _CIA[metrics["A"]])
    )
    # Two different impact formulas: a scope change multiplies the ISS differently, and
    # the difference is why S:C scores are not comparable with S:U ones.
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss

    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[metrics["PR"]]
    exploitability = (
        8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * pr * _UI[metrics["UI"]]
    )

    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))


def _roundup(value: float) -> float:
    """Round up to one decimal, the way the specification defines it.

    `math.ceil` on the tenths is not enough: 4.02 must become 4.1, and float error means
    ``ceil(4.02 * 10) / 10`` can land on 4.0. The tiny epsilon is the spec's own trick.
    """
    int_value = int(round(value * 100000))
    if int_value % 10000 == 0:
        return int_value / 100000.0
    return (math.floor(int_value / 10000) + 1) / 10.0


def band(value: float) -> str:
    """The qualitative rating. CVSS 3.1 defines the boundaries, not the workbench."""
    if value == 0.0:
        return "info"
    if value < 4.0:
        return "low"
    if value < 7.0:
        return "medium"
    if value < 9.0:
        return "high"
    return "critical"


def evaluate(vector: str) -> Score:
    """The one entry point callers need: vector in, score and band out."""
    metrics = parse(vector)
    value = score(metrics)
    return Score(vector=canonical(metrics), score=value, severity=band(value))


def canonical(metrics: dict[str, str]) -> str:
    """The metrics in the specification's order, with the 3.1 prefix."""
    return "CVSS:3.1/" + "/".join(f"{name}:{metrics[name]}" for name in ORDER)
