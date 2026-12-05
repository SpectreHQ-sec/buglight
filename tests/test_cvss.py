"""CVSS: the score has to be computed, and a vector that cannot be scored refused.

The bug this prevents is quiet: a finding with `severity: high` and no score is sorted
by whatever the triager guesses, and a finding whose vector and score disagree is worse
than unscored because the reader trusts the number. Both are checked here, and the
reference values are the examples in the CVSS 3.1 specification rather than anything
this repository invented.
"""

from __future__ import annotations

import pytest

from buglight import cvss


class TestReferenceScores:
    """Vectors and scores taken from the specification's own examples."""

    @pytest.mark.parametrize(
        ("vector", "expected"),
        [
            # network, no privileges, no interaction, full impact
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            # reflected XSS: scope changed, low confidentiality and integrity
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            # authenticated user reads and writes everything (BOLA)
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", 8.1),
            # unauthenticated read of sensitive data
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
            # local, low privileges, full impact
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            # high complexity and no impact is zero, not a small number
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
            # physical access
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6),
        ],
    )
    def test_spec_examples(self, vector: str, expected: float) -> None:
        assert cvss.evaluate(vector).score == expected

    def test_roundup_is_ceiling_not_nearest(self) -> None:
        """4.02 must become 4.1: the spec says round up; nearest-round is wrong."""
        assert cvss._roundup(4.02) == 4.1
        assert cvss._roundup(4.0) == 4.0
        assert cvss._roundup(0.0) == 0.0


class TestBands:
    @pytest.mark.parametrize(
        ("value", "band"),
        [
            (0.0, "info"),
            (0.1, "low"),
            (3.9, "low"),
            (4.0, "medium"),
            (6.9, "medium"),
            (7.0, "high"),
            (8.9, "high"),
            (9.0, "critical"),
            (10.0, "critical"),
        ],
    )
    def test_boundaries(self, value: float, band: str) -> None:
        assert cvss.band(value) == band


class TestRefusals:
    def test_bare_vector_is_accepted(self) -> None:
        """The flag's help text promises a bare vector; the parser must match it."""
        assert cvss.evaluate("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").score == 9.8

    def test_cvss2_metric_is_named(self) -> None:
        """CVSS 2 uses `AU:`, not a 3.x metric — named, not silently skipped."""
        with pytest.raises(cvss.CvssError, match="unknown metric 'AU'"):
            cvss.evaluate("AV:N/AC:L/AU:N/C:P/I:P/A:P")

    def test_incomplete_vector_is_refused(self) -> None:
        """Guessing the missing metrics would be inventing the severity."""
        with pytest.raises(cvss.CvssError, match="missing"):
            cvss.evaluate("CVSS:3.1/AV:N/AC:L")

    def test_invalid_value_is_named(self) -> None:
        with pytest.raises(cvss.CvssError, match="PR:X"):
            cvss.evaluate("CVSS:3.1/AV:N/AC:L/PR:X/UI:N/S:U/C:H/I:H/A:H")

    def test_unknown_metric_is_named(self) -> None:
        """Temporal metrics score elsewhere; ignoring one would hide a typo."""
        with pytest.raises(cvss.CvssError, match="unknown metric"):
            cvss.evaluate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F")

    def test_empty_is_refused(self) -> None:
        with pytest.raises(cvss.CvssError, match="empty"):
            cvss.evaluate("   ")


class TestCanonical:
    def test_output_is_in_specification_order(self) -> None:
        scored = cvss.evaluate("CVSS:3.1/PR:L/AV:N/AC:L/UI:N/S:U/C:H/I:H/A:N")
        assert scored.vector == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"

    def test_3_0_prefix_is_accepted_and_normalised(self) -> None:
        v = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert cvss.evaluate(v).score == 9.8


# The finding paths must derive severity from the score, never take both on trust;
# that lives at the MCP/CLI layer and gets its own tests when it lands (see
# docs/DESIGN.md §6 — finding_report computes score+severity from the vector).
