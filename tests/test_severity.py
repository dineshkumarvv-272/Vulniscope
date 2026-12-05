"""Unit tests for Centralized Severity Classification."""

import pytest

from utils.severity import (
    Finding,
    Severity,
    classify_cvss_score,
    count_by_severity,
    sort_findings,
)


def test_classify_cvss_score_boundaries():
    assert classify_cvss_score(9.8)[0] == Severity.CRITICAL
    assert classify_cvss_score(7.5)[0] == Severity.HIGH
    assert classify_cvss_score(5.0)[0] == Severity.MEDIUM
    assert classify_cvss_score(3.1)[0] == Severity.LOW
    assert classify_cvss_score(0.0)[0] == Severity.INFORMATIONAL
    assert classify_cvss_score(None)[0] == Severity.LOW

    with pytest.raises(ValueError):
        classify_cvss_score(11.0)


def test_count_and_sort_findings():
    f_low = Finding("M", "Low", Severity.LOW, "r", "d", "e", "i", "rem")
    f_crit = Finding("M", "Crit", Severity.CRITICAL, "r", "d", "e", "i", "rem")
    f_info = Finding("M", "Info", Severity.INFORMATIONAL, "r", "d", "e", "i", "rem")

    ordered = sort_findings([f_low, f_info, f_crit])
    assert [f.severity for f in ordered] == [
        Severity.CRITICAL,
        Severity.LOW,
        Severity.INFORMATIONAL,
    ]

    counts = count_by_severity(ordered)
    assert counts["Critical"] == 1
    assert counts["High"] == 0
    assert counts["Medium"] == 0
    assert counts["Low"] == 1
    assert counts["Informational"] == 1
