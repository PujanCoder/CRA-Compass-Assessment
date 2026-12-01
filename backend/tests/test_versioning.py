"""Version comparison and range evaluation tests (no naive string comparison)."""

from __future__ import annotations

import pytest

from app.services.cvss import base_score
from app.services.versioning import (
    IncomparableVersion,
    compare_versions,
    fixed_versions_from_ranges,
    is_version_affected,
    parse_constraints,
    satisfies_constraints,
    severity_from_cvss,
)


@pytest.mark.parametrize(
    "left,right,ecosystem,expected",
    [
        ("1.10.0", "1.9.9", "npm", 1),
        ("1.0.0", "1.0.0", "npm", 0),
        ("2.0.0-rc1", "2.0.0", "npm", -1),
        ("1.0.0-alpha", "1.0.0-beta", "npm", -1),
        ("3.2.13", "3.2.9", "pypi", 1),
        ("1.0.0.post1", "1.0.0", "pypi", 1),
        ("v1.2.3", "1.2.3", "generic", 0),
        ("2.14.1", "2.15.0", "maven", -1),
        ("0.9", "0.10", "cargo", -1),
    ],
)
def test_compare_versions(left, right, ecosystem, expected):
    assert compare_versions(left, right, ecosystem) == expected


def test_compare_incomparable_versions_raise():
    with pytest.raises(IncomparableVersion):
        compare_versions("not-a-version", "also-not", "generic")


def test_osv_range_evaluation():
    ranges = [
        {"type": "ECOSYSTEM", "events": [{"introduced": "1.2.0"}, {"fixed": "1.2.5"}, {"introduced": "2.0.0"}, {"fixed": "2.1.0"}]}
    ]
    assert is_version_affected("1.1.9", ranges, "npm") is False
    assert is_version_affected("1.2.0", ranges, "npm") is True
    assert is_version_affected("1.2.4", ranges, "npm") is True
    assert is_version_affected("1.2.5", ranges, "npm") is False
    assert is_version_affected("2.0.5", ranges, "npm") is True
    assert is_version_affected("2.1.0", ranges, "npm") is False
    assert is_version_affected(None, ranges, "npm") is False


def test_last_affected_event():
    ranges = [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.4.2"}]}]
    assert is_version_affected("1.0.0", ranges, "pypi") is True
    assert is_version_affected("1.4.2", ranges, "pypi") is True
    assert is_version_affected("1.4.3", ranges, "pypi") is False


def test_fixed_versions_extraction():
    ranges = [
        {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]},
        {"type": "ECOSYSTEM", "events": [{"introduced": "3.0.0"}, {"fixed": "3.1.1"}]},
    ]
    assert fixed_versions_from_ranges(ranges) == ["2.0.0", "3.1.1"]


def test_constraints():
    constraints = parse_constraints(">=1.2.0,<2.0.0")
    assert satisfies_constraints("1.5.0", constraints)
    assert not satisfies_constraints("2.0.0", constraints)


@pytest.mark.parametrize(
    "score,expected", [(10.0, "critical"), (9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "none"), (None, "unknown")]
)
def test_severity_from_cvss(score, expected):
    assert severity_from_cvss(score) == expected


def test_cvss_vector_calculation():
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == pytest.approx(9.8)
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N") == pytest.approx(4.3)
    assert base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N") == pytest.approx(0.0)
    assert base_score("garbage") is None
