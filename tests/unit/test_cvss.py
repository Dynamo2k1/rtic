"""CVSS 3.1 and 4.0 scoring against published examples and independent implementations."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rtic.domain import cvss

GOLDEN = json.loads((Path(__file__).parents[1] / "fixtures" / "cvss_scores.json").read_text())


@pytest.mark.parametrize("version", ["3.1", "4.0"])
def test_scores_match_independent_implementations(version: str) -> None:
    wrong = [(v, s, cvss.parse(v).score) for v, s in GOLDEN[version] if cvss.parse(v).score != s]
    assert len(GOLDEN[version]) == 400 and wrong == []


@pytest.mark.parametrize(
    ("vector", "score", "severity"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "informational"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "critical"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0, "informational"),
        # An exact half: binary floating point gives 5.9 here, the specified rounding gives 6.0.
        (
            "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:N/VI:L/VA:H/SC:N/SI:N/SA:L/IR:L/MAV:A/MSA:N",
            6.0,
            "medium",
        ),
    ],
)
def test_known_scores(vector: str, score: float, severity: str) -> None:
    c = cvss.parse(vector)
    assert (c.score, c.severity) == (score, severity)


def test_label_says_which_metrics_were_used() -> None:
    base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert [cvss.parse(base + x).label for x in ("", "/E:P", "/CR:L", "/E:P/MAV:L")] == [
        "CVSS-B",
        "CVSS-BT",
        "CVSS-BE",
        "CVSS-BTE",
    ]
    assert cvss.parse(base + "/E:X").label == "CVSS-B"  # X means not defined


def test_vector_is_normalized_to_the_specified_order() -> None:
    c = cvss.parse(" CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N/E:X ")
    assert c.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.mark.parametrize(
    ("vector", "says"),
    [
        ("", "CVSS:3.1"),
        ("AV:N/AC:L", "CVSS:3.1"),
        ("CVSS:2.0/AV:N", "CVSS:3.1"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H", "missing A"),
        ("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV is given twice"),
        ("CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:Q"),
        ("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:X"),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N", "SI:S"),
        ("CVSS:3.1/" + "AV:N/" * 500, "too long"),
    ],
)
def test_bad_vectors_say_what_is_wrong(vector: str, says: str) -> None:
    with pytest.raises(ValueError, match=says):
        cvss.parse(vector)


def test_metrics_describe_the_calculator() -> None:
    m = cvss.calculator()
    assert set(m) == {"4.0", "3.1"}
    assert [x["code"] for x in m["4.0"]][:3] == ["AV", "AC", "AT"] and len(m["4.0"]) == 11
    assert len(m["3.1"]) == 8 and m["3.1"][0]["values"][0] == ["N", "Network"]
