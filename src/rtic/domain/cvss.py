"""CVSS 3.1 and 4.0: strict vector parsing, scores and severity ratings.

CVSS is owned by FIRST (https://www.first.org/cvss/); a published score needs its vector next to it.
The 4.0 part follows FIRST's cvss-v4-calculator, including its table of MacroVector scores:
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors (BSD-2-Clause, see NOTICE).

Scores of different CVSS versions are not comparable, so nothing here converts or averages them.
4.0 scores use exact fractions: binary floating point rounds some exact halves down.
"""

from __future__ import annotations

import itertools
import math
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

MAX_VECTOR = 400
_L = {"H": "High", "L": "Low", "N": "None"}
_AV = {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}

# Base metrics: code -> (name, values). The first value is the most severe one.
_BASE: dict[str, dict[str, tuple[str, dict[str, str]]]] = {
    "4.0": {
        "AV": ("Attack vector", _AV),
        "AC": ("Attack complexity", {"L": "Low", "H": "High"}),
        "AT": ("Attack requirements", {"N": "None", "P": "Present"}),
        "PR": ("Privileges required", {"N": "None", "L": "Low", "H": "High"}),
        "UI": ("User interaction", {"N": "None", "P": "Passive", "A": "Active"}),
        "VC": ("Confidentiality, vulnerable system", _L),
        "VI": ("Integrity, vulnerable system", _L),
        "VA": ("Availability, vulnerable system", _L),
        "SC": ("Confidentiality, subsequent systems", _L),
        "SI": ("Integrity, subsequent systems", _L),
        "SA": ("Availability, subsequent systems", _L),
    },
    "3.1": {
        "AV": ("Attack vector", _AV),
        "AC": ("Attack complexity", {"L": "Low", "H": "High"}),
        "PR": ("Privileges required", {"N": "None", "L": "Low", "H": "High"}),
        "UI": ("User interaction", {"N": "None", "R": "Required"}),
        "S": ("Scope", {"C": "Changed", "U": "Unchanged"}),
        "C": ("Confidentiality", _L),
        "I": ("Integrity", _L),
        "A": ("Availability", _L),
    },
}
# Optional metrics in the specified order; X (not defined) is always allowed and means "left out".
_THREAT = {"4.0": {"E": "APU"}, "3.1": {"E": "HFPU", "RL": "UWTO", "RC": "CRU"}}
_ENVIRONMENT = {
    "4.0": {
        **{"CR": "HML", "IR": "HML", "AR": "HML", "MAV": "NALP", "MAC": "LH", "MAT": "NP"},
        **{"MPR": "NLH", "MUI": "NPA", "MVC": "HLN", "MVI": "HLN", "MVA": "HLN"},
        **{"MSC": "HLN", "MSI": "SHLN", "MSA": "SHLN"},
    },
    "3.1": {
        **{"CR": "HML", "IR": "HML", "AR": "HML", "MAV": "NALP", "MAC": "LH", "MPR": "NLH"},
        **{"MUI": "NR", "MS": "CU", "MC": "HLN", "MI": "HLN", "MA": "HLN"},
    },
}
_SUPPLEMENTAL = {
    "4.0": {
        **{"S": ("N", "P"), "AU": ("N", "Y"), "R": ("A", "U", "I"), "V": ("D", "C")},
        **{"RE": ("L", "M", "H"), "U": ("Clear", "Green", "Amber", "Red")},
    },
    "3.1": {},
}


@dataclass(frozen=True)
class Cvss:
    version: str
    vector: str  # normalized: specified order, X left out
    score: float
    severity: str  # the qualitative rating; the CVSS rating "None" is 'informational' here
    label: str  # CVSS-B, -BT, -BE or -BTE: which metric groups the score includes

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "vector": self.vector,
            "score": self.score,
            "severity": self.severity,
            "label": self.label,
        }


def calculator() -> dict[str, list[dict[str, Any]]]:
    """The base metrics with their names, for a form."""
    return {
        version: [
            {"code": code, "name": name, "values": [[k, v] for k, v in values.items()]}
            for code, (name, values) in metrics.items()
        ]
        for version, metrics in _BASE.items()
    }


def parse(text: str) -> Cvss:
    """Parse and score a vector. Raises ValueError with a message that names the problem."""
    text = text.strip()
    if len(text) > MAX_VECTOR:
        raise ValueError("CVSS vector is too long")
    prefix, _, rest = text.partition("/")
    version = prefix.removeprefix("CVSS:")
    if version not in _BASE or prefix != f"CVSS:{version}":
        raise ValueError("a CVSS vector starts with CVSS:3.1/ or CVSS:4.0/")
    optional: dict[str, Any] = {
        **_THREAT[version],
        **_ENVIRONMENT[version],
        **_SUPPLEMENTAL[version],
    }
    got: dict[str, str] = {}
    for part in rest.split("/"):
        code, _, value = part.partition(":")
        base = _BASE[version].get(code)
        allowed = base[1] if base else optional.get(code)
        if allowed is None:
            raise ValueError(f"unknown CVSS {version} metric {part[:20]!r}")
        if value not in tuple(allowed) and (base or value != "X"):
            raise ValueError(f"{code}:{value[:10]} is not a CVSS {version} value")
        if code in got:
            raise ValueError(f"{code} is given twice")
        got[code] = value
    missing = [code for code in _BASE[version] if code not in got]
    if missing:
        raise ValueError(f"CVSS {version} vector is missing {', '.join(missing)}")
    m = {k: got[k] for k in (*_BASE[version], *optional) if got.get(k, "X") != "X"}
    threat = any(k in m for k in _THREAT[version])
    environment = any(k in m for k in _ENVIRONMENT[version])
    score = _score4(m) if version == "4.0" else _score31(m, threat, environment)
    return Cvss(
        version=version,
        vector="/".join([prefix, *(f"{k}:{v}" for k, v in m.items())]),
        score=score,
        severity=_rating(score),
        label="CVSS-B" + "T" * threat + "E" * environment,
    )


def _rating(score: float) -> str:
    for limit, name in ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low")):
        if score >= limit:
            return name
    return "informational"


# ------------------------------------------------------------------ 3.1

_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQ = {"H": 1.5, "M": 1.0, "L": 0.5}
_W31 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "E": {"H": 1.0, "F": 0.97, "P": 0.94, "U": 0.91},
    "RL": {"U": 1.0, "W": 0.97, "T": 0.96, "O": 0.95},
    "RC": {"C": 1.0, "R": 0.96, "U": 0.92},
}
_PR31 = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x: float) -> float:
    """Appendix A of the 3.1 specification: up to one decimal, safe against float noise."""
    n = round(x * 100_000)
    return n / 100_000 if n % 10_000 == 0 else (n // 10_000 + 1) / 10


def _score31(m: dict[str, str], threat: bool, environment: bool) -> float:
    def v(code: str) -> str:
        return m.get("M" + code, m[code]) if environment else m[code]

    def req(code: str) -> float:
        return _REQ[m.get(code + "R", "M")] if environment else 1.0

    changed = v("S") == "C"
    iss = 1 - math.prod(1 - req(k) * _CIA[v(k)] for k in "CIA")
    if environment:
        iss = min(iss, 0.915)
    if not changed:
        impact = 6.42 * iss
    elif environment:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss * 0.9731 - 0.02) ** 13
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    if impact <= 0:
        return 0.0
    exploitability = (
        8.22 * _W31["AV"][v("AV")] * _W31["AC"][v("AC")] * _PR31[v("S")][v("PR")]
    ) * _W31["UI"][v("UI")]
    base = _roundup(min((1.08 if changed else 1.0) * (impact + exploitability), 10))
    if not threat:
        return base
    return _roundup(base * math.prod(_W31[k][m[k]] for k in ("E", "RL", "RC") if k in m))


# ------------------------------------------------------------------ 4.0

# Score times ten of each MacroVector (equivalence classes EQ1 to EQ6).
_TABLE = """
    000000:100 000001:99 000010:98 000011:95 000020:95 000021:92 000100:100 000101:96 000110:93
    000111:87 000120:91 000121:81 000200:93 000201:90 000210:89 000211:80 000220:81 000221:68
    001000:98 001001:95 001010:95 001011:92 001020:90 001021:84 001100:93 001101:92 001110:89
    001111:81 001120:81 001121:65 001200:88 001201:80 001210:78 001211:70 001220:69 001221:48
    002001:92 002011:82 002021:72 002101:79 002111:69 002121:50 002201:69 002211:55 002221:27
    010000:99 010001:97 010010:95 010011:92 010020:92 010021:85 010100:95 010101:91 010110:90
    010111:83 010120:84 010121:71 010200:92 010201:81 010210:82 010211:71 010220:72 010221:53
    011000:95 011001:93 011010:92 011011:85 011020:85 011021:73 011100:92 011101:82 011110:80
    011111:72 011120:70 011121:59 011200:84 011201:70 011210:71 011211:52 011220:50 011221:30
    012001:86 012011:75 012021:52 012101:71 012111:52 012121:29 012201:63 012211:29 012221:17
    100000:98 100001:95 100010:94 100011:87 100020:91 100021:81 100100:94 100101:89 100110:86
    100111:74 100120:77 100121:64 100200:87 100201:75 100210:74 100211:63 100220:63 100221:49
    101000:94 101001:89 101010:88 101011:77 101020:76 101021:67 101100:86 101101:76 101110:74
    101111:58 101120:59 101121:50 101200:72 101201:57 101210:57 101211:52 101220:52 101221:25
    102001:83 102011:70 102021:54 102101:65 102111:58 102121:26 102201:53 102211:21 102221:13
    110000:95 110001:90 110010:88 110011:76 110020:76 110021:70 110100:90 110101:77 110110:75
    110111:62 110120:61 110121:53 110200:77 110201:66 110210:68 110211:59 110220:52 110221:30
    111000:89 111001:78 111010:76 111011:67 111020:62 111021:58 111100:74 111101:59 111110:57
    111111:57 111120:47 111121:23 111200:61 111201:52 111210:57 111211:29 111220:24 111221:16
    112001:71 112011:59 112021:30 112101:58 112111:26 112121:15 112201:23 112211:13 112221:6
    200000:93 200001:87 200010:86 200011:72 200020:75 200021:58 200100:86 200101:74 200110:74
    200111:61 200120:56 200121:34 200200:70 200201:54 200210:52 200211:40 200220:40 200221:22
    201000:85 201001:75 201010:74 201011:55 201020:62 201021:51 201100:72 201101:57 201110:55
    201111:41 201120:46 201121:19 201200:53 201201:36 201210:34 201211:19 201220:19 201221:8
    202001:64 202011:51 202021:20 202101:47 202111:21 202121:11 202201:24 202211:9 202221:4
    210000:88 210001:75 210010:73 210011:53 210020:60 210021:50 210100:73 210101:55 210110:59
    210111:40 210120:41 210121:20 210200:54 210201:43 210210:45 210211:22 210220:20 210221:11
    211000:75 211001:55 211010:58 211011:45 211020:40 211021:21 211100:61 211101:51 211110:48
    211111:18 211120:20 211121:9 211200:46 211201:18 211210:17 211211:7 211220:8 211221:2
    212001:53 212011:24 212021:14 212101:24 212111:12 212121:5 212201:10 212211:3 212221:1
"""
_MACRO = {x[:6]: int(x[7:]) for x in _TABLE.split()}
# Severity distance of each value from the most severe one, in tenths.
_ORDER = {
    **{"AV": "NALP", "PR": "NLH", "UI": "NPA", "AC": "LH", "AT": "NP"},
    **{"VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "SHLN", "SI": "SHLN", "SA": "SHLN"},
    **{"CR": "HML", "IR": "HML", "AR": "HML"},
}
_EQ1, _EQ2 = ("AV", "PR", "UI"), ("AC", "AT")
_EQ36, _EQ4 = ("VC", "VI", "VA", "CR", "IR", "AR"), ("SC", "SI", "SA")
# The most severe vectors of each class, values in the order of the tuples above.
_MAX1 = {0: ("NNN",), 1: ("ANN", "NLN", "NNP"), 2: ("PNN", "ALP")}
_MAX2 = {0: ("LN",), 1: ("HN", "LP")}
_MAX36 = {
    (0, 0): ("HHHHHH",),
    (0, 1): ("HHLMMH", "HHHMMM"),
    (1, 0): ("LHHHHH", "HLHHHH"),
    (1, 1): ("LHLHMH", "LHHHMM", "HLHMHM", "HLLMHH", "LLHHHM"),
    (2, 1): ("LLLHHH",),
}
_MAX4 = {0: ("HSS",), 1: ("HHH",), 2: ("LLL",)}
_DEPTH1, _DEPTH2, _DEPTH4 = {0: 1, 1: 4, 2: 5}, {0: 1, 1: 2}, {0: 6, 1: 5, 2: 4}
_DEPTH36 = {(0, 0): 7, (0, 1): 6, (1, 0): 8, (1, 1): 8, (2, 1): 10}


def _distances(v: dict[str, str], groups: Any) -> list[int]:
    """Per group, the distance to the first most severe vector that is not below this one."""
    out: list[int] = []
    for combo in itertools.product(*(maxima for _, maxima in groups)):
        steps = [
            [_ORDER[k].index(v[k]) - _ORDER[k].index(top[i]) for i, k in enumerate(keys)]
            for (keys, _), top in zip(groups, combo, strict=True)
        ]
        out = [sum(s) for s in steps]
        if all(x >= 0 for s in steps for x in s):
            break
    return out


def _score4(m: dict[str, str]) -> float:
    default = {"E": "A", "CR": "H", "IR": "H", "AR": "H"}
    v = {k: m.get("M" + k) or m.get(k) or default[k] for k in (*_ORDER, "E")}
    if all(v[k] == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    easy = [v["AV"] == "N", v["PR"] == "N", v["UI"] == "N"]
    eq1 = 0 if all(easy) else 1 if any(easy) and v["AV"] != "P" else 2
    eq2 = 0 if v["AC"] == "L" and v["AT"] == "N" else 1
    vulnerable, subsequent = (v["VC"], v["VI"], v["VA"]), (v["SC"], v["SI"], v["SA"])
    eq3 = 0 if vulnerable[:2] == ("H", "H") else 1 if "H" in vulnerable else 2
    eq4 = 0 if "S" in subsequent else 1 if "H" in subsequent else 2
    eq5 = "APU".index(v["E"])
    needs = (v["CR"], v["IR"], v["AR"])
    eq6 = 0 if ("H", "H") in zip(needs, vulnerable, strict=True) else 1

    def macro(a: int, b: int, c: int, d: int, e: int, f: int) -> int | None:
        return _MACRO.get(f"{a}{b}{c}{d}{e}{f}")

    value = macro(eq1, eq2, eq3, eq4, eq5, eq6)
    assert value is not None
    if eq3 == eq6 == 0:
        both = (macro(eq1, eq2, 0, eq4, eq5, 1), macro(eq1, eq2, 1, eq4, eq5, 0))
        lower36 = max((x for x in both if x is not None), default=None)
    elif eq3 == 1 and eq6 == 0:
        lower36 = macro(eq1, eq2, 1, eq4, eq5, 1)
    else:
        lower36 = macro(eq1, eq2, eq3 + 1, eq4, eq5, eq6)
    d1, d2, d36, d4 = _distances(
        v,
        ((_EQ1, _MAX1[eq1]), (_EQ2, _MAX2[eq2]), (_EQ36, _MAX36[eq3, eq6]), (_EQ4, _MAX4[eq4])),
    )
    parts = [
        (value - lower) * Fraction(distance, depth)
        for lower, distance, depth in (
            (macro(eq1 + 1, eq2, eq3, eq4, eq5, eq6), d1, _DEPTH1[eq1]),
            (macro(eq1, eq2 + 1, eq3, eq4, eq5, eq6), d2, _DEPTH2[eq2]),
            (lower36, d36, _DEPTH36[eq3, eq6]),
            (macro(eq1, eq2, eq3, eq4 + 1, eq5, eq6), d4, _DEPTH4[eq4]),
            (macro(eq1, eq2, eq3, eq4, eq5 + 1, eq6), 0, 1),
        )
        if lower is not None
    ]
    exact = value - (sum(parts, Fraction(0)) / len(parts) if parts else 0)
    return min(100, max(0, math.floor(exact + Fraction(1, 2)))) / 10
