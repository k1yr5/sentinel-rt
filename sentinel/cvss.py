"""CVSS v3.1 base score calculation from vector strings.

Only base metrics are accepted. The arithmetic follows the CVSS v3.1
specification (including the official Roundup function and the Scope-Changed
Impact formula).
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict


class CVSSError(ValueError):
    """Raised when a CVSS v3.1 base vector is malformed."""


_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_ALLOWED = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U", "C"},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}


@dataclass(frozen=True)
class CVSSResult:
    vector: str
    base_score: float
    severity: str

    def to_dict(self) -> Dict[str, object]:
        return {"vector": self.vector, "base_score": self.base_score, "severity": self.severity}


def severity_from_score(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def parse_vector(vector: str) -> Dict[str, str]:
    if not isinstance(vector, str) or not vector.strip():
        raise CVSSError("CVSS vector must be a non-empty string")
    text = vector.strip()
    prefix = "CVSS:3.1/"
    if not text.startswith(prefix):
        raise CVSSError(f"CVSS vector must start with '{prefix}': {vector!r}")
    metrics: Dict[str, str] = {}
    for part in text[len(prefix) :].split("/"):
        if not part or ":" not in part:
            raise CVSSError(f"malformed CVSS metric {part!r} in {vector!r}")
        key, value = part.split(":", 1)
        if key not in _ALLOWED and key != "PR":
            raise CVSSError(f"unknown or non-base CVSS metric {key!r} in {vector!r}")
        if key in metrics:
            raise CVSSError(f"duplicate CVSS metric {key!r} in {vector!r}")
        if key == "PR":
            if value not in {"N", "L", "H"}:
                raise CVSSError(f"invalid value {value!r} for CVSS metric {key!r}")
        elif value not in _ALLOWED[key]:
            raise CVSSError(f"invalid value {value!r} for CVSS metric {key!r}")
        metrics[key] = value
    missing = [key for key in _METRIC_ORDER if key not in metrics]
    if missing:
        raise CVSSError(f"CVSS vector is missing base metrics: {', '.join(missing)}")
    return metrics


def canonical_vector(metrics: Dict[str, str]) -> str:
    return "CVSS:3.1/" + "/".join(f"{key}:{metrics[key]}" for key in _METRIC_ORDER)


def roundup(value: float) -> float:
    """CVSS v3.1 Appendix A Roundup: smallest one-decimal number >= value."""
    integer = round(value * 100000)
    if integer % 10000 == 0:
        return integer / 100000.0
    return (math.floor(integer / 10000) + 1) / 10.0


def score_vector(vector: str) -> CVSSResult:
    metrics = parse_vector(vector)
    scope_changed = metrics["S"] == "C"

    confidentiality = _ALLOWED["C"][metrics["C"]]
    integrity = _ALLOWED["I"][metrics["I"]]
    availability = _ALLOWED["A"][metrics["A"]]
    iss = 1.0 - (
        (1.0 - confidentiality) * (1.0 - integrity) * (1.0 - availability)
    )
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    else:
        impact = 6.42 * iss

    exploitability = (
        8.22
        * _ALLOWED["AV"][metrics["AV"]]
        * _ALLOWED["AC"][metrics["AC"]]
        * _PR["C" if scope_changed else "U"][metrics["PR"]]
        * _ALLOWED["UI"][metrics["UI"]]
    )

    if impact <= 0.0:
        base = 0.0
    elif scope_changed:
        base = roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base = roundup(min(impact + exploitability, 10.0))

    base = float(f"{base:.1f}")
    return CVSSResult(vector=canonical_vector(metrics), base_score=base, severity=severity_from_score(base))


def is_valid_vector(vector: str) -> bool:
    try:
        score_vector(vector)
        return True
    except CVSSError:
        return False
