"""Finding construction with CVSS computation."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .cvss import score_vector
from .util import utc_now


def make_finding(
    *,
    plugin: str,
    title: str,
    vector: str,
    description: str,
    rationale: str,
    target: str,
    remediation: str,
    proof: Dict[str, Any],
    details: Optional[Dict[str, Any]] = None,
    references: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Create a finding dict. IDs are assigned by the checks stage."""
    cvss = score_vector(vector)
    return {
        "id": "",
        "plugin": plugin,
        "title": title,
        "severity": cvss.severity,
        "cvss": {
            "vector": cvss.vector,
            "base_score": cvss.base_score,
            "severity": cvss.severity,
        },
        "description": description,
        "rationale": rationale,
        "target": target,
        "remediation": remediation,
        "details": details or {},
        "references": references or [],
        "proof": proof,
        "evidence": None,
        "discovered_at": utc_now(),
    }


def finding_log_row(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Compact summary of a finding for CLI output."""
    evidence = finding.get("evidence") or {}
    return {
        "id": finding.get("id"),
        "title": finding.get("title"),
        "plugin": finding.get("plugin"),
        "severity": finding.get("severity"),
        "cvss_score": finding.get("cvss", {}).get("base_score"),
        "cvss_vector": finding.get("cvss", {}).get("vector"),
        "target": finding.get("target"),
        "evidence_path": evidence.get("path"),
        "reproduced": evidence.get("reproduced"),
    }
