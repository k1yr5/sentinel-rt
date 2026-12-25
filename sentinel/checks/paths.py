"""Exposed admin/debug/sensitive path checks driven by a JSON wordlist."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any, Dict, List

from ..cvss import CVSSError
from ..findings import make_finding
from ..requester import RequestError, Response
from ..scope import OutOfScopeError
from .base import CheckContext, Plugin, endpoint_url, response_is_ok, response_text_lower

PLUGIN_ID = "exposed-paths"
_WORDLIST = Path(__file__).resolve().parent.parent / "data" / "paths.json"


def load_wordlist() -> List[Dict[str, Any]]:
    """Load the JSON wordlist; malformed files/entries degrade to an empty/skipped list."""
    try:
        data = json.loads(_WORDLIST.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError, RecursionError, MemoryError):
        return []
    if not isinstance(data, list):
        return []
    return [entry for entry in data if isinstance(entry, dict)]


def _soft_404(response: Response, baseline: Response) -> bool:
    """True when a 2xx/4xx response looks like the miss baseline, not a real hit."""
    if response.status != baseline.status:
        return False
    if response.body_sha256 == baseline.body_sha256:
        return True
    # Same status and nearly the same length is a catch-all/soft-404 pattern.
    if abs(len(response.body) - len(baseline.body)) <= 16:
        return True
    return False


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    wordlist = load_wordlist()
    for endpoint in ctx.web_endpoints:
        origin = endpoint["origin"]
        baseline_token = secrets.token_hex(6)
        baseline_path = f"/sentinel-rt-not-found-{baseline_token}"
        baseline_url = endpoint_url(origin, baseline_path)
        try:
            baseline = ctx.requester.request(
                "GET", baseline_url, purpose=f"check:{PLUGIN_ID}:baseline"
            )
        except (OutOfScopeError, RequestError):
            continue
        if baseline.error is not None or baseline.status is None:
            continue
        for entry in wordlist:
            path = entry.get("path")
            if not isinstance(path, str) or not path:
                continue
            title = entry.get("title") if isinstance(entry.get("title"), str) else f"Exposed path: {path}"
            vector = entry.get("vector")
            if not isinstance(vector, str):
                continue
            url = endpoint_url(origin, path)
            try:
                response = ctx.requester.request(
                    "GET", url, purpose=f"check:{PLUGIN_ID}:{path[:80]}"
                )
            except (OutOfScopeError, RequestError):
                # The requester already logged the refused probe path; skip it
                # and keep checking the rest of the wordlist.
                continue
            if not response_is_ok(response):
                continue
            indicator = entry.get("indicator")
            if indicator is not None and not isinstance(indicator, str):
                indicator = str(indicator)
            text_lower = response_text_lower(response)
            if indicator and indicator.lower() not in text_lower:
                continue
            if _soft_404(response, baseline):
                continue
            details = {
                "path": path,
                "status": response.status,
                "body_length": len(response.body),
                "body_sha256": response.body_sha256,
                "baseline_status": baseline.status,
                "baseline_length": len(baseline.body),
                "length_diff": len(response.body) - len(baseline.body),
                "indicator_matched": indicator,
            }
            description = entry.get("description") if isinstance(entry.get("description"), str) else title
            rationale = (
                entry.get("rationale")
                if isinstance(entry.get("rationale"), str)
                else "An unexpected path is publicly reachable and may expose sensitive files or functionality."
            )
            remediation = (
                entry.get("remediation")
                if isinstance(entry.get("remediation"), str)
                else "Block access to this path at the reverse proxy or application and review whether it is required in production."
            )
            try:
                finding = make_finding(
                    plugin=PLUGIN_ID,
                    title=title,
                    vector=vector,
                    description=(
                        f"{description} The endpoint answered HTTP {response.status} "
                        f"with {len(response.body)} bytes (miss baseline: HTTP {baseline.status}, "
                        f"{len(baseline.body)} bytes)."
                    ),
                    rationale=rationale,
                    target=url,
                    remediation=remediation,
                    details=details,
                    proof={
                        "type": "http",
                        "method": "GET",
                        "url": url,
                        "headers": {},
                        "confirm": {
                            "kind": "path_accessible",
                            "indicator": indicator,
                            "baseline_status": baseline.status,
                            "baseline_body_sha256": baseline.body_sha256,
                            "baseline_body_length": len(baseline.body),
                        },
                    },
                )
            except (CVSSError, TypeError, ValueError):
                continue
            findings.append(finding)
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="Exposed sensitive paths",
    description="Probes an admin/debug/secret wordlist and uses status, length and body differences to reject soft-404s.",
    run=run,
    requires_web=True,
)
