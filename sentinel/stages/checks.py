"""Checks stage: execute the plugin registry and assign finding IDs."""

from __future__ import annotations

from typing import Any, Dict, List

from ..checks import CheckContext, run_checks
from ..util import utc_now

STAGE = "checks"


def run(state: Dict[str, Any], ctx: Any) -> None:
    endpoints: List[Dict[str, Any]] = state["fingerprint"].get("endpoints", [])
    host_records: List[Dict[str, Any]] = state["recon"].get("hosts", [])
    check_ctx = CheckContext(
        scope=ctx.scope,
        requester=ctx.requester,
        state=state,
        creds=list(ctx.creds),
        creds_endpoint=ctx.creds_endpoint,
        web_endpoints=endpoints,
        host_records=host_records,
    )
    raw_findings, executed, skipped = run_checks(check_ctx)
    findings: List[Dict[str, Any]] = []
    for index, finding in enumerate(raw_findings, start=1):
        finding["id"] = f"F-{index:03d}"
        findings.append(finding)
    state["findings"] = findings
    state["checks"] = {
        "executed": executed,
        "skipped": skipped,
        "finding_count": len(findings),
        "plugins_registered": len(executed) + len(skipped),
        "completed_at": utc_now(),
    }
    state["stage_summaries"][STAGE] = {
        "plugins_executed": executed,
        "plugins_skipped": skipped,
        "findings": len(findings),
    }
