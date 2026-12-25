"""Markdown and JSON report rendering from completed run state."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from . import __version__
from .evidence import MANIFEST_NAME, MANIFEST_SCHEMA
from .util import strip_secret_keys

REPORT_SCHEMA = "sentinel-rt/report/v1"
SEVERITY_ORDER = ("critical", "high", "medium", "low", "none")
SEVERITY_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "none": "None",
}


def _escape_md(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _fmt_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ", ".join(_fmt_value(item) for item in value) if value else "none"
    if isinstance(value, dict):
        if not value:
            return "{}"
        return "; ".join(f"{key}={_fmt_value(item)}" for key, item in value.items())
    return str(value)


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort by CVSS base score descending, then finding ID ascending."""
    return sorted(
        findings,
        key=lambda finding: (-float(finding.get("cvss", {}).get("base_score", 0.0)), str(finding.get("id", ""))),
    )


def severity_counts(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {key: 0 for key in SEVERITY_ORDER}
    for finding in findings:
        severity = str(finding.get("severity", "None")).lower()
        if severity not in counts:
            counts[severity] = 0
        counts[severity] += 1
    return counts


def _risk_rating(counts: Dict[str, int]) -> str:
    for key in ("critical", "high", "medium", "low"):
        if counts.get(key):
            return SEVERITY_LABEL[key]
    return "None"


def _proof_request(proof: Dict[str, Any]) -> str:
    proof_type = proof.get("type")
    if proof_type == "http":
        return f"{proof.get('method', 'GET')} {proof.get('url', '')}"
    if proof_type == "tcp":
        return f"TCP connect {proof.get('host')}:{proof.get('port')}"
    if proof_type == "tls":
        return f"TLS handshake + certificate probe {proof.get('host')}:{proof.get('port')}"
    return "n/a"


def _audit_operation(entry: Dict[str, Any]) -> str:
    kind = entry.get("kind")
    if kind == "http":
        return f"{entry.get('method', '?')} {entry.get('url', '')}"
    if kind == "tcp":
        return f"TCP connect {entry.get('host')}:{entry.get('port')}"
    if kind == "tls":
        return f"TLS probe {entry.get('host')}:{entry.get('port')}"
    if kind == "dns":
        return f"DNS resolve {entry.get('host')}:{entry.get('port')}"
    if kind == "reverse_dns":
        return f"reverse DNS {entry.get('ip')}"
    return str(kind)


def build_report_documents(
    state: Dict[str, Any],
    scope_metadata: Dict[str, Any],
    audit_entries: List[Dict[str, Any]],
    planner_name: str,
    finished_at: str,
    duration_ms: float,
) -> Dict[str, Any]:
    """Return the sanitized, sorted findings and the report.json / report.md documents."""
    findings_sorted = sort_findings(strip_secret_keys(state.get("findings") or []))
    counts = severity_counts(findings_sorted)
    total = len(findings_sorted)
    reproduced = sum(1 for finding in findings_sorted if (finding.get("evidence") or {}).get("reproduced"))
    evidence_failures = total - reproduced
    denied_entries = [entry for entry in audit_entries if entry.get("decision") == "denied"]
    recon_summary = (state.get("recon") or {}).get("summary") or {}
    fingerprint_summary = (state.get("fingerprint") or {}).get("summary") or {}
    checks_state = state.get("checks") or {}
    max_cvss = max((float(f["cvss"]["base_score"]) for f in findings_sorted), default=0.0)
    run_id = state.get("run_id", "")

    stages: Dict[str, Any] = {}
    for stage in state.get("stages_done", []):
        stages[stage] = {
            "summary": state.get("stage_summaries", {}).get(stage, {}),
            "timing_ms": state.get("stage_timings_ms", {}).get(stage),
        }

    report: Dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "tool": {"name": "sentinel-rt", "version": __version__},
        "run": {
            "id": run_id,
            "created_at": state.get("created_at"),
            "finished_at": finished_at,
            "duration_ms": duration_ms,
            "planner": planner_name,
            "scope_file": state.get("scope_file"),
        },
        "summary": {
            "findings_total": total,
            "by_severity": counts,
            "max_cvss": max_cvss,
            "risk_rating": _risk_rating(counts),
            "reproduced": reproduced,
            "evidence_failures": evidence_failures,
            "hosts_expanded": recon_summary.get("hosts_expanded", 0),
            "hosts_resolved": recon_summary.get("hosts_resolved", 0),
            "open_ports": recon_summary.get("open_ports", 0),
            "web_endpoints": fingerprint_summary.get("web_endpoints", 0),
            "plugins_executed": checks_state.get("executed", []),
            "plugins_skipped": checks_state.get("skipped", []),
            "requests_total": len(audit_entries),
            "requests_denied": len(denied_entries),
        },
        "scope": scope_metadata,
        "stages": stages,
        "planner_decisions": list(state.get("planner_decisions") or []),
        "refused_attempts": [
            {
                "seq": entry.get("seq"),
                "timestamp": entry.get("timestamp"),
                "kind": entry.get("kind"),
                "operation": _audit_operation(entry),
                "reason": entry.get("error") or "refused by scope policy",
            }
            for entry in denied_entries
        ],
        "findings": findings_sorted,
        "audit_log": audit_entries,
        "manifest": {
            "path": MANIFEST_NAME,
            "schema": MANIFEST_SCHEMA,
            "algorithm": "sha256",
            "generate_command": "sentinel verify <runId>",
        },
        "methodology": [
            "Safe, non-destructive checks only: no exploitation, payload fuzzing or password brute force.",
            "Default credential API probing executes only when credentials are supplied with --creds.",
            "Open-port findings prove TCP reachability; they do not prove service authentication state.",
            "TLS findings use a protocol-level proof (fresh handshake and certificate metadata) instead of an HTTP request.",
            "CVSS scores are computed from each finding's CVSS v3.1 base vector.",
        ],
    }

    markdown = _render_markdown(report, scope_metadata, audit_entries)
    return {
        "report": report,
        "markdown": markdown,
        "findings": findings_sorted,
        "summary": report["summary"],
        "evidence_entries": [
            {
                "id": finding["id"],
                "path": finding["evidence"]["path"],
                "sha256": finding["evidence"]["sha256"],
                "reproduced": finding["evidence"]["reproduced"],
                "plugin": finding["plugin"],
                "title": finding["title"],
            }
            for finding in findings_sorted
            if finding.get("evidence")
        ],
    }


def _render_markdown(
    report: Dict[str, Any], scope_metadata: Dict[str, Any], audit_entries: List[Dict[str, Any]]
) -> str:
    run = report["run"]
    summary = report["summary"]
    findings = report["findings"]
    lines: List[str] = []
    add = lines.append

    add("# sentinel-rt Security Assessment Report")
    add("")
    add(f"**Run:** `{run['id']}`  ")
    add(f"**Generated:** {run['finished_at']}  ")
    add(f"**Planner:** `{run['planner']}`  ")
    add(f"**Tool:** sentinel-rt {report['tool']['version']}  ")
    add(f"**Authorization:** {_escape_md(scope_metadata.get('authorized_by') or 'n/a')}")
    add("")
    add(
        "> Every finding below was re-requested by the `prove` stage. Evidence JSON files and "
        "this report are covered by the SHA-256 manifest; verify with `sentinel verify "
        f"{run['id']}`."
    )
    add("")

    add("## Executive summary")
    add("")
    add("| Severity | Findings |")
    add("|---|---:|")
    for key in ("critical", "high", "medium", "low", "none"):
        add(f"| {SEVERITY_LABEL[key]} | {summary['by_severity'].get(key, 0)} |")
    add(f"| **Total** | **{summary['findings_total']}** |")
    add("")
    add(
        f"- **Risk rating:** {summary['risk_rating']} (highest CVSS base score: {summary['max_cvss']:.1f})"
    )
    add(
        f"- **Evidence:** {summary['reproduced']}/{summary['findings_total']} findings reproduced on "
        "a fresh request"
    )
    add(
        f"- **Attack surface:** {summary['hosts_resolved']} resolved host(s), {summary['open_ports']} open "
        f"port(s), {summary['web_endpoints']} web endpoint(s)"
    )
    add(
        f"- **Audit:** {summary['requests_total']} network events recorded, {summary['requests_denied']} "
        "refused by the scope engine"
    )
    if summary["evidence_failures"]:
        add(
            f"- **Attention:** {summary['evidence_failures']} finding(s) did not reproduce during proof capture."
        )
    add("")

    add("## Scope & authorization")
    add("")
    add(f"- **Authorized by:** {_escape_md(scope_metadata.get('authorized_by') or 'n/a')}")
    engagement = scope_metadata.get("engagement")
    if isinstance(engagement, dict):
        engagement_text = ", ".join(f"{key}: {_fmt_value(value)}" for key, value in engagement.items())
    else:
        engagement_text = str(engagement or "n/a")
    add(f"- **Engagement:** {_escape_md(engagement_text)}")
    add(f"- **Scope file:** `{_escape_md(run.get('scope_file') or 'in-memory quick scan')}`")
    add("- **Allowed targets:** " + ", ".join(f"`{_escape_md(t)}`" for t in scope_metadata.get("targets", [])))
    excludes = scope_metadata.get("exclude") or []
    add("- **Exclusions:** " + (", ".join(f"`{_escape_md(x)}`" for x in excludes) if excludes else "none"))
    add(
        f"- **Runtime limits:** ports `{scope_metadata.get('ports')}`, rate limit "
        f"{scope_metadata.get('rate_limit')} req/s, max threads {scope_metadata.get('max_threads')}, "
        f"timeout {scope_metadata.get('timeout')}s, max response bytes {scope_metadata.get('max_bytes')}"
    )
    add(
        "- **Enforcement:** every DNS, TCP, HTTP and TLS operation passed through the scoped Requester. "
        "Hosts, resolved IPs and ports must be covered by an allow rule; exclusions always win; "
        "loopback is never implicitly allowed."
    )
    add("")

    add("## Findings")
    add("")
    if not findings:
        add("No findings were produced in this run.")
        add("")
    else:
        for key in ("critical", "high", "medium", "low", "none"):
            bucket = [finding for finding in findings if str(finding.get("severity", "")).lower() == key]
            if not bucket:
                continue
            add(f"### {SEVERITY_LABEL[key]} ({len(bucket)})")
            add("")
            for finding in bucket:
                cvss = finding["cvss"]
                evidence = finding.get("evidence") or {}
                add(
                    f"#### {finding['id']} · {cvss['base_score']:.1f} {cvss['severity']} · {_escape_md(finding['title'])}"
                )
                add("")
                add(f"- **Plugin:** `{finding['plugin']}`")
                add(f"- **Target:** `{_escape_md(finding['target'])}`")
                add(f"- **CVSS v3.1:** `{cvss['base_score']:.1f}` ({cvss['severity']}) — `{cvss['vector']}`")
                add(f"- **Proof request:** `{_escape_md(_proof_request(finding.get('proof') or {}))}`")
                add(f"- **Reproduced:** {'yes' if evidence.get('reproduced') else 'no'}")
                if evidence:
                    add(
                        f"- **Evidence:** [`{evidence['path']}`]({evidence['path']}) — SHA-256 "
                        f"`{evidence['sha256']}`"
                    )
                else:
                    add("- **Evidence:** missing")
                add(f"- **Description:** {_escape_md(finding['description'])}")
                add(f"- **Why it matters:** {_escape_md(finding['rationale'])}")
                add(f"- **Remediation:** {_escape_md(finding['remediation'])}")
                add("")

    add("## Planner decisions")
    add("")
    decisions = report.get("planner_decisions") or []
    if not decisions:
        add("No planner decisions were recorded.")
    else:
        add("| Step | Source | Stage | Focus target | Reason | Error / fallback |")
        add("|---:|---|---|---|---|---|")
        for item in decisions:
            add(
                f"| {item.get('step', '')} | `{_escape_md(item.get('source', ''))}` | "
                f"`{_escape_md(item.get('stage', ''))}` | "
                f"{('`' + _escape_md(item.get('target')) + '`') if item.get('target') else '—'} | "
                f"{_escape_md(item.get('reason', ''))} | {_escape_md(item.get('error') or '—')} |"
            )
    add("")

    add("## Stage summary")
    add("")
    add("| Stage | Time (ms) | Result |")
    add("|---|---:|---|")
    for stage_name, stage_info in (report.get("stages") or {}).items():
        stage_summary = stage_info.get("summary") or {}
        rendered = "; ".join(f"{key}={_fmt_value(value)}" for key, value in stage_summary.items())
        timing = stage_info.get("timing_ms")
        add(f"| `{stage_name}` | {f'{timing:.1f}' if isinstance(timing, (int, float)) else '—'} | {_escape_md(rendered)} |")
    add("")

    add("## Scope enforcement & refused actions")
    add("")
    refused = report.get("refused_attempts") or []
    if not refused:
        add("No out-of-scope requests were attempted during this run.")
    else:
        add("| Seq | Timestamp | Kind | Operation | Logged reason |")
        add("|---:|---|---|---|---|")
        for item in refused:
            add(
                f"| {item.get('seq', '')} | {_escape_md(item.get('timestamp', ''))} | "
                f"`{_escape_md(item.get('kind', ''))}` | {_escape_md(item.get('operation', ''))} | "
                f"{_escape_md(item.get('reason', ''))} |"
            )
    add("")

    add("## Audit log")
    add("")
    add(f"<details><summary>All {len(audit_entries)} network events (scope decision, status, bytes, timing)</summary>")
    add("")
    add("| # | Timestamp | Kind | Decision | Operation | Status | Bytes | ms | Purpose | Error |")
    add("|---:|---|---|---|---|---|---:|---:|---|---|")
    for entry in audit_entries:
        status = entry.get("status")
        lines_ms = entry.get("elapsed_ms")
        add(
            f"| {entry.get('seq', '')} | {_escape_md(entry.get('timestamp', ''))} | "
            f"`{_escape_md(entry.get('kind', ''))}` | {_escape_md(entry.get('decision', ''))} | "
            f"{_escape_md(_audit_operation(entry))} | {_escape_md('—' if status is None else status)} | "
            f"{entry.get('bytes', 0) if entry.get('bytes') is not None else 0} | "
            f"{f'{lines_ms:.1f}' if isinstance(lines_ms, (int, float)) else '—'} | "
            f"{_escape_md(entry.get('purpose', ''))} | {_escape_md(entry.get('error') or '—')} |"
        )
    add("")
    add("</details>")
    add("")

    add("## Evidence manifest")
    add("")
    add(
        f"`{MANIFEST_NAME}` is a `{MANIFEST_SCHEMA}` document hashing every file in this run directory "
        f"except itself. Verify with `sentinel verify {run['id']}` (or pass the directory path)."
    )
    add("")
    if findings:
        add("| Finding | Evidence file | SHA-256 | Reproduced |")
        add("|---|---|---|---|")
        for finding in findings:
            evidence = finding.get("evidence") or {}
            add(
                f"| {finding['id']} | [`{evidence.get('path', '')}`]({evidence.get('path', '')}) | "
                f"`{evidence.get('sha256', '')}` | {'yes' if evidence.get('reproduced') else 'no'} |"
            )
        add("")

    add("## Methodology & limitations")
    add("")
    for item in report.get("methodology") or []:
        add(f"- {item}")
    add("")
    add("---")
    add(f"Generated by sentinel-rt {report['tool']['version']} — autonomous pentest agent with receipts.")
    add("")
    return "\n".join(lines)


def build_run_json(
    state: Dict[str, Any], scope_metadata: Dict[str, Any], planner_name: str, finished_at: str
) -> Dict[str, Any]:
    return {
        "schema": "sentinel-rt/run/v1",
        "run_id": state.get("run_id"),
        "tool": {"name": "sentinel-rt", "version": __version__},
        "status": "completed",
        "created_at": state.get("created_at"),
        "finished_at": finished_at,
        "planner": planner_name,
        "scope_file": state.get("scope_file"),
        "scope": scope_metadata,
        "stages_done": list(state.get("stages_done") or []),
        "stage_summaries": state.get("stage_summaries") or {},
        "stage_timings_ms": state.get("stage_timings_ms") or {},
        "planner_decisions": list(state.get("planner_decisions") or []),
        "checks": state.get("checks") or {},
        "finding_ids": [finding.get("id") for finding in state.get("findings") or []],
        "manifest": MANIFEST_NAME,
    }
