"""Report stage: render Markdown/JSON, write the audit/findings exports and hash the run."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Dict

from ..evidence import build_manifest
from ..report import build_report_documents, build_run_json
from ..util import utc_now, write_json

STAGE = "report"


def _duration_ms(created_at: Any, finished_at: str) -> float:
    try:
        start = datetime.fromisoformat(str(created_at).replace("Z", "+00:00"))
        end = datetime.fromisoformat(finished_at.replace("Z", "+00:00"))
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if end.tzinfo is None:
            end = end.replace(tzinfo=timezone.utc)
        return round(max(0.0, (end - start).total_seconds() * 1000.0), 1)
    except (TypeError, ValueError):
        return 0.0


def run(state: Dict[str, Any], ctx: Any) -> None:
    started = time.perf_counter()
    run_dir = ctx.run_dir
    finished_at = utc_now()
    duration_ms = _duration_ms(state.get("created_at"), finished_at)
    findings = state.get("findings") or []

    # All artifacts that will exist before manifest.json: audit.jsonl, audit.json,
    # findings.json, report.json, report.md, run.json + one evidence file per finding.
    predicted_artifacts = len(findings) + 6
    state.setdefault("stage_summaries", {})["report"] = {
        "findings": len(findings),
        "evidence_files": len(findings),
        "artifacts_hashed": predicted_artifacts,
    }
    state.setdefault("stage_timings_ms", {})["report"] = round((time.perf_counter() - started) * 1000.0, 2)
    if "report" not in state.setdefault("stages_done", []):
        state["stages_done"].append("report")
    if not state.get("finished_at"):
        state["finished_at"] = finished_at

    # Make sure the live audit JSONL is flushed and closed before it is hashed.
    ctx.audit.close()
    audit_entries = ctx.audit.snapshot()
    scope_metadata = ctx.scope.metadata()
    docs = build_report_documents(
        state, scope_metadata, audit_entries, ctx.planner_name, finished_at, duration_ms
    )

    write_json(
        run_dir / "audit.json",
        {
            "schema": "sentinel-rt/audit/v1",
            "run_id": state["run_id"],
            "event_count": len(audit_entries),
            "entries": audit_entries,
        },
    )
    write_json(
        run_dir / "findings.json",
        {
            "schema": "sentinel-rt/findings/v1",
            "run_id": state["run_id"],
            "count": len(docs["findings"]),
            "findings": docs["findings"],
        },
    )
    write_json(run_dir / "report.json", docs["report"])
    with open(run_dir / "report.md", "w", encoding="utf-8", newline="\n") as handle:
        handle.write(docs["markdown"])
    write_json(
        run_dir / "run.json",
        build_run_json(state, scope_metadata, ctx.planner_name, finished_at),
    )

    manifest = build_manifest(
        run_dir,
        state["run_id"],
        evidence_entries=docs["evidence_entries"],
        findings_count=len(docs["findings"]),
    )
    state["report"] = {
        "artifact_count": len(manifest["artifacts"]),
        "manifest_path": "manifest.json",
    }
