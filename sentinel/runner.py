"""Assessment runner: orchestrates planners, stages, audit log and run artifacts."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit import AuditLog
from .checks import PLUGINS
from .findings import finding_log_row
from .planners import (
    Decision,
    PlannerError,
    RulePlanner,
    action_options,
    make_planner,
)
from .report import sort_findings
from .requester import Requester
from .scope import Scope, ScopeError, validate_url_path
from .stages import STAGE_FUNCS
from .stages import report_stage
from .util import utc_now

PLANNED_STAGES = ["recon", "fingerprint", "checks", "prove", "report"]
ADAPTIVE_BRANCHES = [
    {
        "after": "recon",
        "condition": "zero open ports found",
        "action": "skip fingerprint, checks and prove; go directly to report",
    },
    {
        "after": "recon",
        "condition": "at least one open port",
        "action": "run fingerprint, then checks",
    },
    {
        "after": "checks",
        "condition": "zero findings",
        "action": "skip prove; go directly to report",
    },
    {
        "after": "checks",
        "condition": "one or more findings",
        "action": "run prove so every finding gets fresh evidence before report",
    },
]


@dataclass
class RunContext:
    scope: Scope
    requester: Requester
    audit: AuditLog
    run_dir: Path
    run_id: str
    creds: List[Tuple[str, str]]
    creds_endpoint: str
    planner_name: str
    scope_display: Optional[str]
    out_dir: Path
    started_perf: float = field(default_factory=time.perf_counter)


class Runner:
    """Run one scoped assessment and write this run into ``out_dir``."""

    def __init__(
        self,
        scope: Scope,
        out_dir: str | Path = "runs",
        planner: Optional[Any] = None,
        planner_name: Optional[str] = None,
        scope_display: Optional[str] = None,
        creds: Optional[List[Tuple[str, str]]] = None,
        creds_endpoint: str = "/api/login",
    ) -> None:
        self.scope = scope
        self.out_dir = Path(out_dir)
        self.planner = planner or RulePlanner()
        self.planner_name = planner_name or getattr(self.planner, "name", "rule")
        self.scope_display = scope_display if scope_display is not None else scope.source_path
        self.creds = list(creds or [])
        raw_endpoint = creds_endpoint if isinstance(creds_endpoint, str) else "/api/login"
        endpoint = raw_endpoint.strip() or "/api/login"
        if "://" in endpoint:
            raise ScopeError("--creds-endpoint must be a path such as /api/login, not a full URL")
        if not endpoint.startswith("/"):
            endpoint = "/" + endpoint
        try:
            validate_url_path(endpoint, "--creds-endpoint")
        except ScopeError as exc:
            raise ScopeError(str(exc)) from exc
        self.creds_endpoint = endpoint

    # ------------------------------------------------------------------ dry run
    def dry_run(self) -> Dict[str, Any]:
        """Plan without sockets or file writes. DNS is never called here."""
        self.scope.validate_for_run()
        endpoints = self.scope.endpoints()
        steps = [
            {"step": 1, "stage": "recon", "reason": "Resolve targets in scope, TCP connect scan configured ports, grab banners and reverse DNS."},
            {"step": 2, "stage": "fingerprint", "reason": "If ports are open: HTTP GET metadata, title, technology and TLS certificate/protocol inspection."},
            {"step": 3, "stage": "checks", "reason": f"Run the {len(PLUGINS)}-plugin registry plus dangerous-port mapping on discovered services."},
            {"step": 4, "stage": "prove", "reason": "If findings exist: re-request each finding and capture request line, headers, body hash and timestamp."},
            {"step": 5, "stage": "report", "reason": "Render Markdown + JSON, audit log, evidence manifest and SHA-256 hashes."},
        ]
        note = "Dry run: no sockets were opened, no DNS lookups were made and no files were written."
        if self.planner_name == "llm":
            note += (
                " The LLM planner will be consulted live at each decision point; in this dry run it is not "
                "contacted and the plan above is the rule fallback ordering."
            )
        return {
            "dry_run": True,
            "planner": self.planner_name,
            "scope_file": self.scope_display,
            "scope": self.scope.metadata(),
            "endpoints_planned": len(endpoints),
            "endpoint_preview": [endpoint.to_dict() for endpoint in endpoints[:20]],
            "planned_stages": list(PLANNED_STAGES),
            "steps": steps,
            "adaptive_branches": ADAPTIVE_BRANCHES,
            "note": note,
        }

    # ------------------------------------------------------------------ run id
    @staticmethod
    def _new_run_dir(out_dir: Path) -> Tuple[str, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        for _ in range(8):
            run_id = time.strftime("%Y%m%d-%H%M%S", time.gmtime()) + "-" + secrets.token_hex(3)
            run_dir = out_dir / run_id
            try:
                run_dir.mkdir(parents=False, exist_ok=False)
                return run_id, run_dir
            except FileExistsError:
                continue
        raise PlannerError("could not allocate a unique run directory")

    # ------------------------------------------------------------------ execute
    def run(self, dry_run: bool = False) -> Dict[str, Any]:
        if dry_run:
            # Dry run is strictly offline: validate before doing anything, never create out_dir.
            self.scope.validate_for_run()
            return self.dry_run()
        # Prepare the output container (no run directory is created yet); validation
        # below still happens before a run directory exists or any socket is opened.
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.scope.validate_for_run()

        run_id, run_dir = self._new_run_dir(self.out_dir)
        evidence_dir = run_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        audit = AuditLog(run_dir / "audit.jsonl")
        requester = Requester(self.scope, audit)
        started_perf = time.perf_counter()
        ctx = RunContext(
            scope=self.scope,
            requester=requester,
            audit=audit,
            run_dir=run_dir,
            run_id=run_id,
            creds=self.creds,
            creds_endpoint=self.creds_endpoint,
            planner_name=self.planner_name,
            scope_display=self.scope_display,
            out_dir=self.out_dir,
            started_perf=started_perf,
        )
        state: Dict[str, Any] = {
            "run_id": run_id,
            "created_at": utc_now(),
            "scope_file": self.scope_display,
            "planner_name": self.planner_name,
            "stages_done": [],
            "stage_summaries": {},
            "stage_timings_ms": {},
            "planner_decisions": [],
            "recon": {},
            "fingerprint": {},
            "checks": {},
            "findings": [],
            "prove": {},
        }

        try:
            step = 0
            while True:
                options = action_options(state, self.scope)
                if not options["stages"]:
                    break
                step += 1
                decision: Decision = self.planner.decide(state, options)
                if decision.stage not in options["stages"]:
                    raise PlannerError(
                        f"planner selected disallowed stage {decision.stage!r}; allowed: {options['stages']}"
                    )
                state["planner_decisions"].append(decision.to_log(step, self.planner_name))
                if decision.stage == "report":
                    break
                stage_started = time.perf_counter()
                STAGE_FUNCS[decision.stage](state, ctx)
                state["stage_timings_ms"][decision.stage] = round(
                    (time.perf_counter() - stage_started) * 1000.0, 2
                )
                state["stages_done"].append(decision.stage)

            report_stage.run(state, ctx)
        finally:
            audit.close()

        duration_ms = round((time.perf_counter() - started_perf) * 1000.0, 1)
        return self._result(state, ctx, run_dir, duration_ms)

    # ------------------------------------------------------------------- result
    def _result(
        self, state: Dict[str, Any], ctx: RunContext, run_dir: Path, duration_ms: float
    ) -> Dict[str, Any]:
        findings_sorted = sort_findings(state.get("findings") or [])
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
        for finding in findings_sorted:
            severity = str(finding.get("severity", "None")).lower()
            counts[severity] = counts.get(severity, 0) + 1
        reproduced = sum(
            1 for finding in findings_sorted if (finding.get("evidence") or {}).get("reproduced")
        )
        audit_entries = ctx.audit.snapshot()
        denied = sum(1 for entry in audit_entries if entry.get("decision") == "denied")
        risk = "None"
        for key in ("critical", "high", "medium", "low"):
            if counts.get(key):
                risk = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}[key]
                break
        max_cvss = max((float(f["cvss"]["base_score"]) for f in findings_sorted), default=0.0)
        artifacts = {
            "report_md": str(run_dir / "report.md"),
            "report_json": str(run_dir / "report.json"),
            "findings_json": str(run_dir / "findings.json"),
            "audit_json": str(run_dir / "audit.json"),
            "audit_jsonl": str(run_dir / "audit.jsonl"),
            "run_json": str(run_dir / "run.json"),
            "manifest": str(run_dir / "manifest.json"),
            "evidence_dir": str(run_dir / "evidence"),
        }
        return {
            "dry_run": False,
            "run_id": state["run_id"],
            "run_dir": str(run_dir),
            "duration_ms": duration_ms,
            "planner": self.planner_name,
            "scope_file": self.scope_display,
            "authorized_by": self.scope.authorized_by,
            "engagement": self.scope.engagement,
            "findings_count": len(findings_sorted),
            "by_severity": counts,
            "risk_rating": risk,
            "max_cvss": max_cvss,
            "reproduced": reproduced,
            "evidence_failures": len(findings_sorted) - reproduced,
            "requests_total": len(audit_entries),
            "requests_denied": denied,
            "findings": [finding_log_row(finding) for finding in findings_sorted],
            "planner_decisions": state.get("planner_decisions") or [],
            "artifacts": artifacts,
            "artifacts_hashed": int((state.get("report") or {}).get("artifact_count", 0)),
        }


def run_quick_scope(
    target: str,
    ports_spec: Optional[str] = None,
    out_dir: str | Path = "runs",
    planner_name: str = "rule",
    creds: Optional[List[Tuple[str, str]]] = None,
    creds_endpoint: str = "/api/login",
) -> Dict[str, Any]:
    """Convenience helper used by ``sentinel scan`` and tests."""
    from .scope import quick_scope

    scope = quick_scope(target, ports_spec)
    planner = make_planner(planner_name)
    runner = Runner(
        scope,
        out_dir=out_dir,
        planner=planner,
        planner_name=planner_name,
        scope_display=None,
        creds=creds,
        creds_endpoint=creds_endpoint,
    )
    return runner.run()
