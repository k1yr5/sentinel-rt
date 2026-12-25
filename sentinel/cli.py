"""Command line interface for sentinel-rt (console script: ``sentinel``)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .checks import list_plugins
from .evidence import verify_run
from .labctl import LabError, lab_down, lab_status, lab_up
from .planners import PlannerError, make_planner
from .runner import Runner
from .scope import Scope, ScopeError, quick_scope
from .util import read_json, utc_now  # noqa: F401  (utc_now kept for API symmetry)


class CliError(Exception):
    """User-facing CLI usage or state error."""


# ----------------------------------------------------------------- helpers
def parse_creds(raw_values: Sequence[str]) -> List[Tuple[str, str]]:
    creds: List[Tuple[str, str]] = []
    for raw in raw_values or []:
        if ":" not in raw:
            raise CliError(f"--creds expects USER:PASS, got {raw!r}")
        username, password = raw.split(":", 1)
        if not username:
            raise CliError(f"--creds username must not be empty: {raw!r}")
        pair = (username, password)
        if pair not in creds:
            creds.append(pair)
    return creds


def resolve_run_dir(run_ref: str, out_dir: str = "runs") -> Path:
    direct = Path(run_ref)
    if direct.is_dir():
        return direct
    return Path(out_dir) / run_ref


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _severity_line(counts: Dict[str, int]) -> str:
    return (
        f"Critical {counts.get('critical', 0)}, High {counts.get('high', 0)}, "
        f"Medium {counts.get('medium', 0)}, Low {counts.get('low', 0)}, None {counts.get('none', 0)}"
    )


def _print_run_result(result: Dict[str, Any], out_dir: str) -> None:
    run = result["run_dir"]
    print(f"Run {result['run_id']} complete in {result['duration_ms'] / 1000.0:.2f}s (planner: {result['planner']})")
    if result.get("scope_file"):
        print(f"Scope: {result['scope_file']} | Authorized by: {result.get('authorized_by', '')}")
    else:
        print(f"Scope: in-memory quick scan | Authorized by: {result.get('authorized_by', '')}")
    print(f"Findings: {result['findings_count']} | {_severity_line(result['by_severity'])}")
    print(
        f"Evidence: {result['reproduced']}/{result['findings_count']} reproduced | "
        f"Requests: {result['requests_total']} ({result['requests_denied']} refused by scope)"
    )
    if result["findings"]:
        print("")
        for finding in result["findings"]:
            severity = str(finding.get("severity", "")).upper()
            print(
                f"  [{severity:<8}] {finding['cvss_score']:>4.1f}  {finding['id']}  {finding['title']}"
            )
            print(f"                      {finding['target']} -> {finding['evidence_path']}")
    print("")
    artifacts = result["artifacts"]
    print(f"Report:   {artifacts['report_md']}")
    print(f"JSON:     {artifacts['report_json']}")
    print(f"Manifest: {artifacts['manifest']}")
    if result.get("evidence_failures"):
        print(f"WARNING: {result['evidence_failures']} finding(s) failed proof capture; see report.")
    print(f"Verify:   sentinel verify {result['run_id']} --out {out_dir}")


def _print_dry_run(result: Dict[str, Any]) -> None:
    metadata = result["scope"]
    print(f"Dry run | planner: {result['planner']} | scope: {result.get('scope_file') or 'in-memory quick scan'}")
    print(f"Authorized by: {metadata.get('authorized_by', '')}")
    print(f"Targets: {', '.join(metadata.get('targets', []))}")
    print(f"Exclusions: {', '.join(metadata.get('exclude', [])) or 'none'}")
    print(f"Endpoints planned: {result['endpoints_planned']}")
    print("Planned stages:")
    for step in result["steps"]:
        print(f"  {step['step']}. {step['stage']}: {step['reason']}")
    print("Adaptive branches:")
    for rule in result["adaptive_branches"]:
        print(f"  - after {rule['after']}: if {rule['condition']} -> {rule['action']}")
    print(f"Note: {result['note']}")


# ------------------------------------------------------------------ commands
def _cmd_run(args: argparse.Namespace) -> int:
    scope = Scope.from_file(args.scope)
    scope.validate_for_run()
    creds = parse_creds(args.creds)
    planner = make_planner(args.planner)
    runner = Runner(
        scope,
        out_dir=args.out,
        planner=planner,
        planner_name=args.planner,
        scope_display=args.scope,
        creds=creds,
        creds_endpoint=args.creds_endpoint,
    )
    result = runner.run(dry_run=args.dry_run)
    if args.as_json:
        _print_json(result)
    elif result.get("dry_run"):
        _print_dry_run(result)
    else:
        _print_run_result(result, args.out)
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    scope = quick_scope(args.target, args.ports)
    scope.validate_for_run()
    creds = parse_creds(args.creds)
    planner = make_planner(args.planner)
    runner = Runner(
        scope,
        out_dir=args.out,
        planner=planner,
        planner_name=args.planner,
        scope_display=None,
        creds=creds,
        creds_endpoint=args.creds_endpoint,
    )
    result = runner.run()
    if args.as_json:
        _print_json(result)
    else:
        _print_run_result(result, args.out)
    return 0


def _cmd_checks(args: argparse.Namespace) -> int:
    plugins = list_plugins()
    if args.as_json:
        _print_json(plugins)
        return 0
    print(f"Registered check plugins ({len(plugins)}):")
    print(f"{'ID':<30} {'Requires':<26} Name")
    print(f"{'-' * 30} {'-' * 26} {'-' * 40}")
    for plugin in plugins:
        print(f"{plugin['id']:<30} {plugin['requires']:<26} {plugin['name']}")
        print(f"  {plugin['description']}")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    run_dir = resolve_run_dir(args.run_id, args.out)
    report_path = run_dir / "report.json"
    if not report_path.is_file():
        raise CliError(f"report not found: {report_path} (is {args.run_id!r} a run ID under {args.out!r}?)")
    report = read_json(report_path)
    if args.as_json:
        _print_json(report)
        return 0
    run = report["run"]
    summary = report["summary"]
    scope = report["scope"]
    print(f"Run: {run['id']} | Planner: {run['planner']} | Finished: {run['finished_at']}")
    print(f"Scope: {run.get('scope_file') or 'in-memory quick scan'} | Authorized by: {scope.get('authorized_by', '')}")
    if scope.get("engagement"):
        print(f"Engagement: {scope['engagement']}")
    print(
        f"Summary: {summary['findings_total']} finding(s), risk {summary['risk_rating']}, "
        f"max CVSS {summary['max_cvss']:.1f}"
    )
    print(f"Severity: {_severity_line(summary['by_severity'])}")
    print(
        f"Evidence: {summary['reproduced']}/{summary['findings_total']} reproduced | "
        f"Audit events: {summary['requests_total']} ({summary['requests_denied']} refused)"
    )
    print("")
    if not report["findings"]:
        print("No findings.")
    for finding in report["findings"]:
        cvss = finding["cvss"]
        evidence = finding.get("evidence") or {}
        print(f"[{cvss['severity'].upper():<8}] {cvss['base_score']:>4.1f}  {finding['id']}  {finding['title']}")
        print(f"  Plugin:   {finding['plugin']}")
        print(f"  Target:   {finding['target']}")
        print(f"  CVSS:     {cvss['vector']}")
        print(f"  Evidence: {evidence.get('path')} (sha256 {evidence.get('sha256')}, reproduced: {evidence.get('reproduced')})")
        print(f"  Fix:      {finding['remediation']}")
        print("")
    print(f"Report:   {run_dir / 'report.md'}")
    print(f"Manifest: {run_dir / 'manifest.json'}")
    print(f"Verify:   sentinel verify {run_dir}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    run_dir = resolve_run_dir(args.run_id, args.out)
    result = verify_run(run_dir)
    if args.as_json:
        _print_json(result)
    elif result["ok"]:
        print(
            f"OK: {result['checked']} artifacts verified against {run_dir / 'manifest.json'} "
            f"(run {result.get('run_id')})."
        )
    else:
        print(f"FAILED: {len(result['issues'])} manifest issue(s) for {run_dir}:", file=sys.stderr)
        for issue in result["issues"]:
            print(f"  - {issue}", file=sys.stderr)
    return 0 if result["ok"] else 1


def _cmd_lab(args: argparse.Namespace) -> int:
    action = args.lab_command
    if action == "up":
        result = lab_up(port=args.port, tls_port=args.tls_port)
        if result["status"] == "already_running":
            print(f"Lab already running (pid {result['pid']}): {result['http_url']}")
        else:
            print(f"Lab started (pid {result['pid']}): {result['http_url']}")
        if result.get("tls_port"):
            print(f"TLS variant: {result['https_url']} (bundled near-expiry self-signed certificate)")
        print("Deliberately vulnerable, bound to 127.0.0.1 only. Stop with: sentinel lab down")
        return 0
    if action == "status":
        result = lab_status()
        if result.get("running"):
            print(f"Lab running (pid {result['pid']}): {result['http_url']} | started {result.get('started_at')}")
            if result.get("tls_port"):
                print(f"TLS variant: {result['https_url']}")
            return 0
        print(result.get("message", "Lab is not running."))
        return 1
    if action == "down":
        result = lab_down()
        print(result.get("message", "Done."))
        return 0
    raise CliError(f"unknown lab command: {action}")


# -------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="sentinel-rt: autonomous pentest agent with receipts. Scope-enforced, evidence-backed security assessments.",
    )
    parser.add_argument("--version", action="version", version=f"sentinel-rt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run a full scoped assessment from a scope file")
    run_p.add_argument("--scope", required=True, help="Path to scope.json (or YAML-lite scope)")
    run_p.add_argument("--planner", choices=["rule", "llm"], default="rule", help="Planner to use (default: rule)")
    run_p.add_argument("--out", default="runs", help="Directory for run artifacts (default: runs/)")
    run_p.add_argument("--dry-run", action="store_true", help="Validate scope and print the plan without any network I/O or file writes")
    run_p.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON summary")
    run_p.add_argument("--creds", action="append", default=[], metavar="USER:PASS", help="Credential pair for the default-credentials API probe (repeatable; only used when supplied)")
    run_p.add_argument("--creds-endpoint", default="/api/login", help="Login API path on each web origin (default: /api/login)")
    run_p.set_defaults(handler=_cmd_run)

    scan_p = sub.add_parser("scan", help="Quick single-target scan (still scope-enforced)")
    scan_p.add_argument("target", help="Target host, host:port, or http(s):// URL")
    scan_p.add_argument("--ports", default=None, help="Comma-separated TCP ports, e.g. 8088,8443 (default: 80,443 or target port)")
    scan_p.add_argument("--planner", choices=["rule", "llm"], default="rule", help="Planner to use (default: rule)")
    scan_p.add_argument("--out", default="runs", help="Directory for run artifacts (default: runs/)")
    scan_p.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON summary")
    scan_p.add_argument("--creds", action="append", default=[], metavar="USER:PASS", help="Credential pair for the default-credentials API probe (repeatable)")
    scan_p.add_argument("--creds-endpoint", default="/api/login", help="Login API path on each web origin (default: /api/login)")
    scan_p.set_defaults(handler=_cmd_scan)

    checks_p = sub.add_parser("checks", help="List registered check plugins")
    checks_p.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON")
    checks_p.set_defaults(handler=_cmd_checks)

    show_p = sub.add_parser("show", help="Show a completed run from its report.json")
    show_p.add_argument("run_id", help="Run ID under --out, or a run directory path")
    show_p.add_argument("--out", default="runs", help="Runs directory (default: runs/)")
    show_p.add_argument("--json", action="store_true", dest="as_json", help="Print the full report.json")
    show_p.set_defaults(handler=_cmd_show)

    verify_p = sub.add_parser("verify", help="Re-hash every artifact against the run's SHA-256 manifest")
    verify_p.add_argument("run_id", help="Run ID under --out, or a run directory path")
    verify_p.add_argument("--out", default="runs", help="Runs directory (default: runs/)")
    verify_p.add_argument("--json", action="store_true", dest="as_json", help="Print machine-readable JSON result")
    verify_p.set_defaults(handler=_cmd_verify)

    lab_p = sub.add_parser("lab", help="Manage the built-in deliberately vulnerable loopback lab")
    lab_sub = lab_p.add_subparsers(dest="lab_command", required=True)
    up_p = lab_sub.add_parser("up", help="Start the demo lab server in the background")
    up_p.add_argument("--port", type=int, default=8088, help="HTTP port (default: 8088)")
    up_p.add_argument("--tls-port", type=int, default=0, help="Optional HTTPS port using bundled demo cert (0 disables, try 8443)")
    up_p.set_defaults(handler=_cmd_lab)
    status_p = lab_sub.add_parser("status", help="Show whether the demo lab is running")
    status_p.set_defaults(handler=_cmd_lab)
    down_p = lab_sub.add_parser("down", help="Stop the demo lab")
    down_p.set_defaults(handler=_cmd_lab)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except (ScopeError, PlannerError, LabError, CliError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # unexpected bug: still return non-zero with a short message
        print(f"Error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
