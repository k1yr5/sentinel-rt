"""Shared test support: in-process lab servers and minimal pipeline helpers."""

from __future__ import annotations

import sys
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from examples.lab.server import DEFAULT_CERT, DEFAULT_KEY, build_server  # noqa: E402


class RunningLab:
    """Runs the real lab server in background threads on ephemeral loopback ports."""

    def __init__(self, tls: bool = False, host: str = "127.0.0.1") -> None:
        self.host = host
        self.http = build_server(host, 0)
        self.port = int(self.http.server_address[1])
        self.https = None
        self.https_port: Optional[int] = None
        if tls:
            self.https = build_server(host, 0, tls_cert=DEFAULT_CERT, tls_key=DEFAULT_KEY)
            self.https_port = int(self.https.server_address[1])
        self._threads: List[threading.Thread] = []

    def _servers(self):
        servers = [self.http]
        if self.https is not None:
            servers.append(self.https)
        return servers

    def start(self) -> "RunningLab":
        for server in self._servers():
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
            )
            thread.start()
            self._threads.append(thread)
        return self

    def stop(self) -> None:
        for server in self._servers():
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        for thread in self._threads:
            thread.join(timeout=2)

    def __enter__(self) -> "RunningLab":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def scope_dict_for(
    http_port: Optional[int] = None,
    https_port: Optional[int] = None,
    *,
    authorized_by: str = "Unit Test Operator",
    exclude: Optional[List[str]] = None,
    rate_limit: float = 300,
    max_bytes: int = 131072,
    timeout: float = 3.0,
    max_threads: int = 4,
) -> Dict[str, Any]:
    targets: List[str] = []
    ports: List[int] = []
    if http_port is not None:
        targets.append(f"http://127.0.0.1:{http_port}")
        ports.append(http_port)
    if https_port is not None:
        targets.append(f"https://127.0.0.1:{https_port}")
        ports.append(https_port)
    return {
        "targets": targets,
        "exclude": exclude or [],
        "ports": ports,
        "rate_limit": rate_limit,
        "max_threads": max_threads,
        "timeout": timeout,
        "max_bytes": max_bytes,
        "authorized_by": authorized_by,
        "engagement": "Unit test against in-process lab",
    }


def prepare_lab_state(
    scope_data: Dict[str, Any],
    creds: Optional[List[Tuple[str, str]]] = None,
    banner_timeout: float = 0.05,
    max_bytes: Optional[int] = None,
):
    """Run recon -> fingerprint -> checks against a live scope and return (state, ctx)."""
    from sentinel.audit import AuditLog
    from sentinel.requester import Requester
    from sentinel.scope import Scope
    from sentinel.stages import checks, fingerprint, recon

    scope = Scope(scope_data)
    scope.validate_for_run()
    audit = AuditLog()
    requester = Requester(
        scope,
        audit,
        banner_timeout=banner_timeout,
        max_bytes=max_bytes if max_bytes is not None else scope.max_bytes,
    )
    ctx = SimpleNamespace(
        scope=scope,
        requester=requester,
        audit=audit,
        creds=list(creds or []),
        creds_endpoint="/api/login",
        run_dir=Path(tempfile.gettempdir()) / "sentinel-rt-unused-test-run-dir",
        run_id="test-run",
        planner_name="rule",
        scope_display=None,
        out_dir=Path(tempfile.gettempdir()),
    )
    state: Dict[str, Any] = {
        "run_id": "test-run",
        "stages_done": [],
        "stage_summaries": {},
        "stage_timings_ms": {},
        "planner_decisions": [],
        "findings": [],
    }
    recon.run(state, ctx)
    state["stages_done"].append("recon")
    fingerprint.run(state, ctx)
    state["stages_done"].append("fingerprint")
    checks.run(state, ctx)
    state["stages_done"].append("checks")
    return state, ctx


def findings_for_plugin(state: Dict[str, Any], plugin_id: str) -> List[Dict[str, Any]]:
    return [finding for finding in state.get("findings", []) if finding.get("plugin") == plugin_id]
