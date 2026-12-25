"""Prove stage: re-request every finding and capture signed-off evidence.

Each finding gets ``evidence/<finding-id>.json`` containing the proof request
line, response headers, response body SHA-256 and timestamp. The manifest
written by the report stage then hashes every evidence file.

HTTP findings are proven with a fresh GET/HEAD/POST through the scoped
Requester. Network findings use protocol-level proof: a fresh TCP connect for
open-port findings and a fresh TLS handshake/certificate probe for TLS findings.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from ..checks.base import header_value, header_values
from ..evidence import evidence_filename
from ..requester import Response
from ..scope import OutOfScopeError
from ..util import format_host_port, preview_text, sha256_bytes, sha256_file, utc_now, write_json

STAGE = "prove"
_SUCCESS_MARKERS = (
    '"token"',
    '"access_token"',
    '"authenticated": true',
    '"authenticated":true',
    '"session"',
    '"role"',
)


# --------------------------------------------------------------------- HTTP
def confirm_http(confirm: Dict[str, Any], response: Response) -> Tuple[bool, str]:
    if response.error is not None or response.status is None:
        return False, f"proof request failed: {response.error or 'no response'}"
    kind = confirm.get("kind")

    if kind == "header_absent":
        name = str(confirm["header"]).lower()
        present = any(value.strip() for value in header_values(response.headers, name))
        if not present:
            return True, f"Header {name!r} is absent from the fresh HTTP {response.status} response."
        return False, f"Header {name!r} is now present; finding did not reproduce."

    if kind == "header_contains":
        name = str(confirm["header"]).lower()
        token = str(confirm["token"]).lower()
        values = header_values(response.headers, name)
        if any(token in value.lower() for value in values):
            return True, f"Header {name!r} still contains {token!r} (values: {values})."
        return False, f"Header {name!r} no longer contains {token!r} (values: {values})."

    if kind == "path_accessible":
        if not 200 <= response.status < 300:
            return False, f"Path returned HTTP {response.status} on re-request."
        indicator = confirm.get("indicator")
        text_lower = response.text().lower()
        if indicator:
            if str(indicator).lower() not in text_lower:
                return False, f"Expected indicator {indicator!r} was not found in the fresh response."
            return True, f"HTTP {response.status}; indicator {indicator!r} present in {len(response.body)} bytes."
        baseline_status = confirm.get("baseline_status")
        baseline_sha = confirm.get("baseline_body_sha256")
        if response.status == baseline_status and response.body_sha256 == baseline_sha:
            return False, "Response is identical to the miss baseline."
        return True, f"HTTP {response.status} with {len(response.body)} bytes differs from the miss baseline."

    if kind == "body_contains":
        if not 200 <= response.status < 300:
            return False, f"Path returned HTTP {response.status} on re-request."
        indicator = str(confirm["indicator"]).lower()
        if indicator in response.text().lower():
            return True, f"HTTP {response.status}; marker {indicator!r} still present."
        return False, f"Marker {indicator!r} is no longer present in the re-requested body."

    if kind == "cors_wildcard_credentials":
        allow_origin = (header_value(response.headers, "Access-Control-Allow-Origin") or "").strip()
        allow_credentials = (header_value(response.headers, "Access-Control-Allow-Credentials") or "").strip().lower()
        if allow_origin == "*" and allow_credentials == "true":
            return True, "Fresh response still returns Access-Control-Allow-Origin: * with Allow-Credentials: true."
        return False, f"CORS headers changed (origin={allow_origin!r}, credentials={allow_credentials!r})."

    if kind == "default_cred_success":
        if not 200 <= response.status < 300:
            return False, f"Credential probe returned HTTP {response.status} on re-request."
        delta_baseline = response.status != confirm.get("baseline_status")
        changed_body = response.body_sha256 != confirm.get("baseline_body_sha256")
        has_marker = any(marker in response.text().lower() for marker in _SUCCESS_MARKERS)
        if delta_baseline or (changed_body and has_marker):
            return True, f"Default credentials still accepted with HTTP {response.status}."
        return False, "Endpoint no longer accepts the supplied credentials."

    return False, f"unknown HTTP confirmation kind: {kind!r}"


def _http_evidence(finding: Dict[str, Any], ctx: Any) -> Tuple[Dict[str, Any], bool]:
    proof = finding["proof"]
    finding_id = finding["id"]
    method = str(proof.get("method", "GET")).upper()
    url = str(proof["url"])
    headers = dict(proof.get("headers") or {})
    public_body = proof.get("body_obj")
    secret_body = proof.get("secret_body_obj")
    body_bytes: Optional[bytes] = None
    if secret_body is not None:
        body_bytes = json.dumps(secret_body, separators=(",", ":")).encode("utf-8")
    elif proof.get("body") is not None:
        body_value = proof["body"]
        body_bytes = body_value.encode("utf-8") if isinstance(body_value, str) else bytes(body_value)

    try:
        response = ctx.requester.request(
            method, url, headers=headers, body=body_bytes, purpose=f"prove:{finding_id}"
        )
    except OutOfScopeError as exc:
        return _failed_evidence(finding, "http", f"{method} {url}", str(exc)), False

    confirm = proof.get("confirm") or {}
    passed, detail = confirm_http(confirm, response)
    evidence: Dict[str, Any] = {
        "schema": "sentinel-rt/evidence/v1",
        "finding_id": finding_id,
        "plugin": finding.get("plugin"),
        "title": finding.get("title"),
        "target": finding.get("target"),
        "proof_type": "http",
        "request_line": response.request_line,
        "request_headers": response.request_headers or {},
        "request_body": public_body,
        "request_body_sha256": sha256_bytes(body_bytes) if body_bytes is not None else None,
        "response_status": response.status,
        "response_reason": response.reason,
        "response_headers": [{"name": name, "value": value} for name, value in response.headers],
        "body_sha256": response.body_sha256 if response.status is not None else None,
        "body_bytes": response.body_bytes if response.status is not None else 0,
        "body_truncated": response.truncated,
        "body_preview": preview_text(response.body) if response.status is not None else "",
        "timestamp": response.timestamp or utc_now(),
        "captured_at": utc_now(),
        "reproduced": bool(passed),
        "verification": {"kind": confirm.get("kind"), "passed": bool(passed), "detail": detail},
        "request": {
            "method": method,
            "url": url,
            "resolved_ip": response.resolved_ip,
            "elapsed_ms": response.elapsed_ms,
            "error": response.error,
        },
    }
    return evidence, bool(passed)


# ---------------------------------------------------------------------- TCP
def confirm_tcp(confirm: Dict[str, Any], probe: Dict[str, Any]) -> Tuple[bool, str]:
    kind = confirm.get("kind")
    if kind == "tcp_open":
        if probe.get("connected"):
            return True, f"Fresh TCP connect to {probe.get('host')}:{probe.get('port')} succeeded ({probe.get('resolved_ip')})."
        return False, f"TCP connect failed on re-probe: {probe.get('error')}"
    return False, f"unknown TCP confirmation kind: {kind!r}"


def _tcp_evidence(finding: Dict[str, Any], ctx: Any) -> Tuple[Dict[str, Any], bool]:
    proof = finding["proof"]
    finding_id = finding["id"]
    host = proof["host"]
    port = int(proof["port"])
    request_line = f"TCP-CONNECT {format_host_port(host, port)}"
    try:
        probe = ctx.requester.tcp_probe(host, port, purpose=f"prove:{finding_id}")
    except OutOfScopeError as exc:
        return _failed_evidence(finding, "tcp", request_line, str(exc)), False
    confirm = proof.get("confirm") or {}
    passed, detail = confirm_tcp(confirm, probe)
    response_headers = [
        {"name": "tcp.connected", "value": "true" if probe.get("connected") else "false"},
        {"name": "tcp.resolved_ip", "value": str(probe.get("resolved_ip"))},
    ]
    if probe.get("banner"):
        response_headers.append({"name": "tcp.banner", "value": probe["banner"][:500]})
    evidence: Dict[str, Any] = {
        "schema": "sentinel-rt/evidence/v1",
        "finding_id": finding_id,
        "plugin": finding.get("plugin"),
        "title": finding.get("title"),
        "target": finding.get("target"),
        "proof_type": "tcp",
        "request_line": request_line,
        "request_headers": {},
        "request_body": None,
        "request_body_sha256": None,
        "response_status": "open" if probe.get("connected") else "closed",
        "response_reason": "tcp-connect" if probe.get("connected") else "tcp-connect-failed",
        "response_headers": response_headers,
        "body_sha256": probe.get("banner_sha256") or sha256_bytes(b""),
        "body_bytes": int(probe.get("banner_bytes") or 0),
        "body_truncated": False,
        "body_preview": preview_text(probe.get("banner", "").encode("utf-8")) if probe.get("banner") else "",
        "timestamp": probe.get("timestamp") or utc_now(),
        "captured_at": utc_now(),
        "reproduced": bool(passed),
        "verification": {"kind": confirm.get("kind"), "passed": bool(passed), "detail": detail},
        "probe": probe,
    }
    return evidence, bool(passed)


# ---------------------------------------------------------------------- TLS
def confirm_tls(confirm: Dict[str, Any], info: Dict[str, Any]) -> Tuple[bool, str]:
    kind = confirm.get("kind")
    if not info.get("connected"):
        return False, f"TLS handshake failed on re-probe: {info.get('error')}"
    if kind == "tls_weak_protocols":
        protocols = info.get("protocols") or {}
        still = [name for name in confirm.get("protocols", []) if protocols.get(name) is True]
        if still:
            return True, f"Fresh TLS probe still accepts: {', '.join(still)} (all supported: {info.get('protocols_supported')})."
        return False, f"Legacy protocols no longer accepted; supported now: {info.get('protocols_supported')}."
    if kind == "tls_cert_expiry":
        cert = info.get("cert") or {}
        days = cert.get("days_remaining")
        threshold = float(confirm.get("threshold_days", 30))
        if days is None:
            return False, "Certificate expiry could not be determined on re-probe."
        if bool(cert.get("expired")) or days < threshold:
            state_word = "expired" if days < 0 or cert.get("expired") else f"expires in {days:.2f} day(s)"
            return True, f"Certificate notAfter={cert.get('not_after')} ({state_word}); threshold {threshold:g} days."
        return False, f"Certificate now has {days:.2f} days remaining; threshold is {threshold:g} days."
    return False, f"unknown TLS confirmation kind: {kind!r}"


def _tls_evidence(finding: Dict[str, Any], ctx: Any) -> Tuple[Dict[str, Any], bool]:
    proof = finding["proof"]
    finding_id = finding["id"]
    host = proof["host"]
    port = int(proof["port"])
    request_line = f"TLS-HANDSHAKE {format_host_port(host, port)}"
    try:
        info = ctx.requester.tls_info(host, port, purpose=f"prove:{finding_id}")
    except OutOfScopeError as exc:
        return _failed_evidence(finding, "tls", request_line, str(exc)), False
    confirm = proof.get("confirm") or {}
    passed, detail = confirm_tls(confirm, info)
    meta = {
        "version": info.get("version"),
        "cipher": info.get("cipher"),
        "cert": info.get("cert"),
        "protocols": info.get("protocols"),
    }
    meta_bytes = json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
    response_headers: List[Dict[str, str]] = []
    if info.get("version"):
        response_headers.append({"name": "tls.version", "value": str(info.get("version"))})
    if info.get("cipher"):
        response_headers.append({"name": "tls.cipher", "value": str(info["cipher"].get("name"))})
    cert = info.get("cert") or {}
    for key in ("subject", "issuer", "not_before", "not_after", "days_remaining", "expired"):
        if cert.get(key) is not None:
            response_headers.append({"name": f"tls.cert.{key}", "value": str(cert.get(key))})
    if info.get("protocols"):
        response_headers.append(
            {"name": "tls.protocols", "value": json.dumps(info["protocols"], sort_keys=True)}
        )
    evidence: Dict[str, Any] = {
        "schema": "sentinel-rt/evidence/v1",
        "finding_id": finding_id,
        "plugin": finding.get("plugin"),
        "title": finding.get("title"),
        "target": finding.get("target"),
        "proof_type": "tls",
        "request_line": request_line,
        "request_headers": {},
        "request_body": None,
        "request_body_sha256": None,
        "response_status": "handshake-ok" if info.get("connected") else "failed",
        "response_reason": "tls-handshake",
        "response_headers": response_headers,
        "body_sha256": sha256_bytes(meta_bytes),
        "body_bytes": len(meta_bytes),
        "body_truncated": False,
        "body_preview": "",
        "timestamp": info.get("timestamp") or utc_now(),
        "captured_at": utc_now(),
        "reproduced": bool(passed),
        "verification": {"kind": confirm.get("kind"), "passed": bool(passed), "detail": detail},
        "tls": info,
        "body_sha256_scope": "sha256 of canonical JSON of {version, cipher, cert, protocols}",
    }
    return evidence, bool(passed)


def _failed_evidence(finding: Dict[str, Any], proof_type: str, request_line: str, error: str) -> Dict[str, Any]:
    return {
        "schema": "sentinel-rt/evidence/v1",
        "finding_id": finding.get("id"),
        "plugin": finding.get("plugin"),
        "title": finding.get("title"),
        "target": finding.get("target"),
        "proof_type": proof_type,
        "request_line": request_line,
        "request_headers": {},
        "request_body": None,
        "request_body_sha256": None,
        "response_status": None,
        "response_headers": [],
        "body_sha256": None,
        "body_bytes": 0,
        "timestamp": utc_now(),
        "captured_at": utc_now(),
        "reproduced": False,
        "verification": {"kind": None, "passed": False, "detail": error},
        "error": error,
    }


# -------------------------------------------------------------------- stage
def run(state: Dict[str, Any], ctx: Any) -> None:
    findings: List[Dict[str, Any]] = state.get("findings") or []
    evidence_dir = ctx.run_dir / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    reproduced = 0
    failed: List[Dict[str, Any]] = []

    for finding in findings:
        proof = finding.get("proof") or {}
        proof_type = proof.get("type")
        if proof_type == "http":
            evidence, passed = _http_evidence(finding, ctx)
        elif proof_type == "tcp":
            evidence, passed = _tcp_evidence(finding, ctx)
        elif proof_type == "tls":
            evidence, passed = _tls_evidence(finding, ctx)
        else:
            evidence = _failed_evidence(
                finding, str(proof_type or "none"), "UNKNOWN", f"unsupported proof type: {proof_type!r}"
            )
            passed = False

        filename = evidence_filename(finding["id"])
        file_path = evidence_dir / filename
        write_json(file_path, evidence)
        digest = sha256_file(file_path)
        finding["evidence"] = {
            "path": f"evidence/{filename}",
            "sha256": digest,
            "bytes": file_path.stat().st_size,
            "reproduced": bool(evidence.get("reproduced")),
            "timestamp": evidence.get("timestamp"),
            "proof_type": evidence.get("proof_type"),
        }
        if evidence.get("reproduced"):
            reproduced += 1
        else:
            failed.append({"id": finding["id"], "title": finding["title"], "detail": evidence.get("verification", {}).get("detail")})

    state["prove"] = {
        "evidence_count": len(findings),
        "reproduced": reproduced,
        "failed": failed,
        "completed_at": utc_now(),
    }
    state["stage_summaries"][STAGE] = {
        "requested": len(findings),
        "reproduced": reproduced,
        "failed": len(failed),
    }
