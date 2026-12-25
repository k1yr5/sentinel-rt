"""Default credential API probe. Runs only when --creds is supplied."""

from __future__ import annotations

import json
import secrets
from typing import Any, Dict, List

from ..cvss import CVSSError
from ..findings import make_finding
from ..requester import RequestError, Response
from ..scope import OutOfScopeError
from .base import CheckContext, Plugin, endpoint_url

PLUGIN_ID = "default-credentials"
_SUCCESS_MARKERS = (
    '"token"',
    '"access_token"',
    '"authenticated": true',
    '"authenticated":true',
    '"session"',
    '"role"',
)
_HEADERS = {"Content-Type": "application/json", "Accept": "application/json"}


def looks_authenticated(response: Response, baseline: Response) -> bool:
    """Success requires a 2xx response that clearly differs from an invalid-login baseline."""
    if response.error is not None or response.status is None:
        return False
    if not 200 <= response.status < 300:
        return False
    if baseline.status is None or response.status != baseline.status:
        return True
    if response.body_sha256 == baseline.body_sha256:
        return False
    text = response.text().lower()
    return any(marker in text for marker in _SUCCESS_MARKERS)


def _post_login(ctx: CheckContext, url: str, username: str, password: str, purpose: str) -> Response:
    payload = json.dumps({"username": username, "password": password}, separators=(",", ":")).encode("utf-8")
    return ctx.requester.request("POST", url, headers=_HEADERS, body=payload, purpose=purpose)


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    if not ctx.creds:
        return findings
    for endpoint in ctx.web_endpoints:
        cred_path = ctx.creds_endpoint if isinstance(ctx.creds_endpoint, str) and ctx.creds_endpoint else "/api/login"
        url = endpoint_url(endpoint["origin"], cred_path)
        invalid_user = f"sentinel_invalid_{secrets.token_hex(4)}"
        invalid_pass = f"invalid-{secrets.token_hex(6)}"
        try:
            baseline = _post_login(
                ctx, url, invalid_user, invalid_pass, f"check:{PLUGIN_ID}:baseline"
            )
        except (OutOfScopeError, RequestError):
            # Refused probe path is already audited; skip this endpoint's credential probe.
            continue
        if baseline.error is not None or baseline.status is None:
            continue
        for username, password in ctx.creds:
            try:
                response = _post_login(ctx, url, username, password, f"check:{PLUGIN_ID}")
            except (OutOfScopeError, RequestError):
                continue
            if not looks_authenticated(response, baseline):
                continue
            try:
                finding = make_finding(
                    plugin=PLUGIN_ID,
                    title=f"Default credentials accepted for user '{username}'",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    description=(
                        f"The login API at {url} accepted the supplied default credential pair for "
                        f"username '{username}' (HTTP {response.status}), while an invalid-credential "
                        f"baseline returned HTTP {baseline.status}. An unauthenticated attacker can "
                        "obtain an authenticated session by trying well-known default passwords."
                    ),
                    rationale=(
                        "Default or weak credentials provide immediate authenticated access and "
                        "frequently lead to administrative control and data compromise. This check "
                        "only runs when credentials are supplied on the command line."
                    ),
                    target=url,
                    remediation=(
                        "Force a password change on first login, remove default accounts, enforce "
                        "strong password policy and rate limiting, and enable MFA for privileged users."
                    ),
                    details={
                        "endpoint": url,
                        "username": username,
                        "attempted_status": response.status,
                        "baseline_status": baseline.status,
                        "baseline_body_sha256": baseline.body_sha256,
                        "response_body_sha256": response.body_sha256,
                    },
                    proof={
                        "type": "http",
                        "method": "POST",
                        "url": url,
                        "headers": dict(_HEADERS),
                        # secret_body_obj stays in memory; only body_obj is written to artifacts.
                        "secret_body_obj": {"username": username, "password": password},
                        "body_obj": {"username": username, "password": "<redacted>"},
                        "confirm": {
                            "kind": "default_cred_success",
                            "baseline_status": baseline.status,
                            "baseline_body_sha256": baseline.body_sha256,
                        },
                    },
                )
            except (CVSSError, TypeError, ValueError):
                continue
            findings.append(finding)
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="Default credentials",
    description="POSTs operator-supplied credential pairs (--creds user:pass) to the login API, with an invalid-login baseline.",
    run=run,
    requires_web=True,
    requires_creds=True,
)
