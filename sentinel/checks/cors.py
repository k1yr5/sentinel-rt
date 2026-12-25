"""CORS wildcard-with-credentials misconfiguration check."""

from __future__ import annotations

from typing import Any, Dict, List

from ..findings import make_finding
from .base import CheckContext, Plugin, header_value

PLUGIN_ID = "cors-wildcard-credentials"
PROBE_ORIGIN = "https://sentinel-rt.invalid"


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for endpoint in ctx.web_endpoints:
        url = endpoint["probe_url"]
        response = ctx.requester.request(
            "GET",
            url,
            headers={"Origin": PROBE_ORIGIN},
            purpose=f"check:{PLUGIN_ID}",
        )
        if response.error is not None or response.status is None:
            continue
        allow_origin = header_value(response.headers, "Access-Control-Allow-Origin")
        allow_credentials = header_value(response.headers, "Access-Control-Allow-Credentials")
        if (allow_origin or "").strip() != "*" or (allow_credentials or "").strip().lower() != "true":
            continue
        findings.append(
            make_finding(
                plugin=PLUGIN_ID,
                title="CORS wildcard origin allowed together with credentials",
                vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N",
                description=(
                    f"A request to {url} with Origin: {PROBE_ORIGIN} returned "
                    "Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true. "
                    "The CORS specification forbids this combination and compliant browsers ignore "
                    "the wildcard for credentialed requests, but non-browser clients, legacy "
                    "runtimes and permissive proxies may still honour it, and the configuration "
                    "signals an unsafe cross-origin trust policy."
                ),
                rationale=(
                    "Wildcard origins with credentials can let arbitrary websites or API clients "
                    "read authenticated responses from the application if the browser/runtime "
                    "fails to enforce the specification. It also widens exposure of any "
                    "authentication tokens stored in cookies."
                ),
                target=url,
                remediation=(
                    "Never combine Access-Control-Allow-Origin: * with "
                    "Access-Control-Allow-Credentials: true. Echo only an explicit allowlist of "
                    "trusted origins, add Vary: Origin, and omit credentials unless required."
                ),
                details={
                    "origin_sent": PROBE_ORIGIN,
                    "response_status": response.status,
                    "access_control_allow_origin": allow_origin,
                    "access_control_allow_credentials": allow_credentials,
                },
                proof={
                    "type": "http",
                    "method": "GET",
                    "url": url,
                    "headers": {"Origin": PROBE_ORIGIN},
                    "confirm": {"kind": "cors_wildcard_credentials"},
                },
            )
        )
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="CORS wildcard with credentials",
    description="Sends an Origin probe and flags Access-Control-Allow-Origin: * combined with Allow-Credentials: true.",
    run=run,
    requires_web=True,
)
