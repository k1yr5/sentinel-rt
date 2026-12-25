"""TLS posture: legacy protocol support and certificate expiry."""

from __future__ import annotations

from typing import Any, Dict, List

from ..findings import make_finding
from .base import CheckContext, Plugin

PLUGIN_ID = "tls-posture"
CERT_EXPIRY_THRESHOLD_DAYS = 30
WEAK_PROTOCOLS = ("TLSv1.0", "TLSv1.1")


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for endpoint in ctx.web_endpoints:
        if endpoint.get("scheme") != "https":
            continue
        tls = endpoint.get("tls") or {}
        if not tls.get("connected"):
            continue
        host = endpoint["host"]
        port = endpoint["port"]
        probe_url = endpoint["probe_url"]
        target = f"{host}:{port}"

        protocols = tls.get("protocols") or {}
        weak = [name for name in WEAK_PROTOCOLS if protocols.get(name) is True]
        if weak:
            supported = ", ".join(tls.get("protocols_supported") or [])
            findings.append(
                make_finding(
                    plugin=PLUGIN_ID,
                    title=f"Legacy TLS protocol accepted: {', '.join(weak)}",
                    vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    description=(
                        f"The TLS service at {target} completed handshakes using deprecated "
                        f"protocol version(s): {', '.join(weak)}. Supported protocols observed: "
                        f"{supported or 'none'}. TLS 1.0 and TLS 1.1 lack modern authenticated "
                        "encryption constructions and are restricted by current standards."
                    ),
                    rationale=(
                        "Legacy TLS versions expose clients to downgrade and padding-oracle style "
                        "attacks and fail PCI DSS and modern compliance baselines."
                    ),
                    target=probe_url,
                    remediation=(
                        "Configure the endpoint to require TLS 1.2 or TLS 1.3, disable TLS 1.0/1.1 "
                        "cipher suites, and enable HSTS once the modern configuration is verified."
                    ),
                    details={
                        "protocols": protocols,
                        "protocols_supported": tls.get("protocols_supported") or [],
                        "negotiated_version": tls.get("version"),
                    },
                    proof={
                        "type": "tls",
                        "host": host,
                        "port": port,
                        "confirm": {"kind": "tls_weak_protocols", "protocols": weak},
                    },
                )
            )

        cert = tls.get("cert") or {}
        days_remaining = cert.get("days_remaining")
        if days_remaining is not None and days_remaining < CERT_EXPIRY_THRESHOLD_DAYS:
            expired = bool(cert.get("expired")) or days_remaining < 0
            if expired:
                title = "TLS certificate has expired"
                timing = f"expired {-days_remaining:.1f} day(s) ago"
            else:
                title = f"TLS certificate expires within {CERT_EXPIRY_THRESHOLD_DAYS} days"
                timing = f"expires in {days_remaining:.1f} day(s)"
            findings.append(
                make_finding(
                    plugin=PLUGIN_ID,
                    title=title,
                    vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                    description=(
                        f"The certificate presented by {target} {timing} (notAfter "
                        f"{cert.get('not_after')}). Subject: {cert.get('subject')}. "
                        f"Issuer: {cert.get('issuer')}. Clients will show trust warnings or "
                        "refuse the connection, and operators may be trained to click through them."
                    ),
                    rationale=(
                        "Expired or soon-to-expire certificates break transport authentication, "
                        "interrupt service and encourage users to bypass browser warnings."
                    ),
                    target=probe_url,
                    remediation=(
                        "Renew and deploy the certificate before notAfter, automate renewal with "
                        "ACME or your internal CA, and monitor certificate expiry with alerting."
                    ),
                    details={
                        "subject": cert.get("subject"),
                        "issuer": cert.get("issuer"),
                        "not_before": cert.get("not_before"),
                        "not_after": cert.get("not_after"),
                        "days_remaining": days_remaining,
                        "expired": expired,
                        "self_signed": cert.get("self_signed"),
                        "sha256": cert.get("sha256"),
                    },
                    proof={
                        "type": "tls",
                        "host": host,
                        "port": port,
                        "confirm": {
                            "kind": "tls_cert_expiry",
                            "threshold_days": CERT_EXPIRY_THRESHOLD_DAYS,
                        },
                    },
                )
            )
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="TLS posture",
    description="Flags TLS 1.0/1.1 support and certificates that are expired or expire within 30 days.",
    run=run,
    requires_web=True,
)
