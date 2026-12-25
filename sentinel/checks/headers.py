"""Missing security header checks (one finding per missing header)."""

from __future__ import annotations

from typing import Any, Dict, List

from ..findings import make_finding
from .base import CheckContext, Plugin, header_value

PLUGIN_ID = "missing-headers"

_HEADERS = [
    {
        "header": "Content-Security-Policy",
        "title": "Missing Content-Security-Policy header",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "description": (
            "The response does not send a Content-Security-Policy header. Without a CSP, "
            "the browser has no restriction on script sources, so injected markup is more "
            "likely to execute as script."
        ),
        "rationale": (
            "CSP is a defence-in-depth control that limits the impact of cross-site scripting, "
            "clickjacking and malicious third-party resources."
        ),
        "remediation": (
            "Send a restrictive Content-Security-Policy, for example "
            "\"default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'self'\". Roll it out in report-only mode first, then enforce it."
        ),
        "https_only": False,
    },
    {
        "header": "X-Frame-Options",
        "title": "Missing X-Frame-Options header",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "description": (
            "The response does not send X-Frame-Options (and no frame-ancestors CSP directive "
            "was present). The page may be embedded in an attacker-controlled frame."
        ),
        "rationale": (
            "Framing enables clickjacking: a victim can be tricked into clicking controls on "
            "the real application while believing they are on another page."
        ),
        "remediation": (
            "Send X-Frame-Options: DENY (or SAMEORIGIN where framing is required). Prefer the "
            "CSP frame-ancestors directive for modern browsers and keep X-Frame-Options as a fallback."
        ),
        "https_only": False,
    },
    {
        "header": "X-Content-Type-Options",
        "title": "Missing X-Content-Type-Options header",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "description": (
            "The response does not send X-Content-Type-Options: nosniff. Browsers may MIME-sniff "
            "responses away from their declared Content-Type."
        ),
        "rationale": (
            "MIME sniffing can turn user-uploaded content, such as images or text, into executable "
            "HTML or script in some browser and proxy configurations."
        ),
        "remediation": "Send X-Content-Type-Options: nosniff on every response and set accurate Content-Type headers.",
        "https_only": False,
    },
    {
        "header": "Referrer-Policy",
        "title": "Missing Referrer-Policy header",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "description": (
            "The response does not define a Referrer-Policy. URLs containing tokens or sensitive "
            "path segments may leak in the Referer header to third-party sites."
        ),
        "rationale": (
            "Referrer leakage discloses internal URLs, query parameters and sometimes session "
            "identifiers to external origins and analytics providers."
        ),
        "remediation": "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer where outbound referrers are not needed).",
        "https_only": False,
    },
    {
        "header": "Permissions-Policy",
        "title": "Missing Permissions-Policy header",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "description": (
            "The response does not send a Permissions-Policy header, so browser features such as "
            "camera, microphone and geolocation are not explicitly restricted for embedded content."
        ),
        "rationale": (
            "Without feature restrictions, injected or embedded content can request powerful "
            "browser capabilities more easily."
        ),
        "remediation": "Send Permissions-Policy with explicit feature restrictions, e.g. camera=(), microphone=(), geolocation=().",
        "https_only": False,
    },
    {
        "header": "Strict-Transport-Security",
        "title": "Missing Strict-Transport-Security header",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "description": (
            "The HTTPS response does not send Strict-Transport-Security. A first visit or a "
            "stripped link can still be downgraded to plaintext HTTP."
        ),
        "rationale": (
            "HSTS instructs browsers to use HTTPS exclusively for the host, preventing active "
            "network attackers from downgrading connections or stealing cookies."
        ),
        "remediation": (
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses. "
            "Add preload only after verifying every subdomain supports HTTPS."
        ),
        "https_only": True,
    },
]


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for endpoint in ctx.web_endpoints:
        url = endpoint["probe_url"]
        scheme = endpoint["scheme"]
        headers = endpoint.get("headers") or []
        for definition in _HEADERS:
            if definition["https_only"] and scheme != "https":
                continue
            value = header_value(headers, definition["header"])
            if value is not None and value.strip() != "":
                continue
            name = definition["header"]
            if name == "X-Frame-Options":
                csp = header_value(headers, "Content-Security-Policy") or ""
                if "frame-ancestors" in csp.lower():
                    # Modern browsers are covered by the CSP directive; no finding.
                    continue
            findings.append(
                make_finding(
                    plugin=PLUGIN_ID,
                    title=definition["title"],
                    vector=definition["vector"],
                    description=f"{definition['description']} (Response: {url}, HTTP {endpoint.get('status')})",
                    rationale=definition["rationale"],
                    target=url,
                    remediation=definition["remediation"],
                    details={"header": name, "scheme": scheme, "observed_status": endpoint.get("status")},
                    proof={
                        "type": "http",
                        "method": "GET",
                        "url": url,
                        "headers": {},
                        "confirm": {"kind": "header_absent", "header": name.lower()},
                    },
                )
            )
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="Missing security headers",
    description="Checks HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy.",
    run=run,
    requires_web=True,
)
