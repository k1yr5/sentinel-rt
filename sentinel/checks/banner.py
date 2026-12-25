"""Server banner and technology version disclosure checks."""

from __future__ import annotations

import re
from typing import Any, Dict, List

from ..findings import make_finding
from .base import CheckContext, Plugin, header_value

PLUGIN_ID = "banner-version-leak"
_VERSION_RE = re.compile(r"\d+(?:\.\d+)+")
_CHECK_HEADERS = [("Server", "Server"), ("X-Powered-By", "X-Powered-By")]


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for endpoint in ctx.web_endpoints:
        url = endpoint["probe_url"]
        headers = endpoint.get("headers") or []
        for header_name, label in _CHECK_HEADERS:
            value = header_value(headers, header_name)
            if not value:
                continue
            match = _VERSION_RE.search(value)
            if not match:
                continue
            version = match.group(0)
            findings.append(
                make_finding(
                    plugin=PLUGIN_ID,
                    title=f"{label} header discloses version {value}",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    description=(
                        f"The response from {url} includes the {label} header {value!r}, "
                        f"revealing version {version}. Exact version banners let an attacker "
                        "map the service to known CVEs and default configurations without guessing."
                    ),
                    rationale=(
                        "Version disclosure is not exploitable on its own, but it shortens "
                        "reconnaissance and enables targeted exploit selection against this host."
                    ),
                    target=url,
                    remediation=(
                        f"Suppress or genericise the {label} header at the application or reverse proxy "
                        "(for example nginx server_tokens off, or remove X-Powered-By), and keep the "
                        "underlying component patched."
                    ),
                    details={
                        "header": header_name,
                        "header_value": value,
                        "version_token": version,
                    },
                    proof={
                        "type": "http",
                        "method": "GET",
                        "url": url,
                        "headers": {},
                        "confirm": {
                            "kind": "header_contains",
                            "header": header_name.lower(),
                            "token": version,
                        },
                    },
                )
            )
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="Server banner version leak",
    description="Flags Server and X-Powered-By headers that disclose version numbers.",
    run=run,
    requires_web=True,
)
