"""Directory listing detection on common web directories."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from ..findings import make_finding
from ..requester import Response
from .base import CheckContext, Plugin, endpoint_url, response_is_ok, response_text_lower

PLUGIN_ID = "directory-listing"

LISTING_PATHS = ["/uploads/", "/files/", "/backup/", "/static/", "/images/", "/logs/"]
_TITLE_PATTERN = re.compile(r"<title[^>]*>\s*(index of[^<]*)</title>", re.IGNORECASE | re.DOTALL)


def listing_indicator(response: Response) -> Optional[str]:
    """Return a normalised marker when the response looks like a directory index."""
    if not response_is_ok(response):
        return None
    text = response.text()
    lowered = text.lower()
    title_match = _TITLE_PATTERN.search(text)
    if title_match:
        return re.sub(r"\s+", " ", title_match.group(1)).strip().lower()
    for marker in ("parent directory", "directory listing for", "[to parent directory]"):
        if marker in lowered:
            return marker
    return None


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for endpoint in ctx.web_endpoints:
        origin = endpoint["origin"]
        for path in LISTING_PATHS:
            url = endpoint_url(origin, path)
            response = ctx.requester.request(
                "GET", url, purpose=f"check:{PLUGIN_ID}:{path}"
            )
            marker = listing_indicator(response)
            if marker is None:
                continue
            findings.append(
                make_finding(
                    plugin=PLUGIN_ID,
                    title=f"Directory listing enabled at {path}",
                    vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    description=(
                        f"The directory index at {url} exposes a browsable file list "
                        f"(matched marker: {marker!r}, HTTP {response.status}). Files that "
                        "were meant to be discovered only by direct link become enumerable."
                    ),
                    rationale=(
                        "Directory indexes expose backups, uploads and stale files. Attackers "
                        "use them to find credentials, customer data and additional attack surface."
                    ),
                    target=url,
                    remediation=(
                        "Disable automatic directory indexes (Apache: Options -Indexes; nginx: autoindex off; "
                        "application servers: disable static directory browsing) and place a default page in each directory."
                    ),
                    details={
                        "path": path,
                        "status": response.status,
                        "body_length": len(response.body),
                        "matched_marker": marker,
                    },
                    proof={
                        "type": "http",
                        "method": "GET",
                        "url": url,
                        "headers": {},
                        "confirm": {"kind": "body_contains", "indicator": marker},
                    },
                )
            )
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="Directory listing",
    description="Detects browsable directory indexes on common upload, backup and static directories.",
    run=run,
    requires_web=True,
)
