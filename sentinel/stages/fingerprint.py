"""Fingerprint stage: HTTP metadata, titles, technology and TLS certificate info."""

from __future__ import annotations

import html
import re
from typing import Any, Dict, List, Optional, Tuple

from ..checks.base import header_value
from ..requester import Requester, RequestError, Response
from ..scope import OutOfScopeError
from ..util import build_origin

STAGE = "fingerprint"
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_GENERATOR_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.IGNORECASE
)
_HTTPS_LEANING_PORTS = {443, 4443, 8443, 9443, 10443}


def extract_title(body: bytes) -> Optional[str]:
    text = body.decode("utf-8", errors="replace")
    match = _TITLE_RE.search(text)
    if not match:
        return None
    title = html.unescape(re.sub(r"\s+", " ", match.group(1)).strip())
    return title[:160] if title else None


def _scheme_candidates(scheme_hint: Optional[str], port: int) -> List[str]:
    if scheme_hint in ("http", "https"):
        other = "http" if scheme_hint == "https" else "https"
        return [scheme_hint, other]
    if port in _HTTPS_LEANING_PORTS:
        return ["https", "http"]
    return ["http", "https"]


def _extract_tech(headers: Any, server: Optional[str], powered_by: Optional[str], body: bytes) -> List[str]:
    tech: List[str] = []
    if server:
        tech.append(f"Server: {server}")
    if powered_by:
        tech.append(f"X-Powered-By: {powered_by}")
    for extra_header in ("Via", "X-AspNet-Version", "X-Generator"):
        value = header_value(headers, extra_header)
        if value:
            tech.append(f"{extra_header}: {value}")
    generator = _GENERATOR_RE.search(body.decode("utf-8", errors="replace"))
    if generator:
        tech.append(f"Generator: {generator.group(1)}")
    return tech


def _attempt(
    requester: Requester, scheme: str, host: str, port: int, path: str
) -> Tuple[Optional[Dict[str, Any]], Optional[str], Optional[Response]]:
    origin = build_origin(scheme, host, port)
    probe_url = origin + (path if path.startswith("/") else "/" + path) if path else origin + "/"
    try:
        response = requester.request("GET", probe_url, purpose=f"fingerprint:{scheme}")
    except (OutOfScopeError, RequestError) as exc:
        reason = exc.reason if isinstance(exc, OutOfScopeError) else str(exc)
        return None, f"{scheme}: refused: {reason}", None
    if response.error is not None or response.status is None:
        return None, f"{scheme}: {response.error}", response
    return {"origin": origin, "probe_url": probe_url, "response": response}, None, response


def run(state: Dict[str, Any], ctx: Any) -> None:
    requester: Requester = ctx.requester
    endpoints: List[Dict[str, Any]] = []
    failed: List[Dict[str, Any]] = []
    seen = set()

    for record in state["recon"].get("hosts", []):
        host = record["host"]
        for open_port in record.get("open_ports") or []:
            port = int(open_port["port"])
            candidates = _scheme_candidates(record.get("scheme_hint"), port)
            chosen: Optional[Dict[str, Any]] = None
            last_error: Optional[str] = None
            for scheme in candidates:
                attempt, error, _response = _attempt(
                    requester, scheme, host, port, record.get("path") or "/"
                )
                if attempt is not None:
                    chosen = attempt
                    chosen["scheme"] = scheme
                    break
                last_error = error or last_error
            if chosen is None:
                failed.append({"host": host, "port": port, "error": last_error or "no HTTP response"})
                continue

            response: Response = chosen["response"]
            scheme = chosen["scheme"]
            origin = chosen["origin"]
            probe_url = chosen["probe_url"]
            dedupe_key = (scheme, host, port, record.get("path") or "/")
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)

            headers = list(response.headers)
            server = header_value(headers, "Server")
            powered_by = header_value(headers, "X-Powered-By")
            title = extract_title(response.body)
            tech = _extract_tech(headers, server, powered_by, response.body)
            tls_data: Optional[Dict[str, Any]] = None
            if scheme == "https":
                try:
                    tls_data = requester.tls_info(host, port, purpose="fingerprint:tls")
                except Exception as exc:  # TLS info failure should not hide an HTTP fingerprint
                    tls_data = {"connected": False, "error": str(exc)}

            endpoint = {
                "target": record["target"],
                "host": host,
                "port": port,
                "scheme": scheme,
                "origin": origin,
                "path": record.get("path") or "/",
                "probe_url": probe_url,
                "status": response.status,
                "reason": response.reason,
                "title": title,
                "server": server,
                "powered_by": powered_by,
                "headers": headers,
                "tech": tech,
                "body_sha256": response.body_sha256,
                "body_bytes": response.body_bytes,
                "truncated": response.truncated,
                "resolved_ip": response.resolved_ip,
                "timestamp": response.timestamp,
                "tls": tls_data,
                "source_target": record["target"],
            }
            endpoints.append(endpoint)

    technologies: List[str] = []
    for endpoint in endpoints:
        for item in endpoint["tech"]:
            if item not in technologies:
                technologies.append(item)
    summary = {
        "web_endpoints": len(endpoints),
        "https_endpoints": sum(1 for endpoint in endpoints if endpoint["scheme"] == "https"),
        "endpoints": [
            {
                "url": endpoint["probe_url"],
                "status": endpoint["status"],
                "title": endpoint["title"],
                "server": endpoint["server"],
                "scheme": endpoint["scheme"],
                "tls_connected": bool((endpoint.get("tls") or {}).get("connected")),
            }
            for endpoint in endpoints
        ],
        "technologies": technologies,
        "failed_ports": failed,
    }
    state["fingerprint"] = {
        "endpoints": endpoints,
        "summary": summary,
        "failed_attempts": failed,
    }
    state["stage_summaries"][STAGE] = {
        "web_endpoints": len(endpoints),
        "https_endpoints": summary["https_endpoints"],
        "technologies": technologies,
        "non_http_open_ports": len(failed),
    }
