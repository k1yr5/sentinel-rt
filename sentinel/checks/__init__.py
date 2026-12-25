"""Check plugin registry.

Each plugin is a module exposing ``PLUGIN``. The order of ``PLUGINS`` is the
deterministic execution order and therefore the finding-ID order.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..requester import RequestError
from ..scope import OutOfScopeError
from . import banner, cors, creds, headers, listing, paths, ports, tls
from .base import CheckContext, Plugin, endpoint_url, header_value, header_values

PLUGINS: List[Plugin] = [
    headers.PLUGIN,
    paths.PLUGIN,
    listing.PLUGIN,
    banner.PLUGIN,
    cors.PLUGIN,
    tls.PLUGIN,
    creds.PLUGIN,
    ports.PLUGIN,
]
PLUGIN_BY_ID: Dict[str, Plugin] = {plugin.id: plugin for plugin in PLUGINS}


def list_plugins() -> List[Dict[str, Any]]:
    return [plugin.describe() for plugin in PLUGINS]


def get_plugin(plugin_id: str) -> Optional[Plugin]:
    return PLUGIN_BY_ID.get(plugin_id)


def run_checks(ctx: CheckContext) -> Tuple[List[Dict[str, Any]], List[str], List[Dict[str, str]]]:
    """Run every eligible plugin in registry order.

    Returns ``(findings, executed_ids, skipped)``. Findings do not yet have IDs.
    """
    findings: List[Dict[str, Any]] = []
    executed: List[str] = []
    skipped: List[Dict[str, str]] = []
    for plugin in PLUGINS:
        if plugin.requires_web and not ctx.web_endpoints:
            skipped.append({"plugin": plugin.id, "reason": "no web endpoints discovered"})
            continue
        if plugin.requires_creds and not ctx.creds:
            skipped.append({"plugin": plugin.id, "reason": "no credentials supplied (--creds)"})
            continue
        try:
            plugin_findings = plugin.run(ctx)
        except (OutOfScopeError, RequestError) as exc:
            # A refused probe path inside one plugin must not abort the whole run;
            # the requester has already logged the denial with its reason.
            detail = exc.reason if isinstance(exc, OutOfScopeError) else str(exc)
            skipped.append({"plugin": plugin.id, "reason": f"refused probe path: {detail}"})
            continue
        executed.append(plugin.id)
        findings.extend(plugin_findings)
    return findings, executed, skipped


__all__ = [
    "PLUGINS",
    "PLUGIN_BY_ID",
    "CheckContext",
    "Plugin",
    "endpoint_url",
    "get_plugin",
    "header_value",
    "header_values",
    "list_plugins",
    "run_checks",
]
