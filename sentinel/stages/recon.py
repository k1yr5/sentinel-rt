"""Recon stage: scoped DNS resolution, TCP connect scan with banners, reverse DNS."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Tuple

from ..requester import Requester
from ..scope import Endpoint, OutOfScopeError
from ..util import utc_now

STAGE = "recon"


def _scan_endpoint(requester: Requester, endpoint: Endpoint) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    record: Dict[str, Any] = {
        "target": endpoint.target_raw,
        "host": endpoint.host,
        "scheme_hint": endpoint.scheme_hint,
        "path": endpoint.path,
        "ports": list(endpoint.ports),
        "via_cidr": endpoint.via_cidr,
        "ips": [],
        "reverse_dns": None,
        "open_ports": [],
        "closed_ports": [],
        "refused": [],
    }
    refused: List[Dict[str, Any]] = []
    if not endpoint.ports:
        return record, refused

    first_port = endpoint.ports[0]
    try:
        auth = requester.resolve(endpoint.host, first_port, purpose="recon:dns")
    except OutOfScopeError as exc:
        refused.append(
            {
                "stage": STAGE,
                "target": endpoint.target_raw,
                "host": endpoint.host,
                "port": first_port,
                "reason": exc.reason,
            }
        )
        record["refused"].append({"port": first_port, "reason": exc.reason})
        return record, refused

    record["ips"] = list(auth.ips)
    try:
        record["reverse_dns"] = requester.reverse_lookup(
            auth.ip, endpoint.host, first_port, purpose="recon:reverse-dns"
        )
    except OutOfScopeError:
        # The refusal is already in the audit log; recon continues.
        record["reverse_dns"] = None

    for port in endpoint.ports:
        try:
            probe = requester.tcp_probe(endpoint.host, port, purpose="recon:tcp")
        except OutOfScopeError as exc:
            refused.append(
                {
                    "stage": STAGE,
                    "target": endpoint.target_raw,
                    "host": endpoint.host,
                    "port": port,
                    "reason": exc.reason,
                }
            )
            record["refused"].append({"port": port, "reason": exc.reason})
            continue
        if probe["connected"]:
            record["open_ports"].append(
                {
                    "port": port,
                    "banner": probe["banner"],
                    "banner_bytes": probe["banner_bytes"],
                    "banner_sha256": probe["banner_sha256"],
                    "resolved_ip": probe["resolved_ip"],
                    "elapsed_ms": probe["elapsed_ms"],
                }
            )
        else:
            record["closed_ports"].append({"port": port, "error": probe["error"]})
    return record, refused


def run(state: Dict[str, Any], ctx: Any) -> None:
    requester: Requester = ctx.requester
    endpoints = ctx.scope.endpoints()
    workers = max(1, min(int(ctx.scope.max_threads), len(endpoints) or 1))
    results: List[Tuple[Dict[str, Any], List[Dict[str, Any]]]] = []
    if workers > 1 and len(endpoints) > 1:
        # max_threads caps concurrent per-target discovery; result order is stable.
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="sentinel-recon") as pool:
            results = list(pool.map(lambda endpoint: _scan_endpoint(requester, endpoint), endpoints))
    else:
        results = [_scan_endpoint(requester, endpoint) for endpoint in endpoints]

    hosts: List[Dict[str, Any]] = []
    refused: List[Dict[str, Any]] = []
    for record, endpoint_refusals in results:
        hosts.append(record)
        refused.extend(endpoint_refusals)

    open_count = sum(len(record["open_ports"]) for record in hosts)
    summary = {
        "targets_in_scope": len(ctx.scope.targets_raw),
        "hosts_expanded": len(hosts),
        "hosts_resolved": sum(1 for record in hosts if record["ips"]),
        "open_ports": open_count,
        "open_endpoints": [
            f"{record['host']}:{entry['port']}"
            for record in hosts
            for entry in record["open_ports"]
        ],
        "refused": len(refused),
        "max_threads": int(ctx.scope.max_threads),
    }
    state["recon"] = {
        "hosts": hosts,
        "refused": refused,
        "summary": summary,
        "completed_at": utc_now(),
    }
    state["stage_summaries"]["recon"] = dict(summary)
