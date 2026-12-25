"""Dangerous open port mapping with rationale for each service."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from ..findings import make_finding
from ..util import format_host_port
from .base import CheckContext, Plugin

PLUGIN_ID = "exposed-dangerous-ports"

# port -> (service, title, vector, rationale)
DANGEROUS_PORTS: Dict[int, Tuple[str, str, str, str]] = {
    21: (
        "FTP",
        "FTP service exposed (port 21)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "FTP authenticates and transfers data in cleartext and is often configured with anonymous access. Exposure enables credential sniffing and data enumeration.",
    ),
    23: (
        "Telnet",
        "Telnet service exposed (port 23)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Telnet sends credentials and session data unencrypted. An exposed Telnet daemon is a high-risk management surface and should be replaced by SSH.",
    ),
    445: (
        "SMB",
        "SMB file-sharing service exposed (port 445)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "SMB should almost never be reachable from untrusted networks. Exposed SMB enables share enumeration, relay attacks and exploitation of unpatched Windows/Samba stacks.",
    ),
    1433: (
        "Microsoft SQL Server",
        "Microsoft SQL Server exposed (port 1433)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Directly reachable database ports expand the attack surface to brute force, weak credentials and database-specific exploits. Databases normally belong on a private network.",
    ),
    2375: (
        "Docker Engine API (unencrypted)",
        "Docker Engine API exposed (port 2375)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "The Docker API on 2375 is unauthenticated and unencrypted by design. Anyone who can reach it can start privileged containers and take over the host.",
    ),
    3306: (
        "MySQL",
        "MySQL database exposed (port 3306)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "A database port reachable from untrusted networks can be attacked with credential brute force, protocol downgrade or known database vulnerabilities. Restrict it to application hosts.",
    ),
    3389: (
        "RDP",
        "Remote Desktop service exposed (port 3389)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Exposed RDP is a frequent ransomware entry point. Brute force, credential stuffing and pre-auth RDP vulnerabilities become directly reachable.",
    ),
    5432: (
        "PostgreSQL",
        "PostgreSQL database exposed (port 5432)",
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Publicly reachable PostgreSQL instances are probed for weak or default passwords and unpatched extensions. Restrict access with network controls.",
    ),
    5900: (
        "VNC",
        "VNC remote desktop exposed (port 5900)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "VNC often runs with weak or no authentication and has no transport encryption by default. Exposure can lead to interactive desktop access.",
    ),
    6379: (
        "Redis",
        "Redis service exposed (port 6379)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Redis is designed for trusted networks and frequently has no authentication. Reachable Redis can expose cached sessions and data, and may allow configuration rewrites or command execution.",
    ),
    9200: (
        "Elasticsearch HTTP",
        "Elasticsearch HTTP API exposed (port 9200)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Elasticsearch clusters are commonly deployed without authentication. An open HTTP API can expose or modify indices and cluster metadata.",
    ),
    11211: (
        "Memcached",
        "Memcached service exposed (port 11211)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "Memcached has no authentication. Exposed instances leak cached application data and can be abused for amplification attacks.",
    ),
    27017: (
        "MongoDB",
        "MongoDB database exposed (port 27017)",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "MongoDB instances have historically shipped without authentication. A reachable database port risks bulk data theft, tampering and ransomware-style deletion.",
    ),
}


def run(ctx: CheckContext) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen = set()
    for record in ctx.host_records:
        host = record["host"]
        for open_port in record.get("open_ports") or []:
            port = int(open_port["port"])
            if port not in DANGEROUS_PORTS:
                continue
            key = (host, port)
            if key in seen:
                continue
            seen.add(key)
            service, title, vector, rationale = DANGEROUS_PORTS[port]
            banner = open_port.get("banner") or ""
            target = format_host_port(host, port)
            banner_note = f" Banner captured: {banner[:120]!r}." if banner else " No banner was sent before the probe timed out."
            findings.append(
                make_finding(
                    plugin=PLUGIN_ID,
                    title=title,
                    vector=vector,
                    description=(
                        f"A TCP connect to {target} succeeded from the assessment host, mapping to "
                        f"{service}.{banner_note} This finding is based on reachability; the service "
                        "was not brute-forced or exploited."
                    ),
                    rationale=rationale,
                    target=target,
                    remediation=(
                        f"Remove public reachability for {service} (port {port}). Bind it to loopback or a "
                        "private interface, restrict access with firewall/security-group rules or a VPN, "
                        "and require strong authentication and patching."
                    ),
                    details={
                        "port": port,
                        "service": service,
                        "banner": banner,
                        "banner_sha256": open_port.get("banner_sha256"),
                        "resolved_ip": open_port.get("resolved_ip") or record.get("ips", [None])[0],
                    },
                    proof={
                        "type": "tcp",
                        "host": host,
                        "port": port,
                        "confirm": {"kind": "tcp_open"},
                    },
                )
            )
    return findings


PLUGIN = Plugin(
    id=PLUGIN_ID,
    name="Dangerous open ports",
    description="Maps open TCP ports (21, 23, 445, 3389, 6379, 27017, 9200 and more) to findings with service-specific rationale.",
    run=run,
    requires_web=False,
)
