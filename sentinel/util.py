"""Small shared helpers used across sentinel-rt."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalize_host(host: str) -> str:
    """Normalise a hostname or IP literal for comparison and DNS pinning."""
    if host is None:
        raise ValueError("host is required")
    value = str(host).strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if "%" in value and ":" in value:
        # Strip an IPv6 zone identifier; it is not meaningful for scope checks.
        value = value.split("%", 1)[0]
    value = value.rstrip(".").lower()
    if not value:
        raise ValueError("host is empty")
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    try:
        return value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return value


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def bracket_host(host: str) -> str:
    host = normalize_host(host)
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def format_host_port(host: str, port: int) -> str:
    return f"{bracket_host(host)}:{int(port)}"


def build_origin(scheme: str, host: str, port: int) -> str:
    """Build an origin with an explicit port, e.g. http://127.0.0.1:8088."""
    scheme = scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported scheme: {scheme}")
    return f"{scheme}://{format_host_port(host, port)}"


def safe_text(data: bytes, encoding: str = "utf-8") -> str:
    return data.decode(encoding, errors="replace")


def preview_text(data: bytes, limit: int = 400) -> str:
    text = safe_text(data)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def write_json(path: Path, value: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(value, indent=2, ensure_ascii=False, sort_keys=False)
    # Always write LF newlines so artifact hashes are stable across platforms.
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text + "\n")


def read_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def strip_secret_keys(value: Any) -> Any:
    """Recursively remove fields that must never be written to artifacts.

    Keys named ``secret_body_obj`` or beginning with an underscore are treated
    as in-memory-only. This is how default credentials are kept out of reports.
    """
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if key == "secret_body_obj" or str(key).startswith("_"):
                continue
            cleaned[key] = strip_secret_keys(item)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [strip_secret_keys(item) for item in value]
    return value


def truncate(text: Optional[str], limit: int) -> Optional[str]:
    if text is None:
        return None
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 3)] + "..."
