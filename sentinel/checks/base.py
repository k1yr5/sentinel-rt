"""Check plugin context, registry types and shared HTTP helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..requester import Response
from ..scope import Scope


@dataclass
class CheckContext:
    scope: Scope
    requester: Any
    state: Dict[str, Any]
    creds: List[Tuple[str, str]] = field(default_factory=list)
    creds_endpoint: str = "/api/login"
    web_endpoints: List[Dict[str, Any]] = field(default_factory=list)
    host_records: List[Dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class Plugin:
    id: str
    name: str
    description: str
    run: Callable[[CheckContext], List[Dict[str, Any]]]
    requires_web: bool = True
    requires_creds: bool = False

    def describe(self) -> Dict[str, Any]:
        if self.requires_web and self.requires_creds:
            requires = "web endpoints + --creds"
        elif self.requires_web:
            requires = "web endpoints"
        elif self.requires_creds:
            requires = "--creds"
        else:
            requires = "recon results"
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "requires": requires,
            "requires_web": self.requires_web,
            "requires_creds": self.requires_creds,
        }


def header_values(headers: Any, name: str) -> List[str]:
    """Case-insensitive header lookup supporting dicts and pair sequences."""
    wanted = name.lower()
    values: List[str] = []
    if headers is None:
        return values
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == wanted and value is not None:
                values.append(str(value))
        return values
    for pair in headers:
        if not pair:
            continue
        key, value = pair[0], pair[1]
        if str(key).lower() == wanted and value is not None:
            values.append(str(value))
    return values


def header_value(headers: Any, name: str) -> Optional[str]:
    values = header_values(headers, name)
    return values[0] if values else None


def endpoint_url(origin: str, path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return origin.rstrip("/") + path


def response_text_lower(response: Response) -> str:
    return response.text().lower()


def response_is_ok(response: Response) -> bool:
    return response.error is None and response.status is not None and 200 <= response.status < 300
