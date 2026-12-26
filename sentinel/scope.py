"""Scope engine: allow/deny rules for every host, resolved IP and port.

Design invariants
-----------------
* Loopback is never allowed implicitly. It must appear in ``targets`` (or a
  CIDR / URL target that covers it).
* Every resolved address for a host must be covered by an allow rule. Mixing
  an in-scope address and an out-of-scope address causes a refusal.
* Exclusions always win, whether written as host, host:port, IP, CIDR or URL.
  Hostname exclusions are also matched against the exclusion's resolved IPs.
* A URL target authorises its host and port (explicit or 80/443 from the
  scheme); its scheme and path are fingerprinting hints. Paths are scanned on
  that authorized origin only.
* ``authorized_by`` is enforced by :meth:`Scope.validate_for_run` before the
  CLI creates a run or opens a socket.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import socket
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .util import is_ip, normalize_host

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_PORTS = [80, 443]
DEFAULT_RATE_LIMIT = 5.0
DEFAULT_MAX_THREADS = 4
DEFAULT_TIMEOUT = 5.0
DEFAULT_MAX_BYTES = 131072
DEFAULT_MAX_HOSTS = 256


class ScopeError(Exception):
    """Malformed scope configuration or an authorization-gate failure."""


class OutOfScopeError(ScopeError):
    """A network operation was refused by the scope engine."""

    def __init__(self, host: str, port: Optional[int], reason: str) -> None:
        self.host = host
        self.port = port
        self.reason = reason
        target = host if port is None else f"{host}:{port}"
        super().__init__(f"DENIED {target}: {reason}")


@dataclass(frozen=True)
class Rule:
    raw: str
    kind: str  # host | url | cidr
    host: Optional[str] = None
    network: Optional[IPNetwork] = None
    ip: Optional[IPAddress] = None
    port: Optional[int] = None
    scheme: Optional[str] = None
    path: Optional[str] = None
    explicit_port: bool = False

    def describe(self) -> str:
        return self.raw


@dataclass(frozen=True)
class Authorization:
    host: str
    port: int
    ips: Tuple[str, ...]
    ip: str
    allowed_by: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "resolved_ip": self.ip,
            "resolved_ips": list(self.ips),
            "allowed_by": list(self.allowed_by),
        }


@dataclass(frozen=True)
class Endpoint:
    """A host + port to probe, with an optional URL scheme/path hint."""

    target_raw: str
    host: str
    ports: Tuple[int, ...]
    scheme_hint: Optional[str] = None
    path: str = ""
    via_cidr: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target_raw,
            "host": self.host,
            "ports": list(self.ports),
            "scheme_hint": self.scheme_hint,
            "path": self.path,
            "via_cidr": self.via_cidr,
        }


def _is_finite_positive(value: Any) -> bool:
    """True for a finite positive int/float, without OverflowError on huge ints."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return False
    return math.isfinite(number) and number > 0


def _validate_port(value: Any, label: str = "port") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ScopeError(f"{label} must be an integer between 1 and 65535, got {value!r}")
    if not 1 <= value <= 65535:
        raise ScopeError(f"{label} must be between 1 and 65535, got {value}")
    return value


def split_host_port(entry: str) -> Tuple[str, Optional[int]]:
    """Split ``host``, ``host:port``, ``[v6]:port`` or bare IPv6 literal."""
    text = entry.strip()
    if not text:
        raise ScopeError("empty host entry in scope")
    bracket = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", text)
    if bracket:
        host = normalize_host(bracket.group(1))
        port = _validate_port(int(bracket.group(2)), "port") if bracket.group(2) else None
        return host, port
    if text.count(":") == 1:
        host_part, port_part = text.rsplit(":", 1)
        if not host_part:
            raise ScopeError(f"invalid host:port entry {entry!r}")
        if not port_part.isdigit():
            raise ScopeError(f"invalid port in entry {entry!r}")
        return normalize_host(host_part), _validate_port(int(port_part), "port")
    try:
        ipaddress.ip_address(text)
        return normalize_host(text), None
    except ValueError:
        pass
    if ":" in text:
        raise ScopeError(f"invalid IPv6 literal in scope entry {entry!r}")
    if "/" in text or " " in text or any(ch in text for ch in "\t\r\n"):
        raise ScopeError(f"invalid scope entry {entry!r}")
    return normalize_host(text), None


def validate_url_path(path: Any, label: str = "URL path") -> str:
    """Validate an HTTP request path (shared by scope URLs, wordlists and creds endpoint)."""
    if not isinstance(path, str) or not path:
        raise ScopeError(f"{label} must be a non-empty string")
    if not path.startswith("/"):
        raise ScopeError(f"{label} must start with '/'")
    if path.startswith("//"):
        raise ScopeError(f"{label} must not begin with '//'")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ScopeError(f"{label} contains whitespace or control characters")
    return path


# Characters that render as blank or carry no visible authorization content.
# Cf/Cc/Zs/Zl/Zp/Mn/Me plus well-known fillers (Hangul fillers, braille blank,
# soft hyphen). Ordinary names, letters, digits and punctuation all pass.
_INVISIBLE_AUTH_CHARS = {"\u00ad", "\u115f", "\u1160", "\u2800", "\u3164", "\uffa0"}


def _has_visible_authorization(value: str) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    for ch in value:
        if ch.isspace():
            continue
        category = unicodedata.category(ch)
        if category in {"Cf", "Cc", "Cs", "Co", "Cn", "Zs", "Zl", "Zp", "Mn", "Me"}:
            continue
        if ch in _INVISIBLE_AUTH_CHARS:
            continue
        normalized = unicodedata.normalize("NFKC", ch)
        if not normalized.strip():
            continue
        return True
    return False


def _safe_json_loads(text: str) -> Any:
    """json.loads with clean ScopeError wrapping for depth, size and syntax errors.

    Numeric finiteness is validated by the Scope fields that consume numbers
    (rate_limit, timeout) so callers get a field-specific error and the run
    gate refuses invalid values before any socket is opened.
    """
    try:
        return json.loads(text)
    except ScopeError:
        raise
    except RecursionError as exc:
        raise ScopeError("JSON nesting is too deep") from exc
    except MemoryError as exc:
        raise ScopeError("JSON document is too large to parse") from exc
    except json.JSONDecodeError as exc:
        raise ScopeError(f"invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}") from exc
    except ValueError as exc:
        raise ScopeError(f"invalid JSON value: {exc}") from exc


def parse_rule(entry: Any) -> Rule:
    if not isinstance(entry, str) or not entry.strip():
        raise ScopeError(f"scope entries must be non-empty strings, got {entry!r}")
    raw = entry.strip()

    if "://" in raw:
        from urllib.parse import urlsplit

        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
            raise ScopeError(f"URL scope entry contains whitespace or control characters: {raw!r}")
        try:
            parsed = urlsplit(raw)
            port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"invalid URL in scope: {raw!r}: {exc}") from exc
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ScopeError(f"unsupported URL scheme in scope (http/https only): {raw!r}")
        if parsed.username or parsed.password:
            raise ScopeError(f"credentials are not allowed in scope URLs: {raw!r}")
        if not parsed.hostname:
            raise ScopeError(f"URL scope entry has no host: {raw!r}")
        host = normalize_host(parsed.hostname)
        default = 80 if scheme == "http" else 443
        port = _validate_port(port if port is not None else default, "URL port")
        path = validate_url_path(parsed.path or "/", "URL path")
        ip_obj: Optional[IPAddress] = None
        if is_ip(host):
            ip_obj = ipaddress.ip_address(host)
        return Rule(
            raw=raw,
            kind="url",
            host=host,
            ip=ip_obj,
            port=port,
            scheme=scheme,
            path=path,
            explicit_port=parsed.port is not None,
        )

    if "/" in raw and " " not in raw:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise ScopeError(f"invalid CIDR in scope: {raw!r}: {exc}") from exc
        return Rule(raw=raw, kind="cidr", network=network)

    host, port = split_host_port(raw)
    ip_obj = ipaddress.ip_address(host) if is_ip(host) else None
    return Rule(
        raw=raw,
        kind="host",
        host=host,
        ip=ip_obj,
        port=port,
        explicit_port=port is not None,
    )


_YAML_DOUBLE_ESCAPES = {
    "0": "\x00",
    "a": "\x07",
    "b": "\x08",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\x0b",
    "f": "\x0c",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\x85",
    "_": "\xa0",
    "L": "\u2028",
    "P": "\u2029",
}


def _strip_yaml_comment(line: str) -> str:
    out: List[str] = []
    quote: Optional[str] = None
    last_sig: Optional[str] = None
    index = 0
    length = len(line)
    while index < length:
        ch = line[index]
        if quote == '"':
            out.append(ch)
            if ch == "\\" and index + 1 < length:
                out.append(line[index + 1])
                index += 2
                continue
            if ch == '"':
                quote = None
                last_sig = '"'
            index += 1
            continue
        if quote == "'":
            out.append(ch)
            if ch == "'":
                if index + 1 < length and line[index + 1] == "'":
                    out.append("'")
                    index += 2
                    continue
                quote = None
                last_sig = "'"
            index += 1
            continue
        if ch == "#" and (index == 0 or line[index - 1].isspace()):
            break
        # Quotes only open a quoted scalar at a value position; an apostrophe
        # inside a plain scalar (Don't) is an ordinary character.
        if ch in ("'", '"') and (last_sig is None or last_sig in ":-,[{"):
            quote = ch
        elif not ch.isspace():
            last_sig = ch
        out.append(ch)
        index += 1
    return "".join(out).rstrip()


def _unescape_double_quoted(body: str, lineno: int) -> str:
    out: List[str] = []
    index = 0
    length = len(body)
    while index < length:
        ch = body[index]
        if ch != "\\":
            out.append(ch)
            index += 1
            continue
        if index + 1 >= length:
            raise ScopeError(f"dangling escape in quoted value on line {lineno}")
        code = body[index + 1]
        if code in _YAML_DOUBLE_ESCAPES:
            out.append(_YAML_DOUBLE_ESCAPES[code])
            index += 2
            continue
        width = {"x": 2, "u": 4, "U": 8}.get(code)
        if width is None:
            raise ScopeError(f"invalid escape \\{code} in quoted value on line {lineno}")
        digits = body[index + 2 : index + 2 + width]
        if len(digits) != width or any(c not in "0123456789abcdefABCDEF" for c in digits):
            raise ScopeError(f"invalid escape \\{code}{digits} in quoted value on line {lineno}")
        value = int(digits, 16)
        if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
            raise ScopeError(f"escape \\{code}{digits} is not a valid Unicode scalar value on line {lineno}")
        out.append(chr(value))
        index += 2 + width
    return "".join(out)


def _yaml_scalar(text: str, lineno: int) -> Any:
    value = text.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        if len(value) < 2 or value[-1] != value[0]:
            raise ScopeError(f"unterminated quoted value on line {lineno}")
        if value[0] == "'":
            return value[1:-1].replace("''", "'")
        return _unescape_double_quoted(value[1:-1], lineno)
    if value.startswith("["):
        try:
            parsed = _safe_json_loads(value)
        except ScopeError as exc:
            raise ScopeError(f"invalid inline list on line {lineno}: {exc}") from exc
        if not isinstance(parsed, list):
            raise ScopeError(f"expected a list on line {lineno}")
        return parsed
    lowered = value.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered in ("null", "~"):
        return None
    if re.fullmatch(r"[-+]?\d+", value):
        return int(value)
    if re.fullmatch(r"[-+]?(?:\d+\.\d*|\.\d+)(?:[eE][-+]?\d+)?", value):
        return float(value)
    return value


def parse_yaml_lite(text: str) -> Dict[str, Any]:
    """Parse the small YAML subset accepted as a convenience scope format.

    Supports top-level ``key: value`` pairs and block lists of scalars. It is
    intentionally not a general YAML implementation; JSON is the canonical
    scope format.
    """
    result: Dict[str, Any] = {}
    current_list_key: Optional[str] = None
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = _strip_yaml_comment(raw)
        if not line.strip():
            continue
        stripped = line.lstrip()
        # Optional document markers at column 0 (``---`` to open, ``...`` to close).
        if not line[:1].isspace() and stripped in ("---", "..."):
            current_list_key = None
            continue
        if stripped.startswith("-") and (len(stripped) == 1 or stripped[1].isspace() or stripped[1] == "-"):
            # Block list items may be indented under their key or sit at column
            # 0: YAML calls the column-0 form an indentless sequence, and
            # PyYAML's default block style emits it.
            if current_list_key is not None:
                item = stripped[1:].strip()
                if not item:
                    raise ScopeError(f"empty list item on line {lineno}")
                result[current_list_key].append(_yaml_scalar(item, lineno))
                continue
            raise ScopeError(f"list item without a preceding key on line {lineno}")
        if line[:1].isspace():
            raise ScopeError(f"unsupported indentation on line {lineno}")
        if ":" not in stripped:
            raise ScopeError(f"expected 'key: value' on line {lineno}")
        key, rest = stripped.split(":", 1)
        key = key.strip()
        rest = rest.strip()
        if not key:
            raise ScopeError(f"empty key on line {lineno}")
        if rest == "":
            result[key] = []
            current_list_key = key
        else:
            result[key] = _yaml_scalar(rest, lineno)
            current_list_key = None
    return result


def parse_scope_text(text: str) -> Dict[str, Any]:
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{"):
        data = _safe_json_loads(text)
        if not isinstance(data, dict):
            raise ScopeError("scope file must contain a JSON object")
        return data
    data = parse_yaml_lite(text.lstrip("\ufeff"))
    if not isinstance(data, dict) or not data:
        raise ScopeError("scope file is empty or not an object")
    return data


def _resolve_host(host: str, port: int) -> Tuple[IPAddress, ...]:
    try:
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError) as exc:
        raise OutOfScopeError(host, port, f"DNS resolution failed: {exc}") from exc
    addresses: List[IPAddress] = []
    seen = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            address = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if address not in seen:
            seen.add(address)
            addresses.append(address)
    if not addresses:
        raise OutOfScopeError(host, port, "DNS resolution returned no usable addresses")
    # Prefer IPv4: on Windows a refused IPv6 loopback connect can stall for ~2s,
    # which would otherwise delay every request to a dual-stack "localhost".
    # All returned addresses are still scope-checked, and the requester falls
    # back to the remaining addresses if the preferred one refuses the connection.
    addresses.sort(key=lambda address: 0 if address.version == 4 else 1)
    return tuple(addresses)


def _rule_matches_host(rule: Rule, host: str) -> bool:
    return rule.host is not None and rule.host == host


def _rule_matches_ip(rule: Rule, address: IPAddress) -> bool:
    if rule.network is not None:
        return address in rule.network
    if rule.ip is not None:
        return address == rule.ip
    return False


def _rule_matches_port(rule: Rule, port: int) -> bool:
    return rule.port is None or rule.port == port


def _dedupe(items: Iterable[str]) -> List[str]:
    seen = set()
    result: List[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


class Scope:
    """Parsed, immutable scope configuration."""

    def __init__(
        self,
        data: Dict[str, Any],
        source_path: Optional[str] = None,
        _defer_numeric_errors: bool = False,
    ) -> None:
        if not isinstance(data, dict):
            raise ScopeError("scope must be an object")
        self.source_path = source_path
        self._config_errors: List[str] = []
        raw_targets = data.get("targets")
        if not isinstance(raw_targets, list) or not raw_targets:
            raise ScopeError("scope field 'targets' must be a non-empty list of hosts, CIDRs or URLs")
        raw_excludes = data.get("exclude", [])
        if raw_excludes is None:
            raw_excludes = []
        if not isinstance(raw_excludes, list):
            raise ScopeError("scope field 'exclude' must be a list")
        self.targets_raw: List[str] = [str(item).strip() for item in raw_targets]
        self.exclude_raw: List[str] = [str(item).strip() for item in raw_excludes]
        self.allow_rules: List[Rule] = [parse_rule(item) for item in raw_targets]
        self.exclude_rules: List[Rule] = [parse_rule(item) for item in raw_excludes]
        self._target_rules: List[Tuple[str, Rule]] = list(zip(self.targets_raw, self.allow_rules))

        raw_ports = data.get("ports", DEFAULT_PORTS)
        if not isinstance(raw_ports, list) or not raw_ports:
            raise ScopeError("scope field 'ports' must be a non-empty list of integers")
        ports: List[int] = []
        for port in raw_ports:
            _validate_port(port, "ports[]")
            if port not in ports:
                ports.append(port)
        self.ports: List[int] = ports

        raw_rate = data.get("rate_limit", DEFAULT_RATE_LIMIT)
        rate_error = "scope field 'rate_limit' must be a finite positive number (requests/second)"
        if not _is_finite_positive(raw_rate):
            is_numeric = isinstance(raw_rate, (int, float)) and not isinstance(raw_rate, bool)
            if _defer_numeric_errors and is_numeric:
                # Deferred from from_file: Refused by validate_for_run() before a run.
                self._config_errors.append(rate_error)
                raw_rate = DEFAULT_RATE_LIMIT
            else:
                raise ScopeError(rate_error)
        self.rate_limit: float = float(raw_rate)

        raw_threads = data.get("max_threads", DEFAULT_MAX_THREADS)
        if isinstance(raw_threads, bool) or not isinstance(raw_threads, int) or not 1 <= raw_threads <= 64:
            raise ScopeError("scope field 'max_threads' must be an integer between 1 and 64")
        self.max_threads: int = raw_threads

        raw_timeout = data.get("timeout", DEFAULT_TIMEOUT)
        timeout_error = "scope field 'timeout' must be a finite positive number of seconds"
        if not _is_finite_positive(raw_timeout):
            is_numeric = isinstance(raw_timeout, (int, float)) and not isinstance(raw_timeout, bool)
            if _defer_numeric_errors and is_numeric:
                # Deferred from from_file: Refused by validate_for_run() before a run.
                self._config_errors.append(timeout_error)
                raw_timeout = DEFAULT_TIMEOUT
            else:
                raise ScopeError(timeout_error)
        self.timeout: float = float(raw_timeout)

        raw_max_bytes = data.get("max_bytes", DEFAULT_MAX_BYTES)
        if isinstance(raw_max_bytes, bool) or not isinstance(raw_max_bytes, int) or raw_max_bytes < 256:
            raise ScopeError("scope field 'max_bytes' must be an integer >= 256")
        self.max_bytes: int = raw_max_bytes

        raw_max_hosts = data.get("max_hosts", DEFAULT_MAX_HOSTS)
        if isinstance(raw_max_hosts, bool) or not isinstance(raw_max_hosts, int) or not 1 <= raw_max_hosts <= 65536:
            raise ScopeError("scope field 'max_hosts' must be an integer between 1 and 65536")
        self.max_hosts: int = raw_max_hosts

        raw_authorized = data.get("authorized_by", "")
        if raw_authorized is None:
            raw_authorized = ""
        if not isinstance(raw_authorized, str):
            raise ScopeError("scope field 'authorized_by' must be a string")
        self.authorized_by: str = raw_authorized.strip()
        self.engagement: Any = data.get("engagement", "")
        if isinstance(self.engagement, str):
            self.engagement = self.engagement.strip()

    # ------------------------------------------------------------------ loading
    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        file_path = Path(path)
        if not file_path.exists():
            raise ScopeError(f"scope file not found: {file_path}")
        try:
            text = file_path.read_text(encoding="utf-8-sig")
        except UnicodeError as exc:
            raise ScopeError(f"cannot read scope file {file_path}: file is not valid UTF-8") from exc
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {file_path}: {exc}") from exc
        except RecursionError as exc:
            raise ScopeError(f"cannot read scope file {file_path}: content is too deeply nested") from exc
        try:
            data = parse_scope_text(text)
        except ScopeError as exc:
            raise ScopeError(f"{file_path}: {exc}") from exc
        except (RecursionError, MemoryError, ValueError) as exc:
            raise ScopeError(f"{file_path}: scope file could not be parsed ({exc.__class__.__name__})") from exc
        # Non-finite numeric fields are recorded on the Scope and rejected by
        # validate_for_run() (the CLI calls it before any run directory or socket).
        return cls(data, source_path=str(path), _defer_numeric_errors=True)

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source_path: Optional[str] = None) -> "Scope":
        return cls(data, source_path=source_path)

    # ------------------------------------------------------------- enforcement
    def validate_for_run(self) -> None:
        if self._config_errors:
            raise ScopeError("Invalid scope configuration: " + "; ".join(self._config_errors))
        if not _has_visible_authorization(self.authorized_by):
            raise ScopeError(
                "Authorization gate refused: scope field 'authorized_by' is missing or empty. "
                "Name the person or engagement that authorized this assessment before running."
            )

    def _allow_matches(self, host: str, address: IPAddress, port: int) -> List[Rule]:
        return [
            rule
            for rule in self.allow_rules
            if _rule_matches_port(rule, port)
            and (_rule_matches_host(rule, host) or _rule_matches_ip(rule, address))
        ]

    def _exclusion_for(self, host: str, addresses: Sequence[IPAddress], port: int) -> Optional[str]:
        for rule in self.exclude_rules:
            if not _rule_matches_port(rule, port):
                continue
            if _rule_matches_host(rule, host):
                return rule.raw
            if any(_rule_matches_ip(rule, address) for address in addresses):
                return rule.raw
            # A hostname exclusion also blocks targets resolving to the same IP.
            if rule.kind in ("host", "url") and rule.host and not is_ip(rule.host):
                try:
                    excluded_addresses = _resolve_host(rule.host, port)
                except OutOfScopeError:
                    excluded_addresses = ()
                if any(address in excluded_addresses for address in addresses):
                    return rule.raw
        return None

    def check_host(self, host: str, port: int) -> Authorization:
        """Return an Authorization or raise OutOfScopeError with a reason."""
        try:
            normalized = normalize_host(host)
        except (ValueError, TypeError) as exc:
            raise OutOfScopeError(str(host), port, f"invalid host: {exc}") from exc
        _validate_port(port, "port")
        if not self.allow_rules:
            raise OutOfScopeError(normalized, port, "scope has no allow rules")

        addresses = _resolve_host(normalized, port)

        excluded_by = self._exclusion_for(normalized, addresses, port)
        if excluded_by is not None:
            raise OutOfScopeError(
                normalized,
                port,
                f"address or host is excluded by rule {excluded_by!r} (exclusions always win)",
            )

        allowed_by: List[str] = []
        for address in addresses:
            matches = self._allow_matches(normalized, address, port)
            if not matches:
                raise OutOfScopeError(
                    normalized,
                    port,
                    f"resolved address {address} is not covered by any allow rule for port {port}",
                )
            allowed_by.extend(rule.raw for rule in matches)

        return Authorization(
            host=normalized,
            port=port,
            ips=tuple(str(address) for address in addresses),
            ip=str(addresses[0]),
            allowed_by=tuple(_dedupe(allowed_by)),
        )

    def is_allowed(self, host: str, port: int) -> Tuple[bool, str]:
        """Non-raising convenience wrapper used in tests and tooling."""
        try:
            self.check_host(host, port)
            return True, "allowed"
        except ScopeError as exc:
            return False, str(exc)

    # -------------------------------------------------------------- expansion
    @staticmethod
    def _network_host_count(network: IPNetwork) -> int:
        if isinstance(network, ipaddress.IPv4Network):
            if network.prefixlen >= 31:
                return network.num_addresses
            return network.num_addresses - 2
        if network.prefixlen == 128:
            return 1
        if network.prefixlen == 127:
            return 2
        return network.num_addresses - 1

    def endpoints(self) -> List[Endpoint]:
        """Expand scope targets into host/port endpoints without network I/O."""
        endpoints: List[Endpoint] = []
        seen = set()
        total_cidr_hosts = 0

        def add(endpoint: Endpoint) -> None:
            key = (endpoint.host, endpoint.ports, endpoint.scheme_hint, endpoint.path)
            if key not in seen:
                seen.add(key)
                endpoints.append(endpoint)

        for raw, rule in self._target_rules:
            if rule.kind == "url":
                path = rule.path or "/"
                add(
                    Endpoint(
                        target_raw=raw,
                        host=rule.host or "",
                        ports=(rule.port if rule.port is not None else (80 if rule.scheme == "http" else 443),),
                        scheme_hint=rule.scheme,
                        path=path,
                    )
                )
            elif rule.kind == "cidr":
                assert rule.network is not None
                count = self._network_host_count(rule.network)
                total_cidr_hosts += count
                if total_cidr_hosts > self.max_hosts:
                    raise ScopeError(
                        f"CIDR target {raw!r} expands beyond scope max_hosts={self.max_hosts} "
                        f"({total_cidr_hosts} hosts). Narrow the CIDR or raise max_hosts explicitly."
                    )
                for address in rule.network.hosts():
                    add(
                        Endpoint(
                            target_raw=raw,
                            host=str(address),
                            ports=tuple(self.ports),
                            via_cidr=True,
                        )
                    )
            else:
                ports = (rule.port,) if rule.explicit_port and rule.port is not None else tuple(self.ports)
                add(
                    Endpoint(
                        target_raw=raw,
                        host=rule.host or "",
                        ports=ports,
                    )
                )
        return endpoints

    # ---------------------------------------------------------------- metadata
    def metadata(self) -> Dict[str, Any]:
        return {
            "source": self.source_path,
            "targets": list(self.targets_raw),
            "exclude": list(self.exclude_raw),
            "ports": list(self.ports),
            "rate_limit": self.rate_limit,
            "max_threads": self.max_threads,
            "timeout": self.timeout,
            "max_bytes": self.max_bytes,
            "max_hosts": self.max_hosts,
            "authorized_by": self.authorized_by,
            "engagement": self.engagement,
        }

    def describe(self) -> str:
        """Short human-readable summary of rules, used in logs and errors."""
        allowed = ", ".join(rule.raw for rule in self.allow_rules)
        denied = ", ".join(rule.raw for rule in self.exclude_rules) or "none"
        return f"allow=[{allowed}] exclude=[{denied}] ports={self.ports}"


def quick_scope(target: str, ports_spec: Optional[str] = None) -> Scope:
    """Build an in-memory scope for ``sentinel scan <target> --ports ...``.

    The quick-scan path still runs every operation through the same Scope and
    Requester enforcement. No exclusion is implied; the operator must provide
    the target explicitly on the command line.
    """
    from urllib.parse import urlsplit

    raw = (target or "").strip()
    if not raw:
        raise ScopeError("scan target is required")
    ports: Optional[List[int]] = None
    if ports_spec:
        ports = []
        for piece in str(ports_spec).split(","):
            piece = piece.strip()
            if not piece:
                continue
            if not piece.isdigit():
                raise ScopeError(f"invalid port {piece!r} in --ports (expected comma-separated integers)")
            port = _validate_port(int(piece), "--ports")
            if port not in ports:
                ports.append(port)
        if not ports:
            raise ScopeError("--ports did not contain any ports")

    targets: List[str]
    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() not in ("http", "https"):
            raise ScopeError("scan URL target must use http:// or https://")
        if parsed.username or parsed.password:
            raise ScopeError("scan target URL must not contain credentials")
        if not parsed.hostname:
            raise ScopeError("scan target URL has no host")
        try:
            url_port = parsed.port
        except ValueError as exc:
            raise ScopeError(f"invalid port in scan target: {exc}") from exc
        url_port = url_port if url_port is not None else (443 if parsed.scheme.lower() == "https" else 80)
        if ports is None:
            targets = [raw]
            ports = [url_port]
        elif ports == [url_port]:
            targets = [raw]
        else:
            targets = [normalize_host(parsed.hostname)]
    else:
        host, explicit_port = split_host_port(raw)
        if ports is None:
            ports = [explicit_port] if explicit_port is not None else list(DEFAULT_PORTS)
        if explicit_port is not None and not ports_spec:
            targets = [f"{host}:{explicit_port}" if not is_ip(host) or ":" not in host else f"[{host}]:{explicit_port}"]
        else:
            targets = [host]

    data: Dict[str, Any] = {
        "targets": targets,
        "exclude": [],
        "ports": ports,
        "rate_limit": 25,
        "max_threads": 4,
        "timeout": 5.0,
        "max_bytes": DEFAULT_MAX_BYTES,
        "authorized_by": "CLI operator (quick scan target explicitly supplied)",
        "engagement": f"Quick scan of {raw}",
    }
    return Scope(data, source_path=None)
