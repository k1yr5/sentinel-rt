"""Scope-enforced network requester: rate limited, audited, bounded.

Every socket operation performed by scan stages goes through this class:
HTTP requests (GET/HEAD/POST only), TCP connect/banner probes, TLS inspection
and DNS/reverse-DNS helpers. Each operation is authorised by the Scope engine
before a connection is opened, and every attempt (allowed or refused) is written
to the audit log.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import socket
import ssl
import tempfile
import threading
import time
import warnings
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlsplit

from . import __version__
from .audit import AuditLog
from .scope import Authorization, OutOfScopeError, Scope, _resolve_host
from .util import (
    bracket_host,
    build_origin,
    normalize_host,
    preview_text,
    sha256_bytes,
    utc_now,
)

ALLOWED_METHODS = ("GET", "HEAD", "POST")
DEFAULT_MAX_REDIRECTS = 3
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_FORBIDDEN_REQUEST_HEADERS = {
    "host",
    "content-length",
    "connection",
    "transfer-encoding",
    "accept-encoding",
    "proxy-connection",
    "upgrade",
}


class RequestError(Exception):
    """Base error for invalid request parameters."""


class MethodNotAllowedError(RequestError):
    """The request method is outside the GET/HEAD/POST allowlist."""


class TokenBucket:
    """Thread-safe token bucket rate limiter.

    ``rate`` is tokens (requests) per second. ``capacity`` defaults to
    ``max(1, rate)``, allowing a small initial burst. ``clock`` and ``sleep``
    are injectable for deterministic tests.
    """

    def __init__(
        self,
        rate: float,
        capacity: Optional[float] = None,
        clock: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = float(rate)
        self.capacity = float(capacity) if capacity is not None else max(1.0, self.rate)
        if self.capacity <= 0:
            raise ValueError("capacity must be positive")
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep
        self._tokens = self.capacity
        self._updated = self._clock()
        self._lock = threading.Lock()
        self.total_waited = 0.0

    def _refill_locked(self, now: float) -> None:
        elapsed = max(0.0, now - self._updated)
        self._updated = now
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)

    def acquire(self, tokens: float = 1.0) -> float:
        """Consume tokens, reserving future capacity and sleeping exactly as needed.

        Tokens may go negative to represent reservations made by callers that
        are currently sleeping. That keeps concurrent callers from stampeding:
        each caller receives a deterministic wait slot in arrival order.
        Returns seconds waited.
        """
        if tokens <= 0 or tokens > self.capacity:
            raise ValueError(f"tokens must be in (0, capacity={self.capacity}]")
        with self._lock:
            now = self._clock()
            self._refill_locked(now)
            self._tokens -= tokens
            deficit = -self._tokens
            wait = (deficit / self.rate) if deficit > 0 else 0.0
            self.total_waited += wait
        if wait > 0:
            self._sleep(wait)
        return wait


@dataclass
class Response:
    method: str
    url: str
    request_line: str
    path: str
    host: str
    port: int
    resolved_ip: Optional[str]
    status: Optional[int] = None
    reason: str = ""
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    body_sha256: str = ""
    body_bytes: int = 0
    truncated: bool = False
    elapsed_ms: float = 0.0
    timestamp: str = ""
    request_headers: Dict[str, str] = field(default_factory=dict)
    error: Optional[str] = None

    def header(self, name: str) -> Optional[str]:
        wanted = name.lower()
        for key, value in self.headers:
            if str(key).lower() == wanted:
                return str(value)
        return None

    def header_values(self, name: str) -> List[str]:
        wanted = name.lower()
        return [str(value) for key, value in self.headers if str(key).lower() == wanted]

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection pinned to already-authorised IP addresses.

    The Host header and TLS SNI still use the original hostname, preventing a
    second DNS lookup between scope validation and connect (DNS rebinding). Each
    resolved address was authorised by the Scope engine; addresses are tried in
    resolver order (for example ::1 then 127.0.0.1 for localhost).
    """

    def __init__(
        self,
        host: str,
        port: int,
        connect_ips: Sequence[str],
        timeout: float,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._connect_ips = list(connect_ips)
        self._ssl_context = ssl_context
        self.connected_ip: Optional[str] = None

    def connect(self) -> None:
        last_error: Optional[BaseException] = None
        for connect_ip in self._connect_ips:
            raw: Optional[socket.socket] = None
            try:
                raw = socket.create_connection((connect_ip, self.port), self.timeout)
                raw.settimeout(self.timeout)
                if self._ssl_context is not None:
                    raw = self._ssl_context.wrap_socket(raw, server_hostname=self.host)
                self.sock = raw
                self.connected_ip = connect_ip
                return
            except Exception as exc:
                last_error = exc
                if raw is not None:
                    try:
                        raw.close()
                    except OSError:
                        pass
        if last_error is not None:
            raise last_error
        raise OSError("no authorised addresses to connect to")


def _host_header(host: str, port: int, scheme: str) -> str:
    default = 80 if scheme == "http" else 443
    if port == default:
        return bracket_host(host)
    return f"{bracket_host(host)}:{port}"


def _validate_header_name(name: str) -> None:
    if not isinstance(name, str) or not name or not all(ch.isalnum() or ch in "-_" for ch in name):
        raise RequestError(f"invalid request header name: {name!r}")


def _validate_header_value(name: str, value: str) -> None:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise RequestError(f"invalid control character in header {name!r}")


def _sanitize_headers(headers: Optional[Mapping[str, str]]) -> Dict[str, Tuple[str, str]]:
    result: Dict[str, Tuple[str, str]] = {}
    if not headers:
        return result
    for name, value in headers.items():
        if not isinstance(name, str) or not isinstance(value, (str, int, float)):
            raise RequestError("request headers must map strings to strings")
        value_str = str(value)
        _validate_header_name(name)
        _validate_header_value(name, value_str)
        lowered = name.lower()
        if lowered in _FORBIDDEN_REQUEST_HEADERS:
            raise RequestError(f"header {name!r} is managed by the requester and cannot be overridden")
        result[lowered] = (name, value_str)
    return result


def _parse_http_url(url: str) -> Tuple[str, str, int, str]:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL is empty")
    raw_url = url.strip()
    # urlsplit silently removes CR/LF/TAB; reject raw control characters first so
    # malformed probe paths are refused and audited instead of being normalised.
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_url):
        raise ValueError("URL contains control characters")
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid URL: {exc}") from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {scheme!r} (only http/https are scannable)")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credentials in URLs are not allowed")
    if not parsed.hostname:
        raise ValueError("URL has no hostname")
    host = normalize_host(parsed.hostname)
    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if not path.startswith("/"):
        path = "/" + path
    if path.startswith("//"):
        raise ValueError("URL path must not begin with '//'")
    if any(ord(ch) < 0x20 or ch == " " for ch in path):
        raise ValueError("URL path contains whitespace or control characters")
    return scheme, host, port, path


def _format_subject(entries: Any) -> str:
    parts: List[str] = []
    for rdn in entries or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _parse_certificate(der: bytes, now_ts: Optional[float] = None) -> Dict[str, Any]:
    now_ts = time.time() if now_ts is None else now_ts
    info: Dict[str, Any] = {
        "sha256": sha256_bytes(der),
        "subject": None,
        "issuer": None,
        "subject_alt_names": [],
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "expired": None,
        "self_signed": None,
    }
    tmp_path: Optional[str] = None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as handle:
            handle.write(pem)
            tmp_path = handle.name
        decoded = ssl._ssl._test_decode_cert(tmp_path)  # type: ignore[attr-defined]
        subject = _format_subject(decoded.get("subject"))
        issuer = _format_subject(decoded.get("issuer"))
        info["subject"] = subject
        info["issuer"] = issuer
        info["self_signed"] = bool(subject) and subject == issuer
        info["subject_alt_names"] = [str(value) for _kind, value in decoded.get("subjectAltName", ())]
        if decoded.get("notBefore"):
            nb_ts = ssl.cert_time_to_seconds(decoded["notBefore"])
            info["not_before"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(nb_ts))
        if decoded.get("notAfter"):
            na_ts = ssl.cert_time_to_seconds(decoded["notAfter"])
            info["not_after"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(na_ts))
            info["days_remaining"] = round((na_ts - now_ts) / 86400.0, 2)
            info["expired"] = na_ts < now_ts
    except Exception as exc:  # pragma: no cover - platform-dependent certificate decode failure
        info["decode_error"] = str(exc)
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return info


class Requester:
    """The single network choke point for scope checks, rate limits and audit."""

    def __init__(
        self,
        scope: Scope,
        audit: Optional[AuditLog] = None,
        timeout: Optional[float] = None,
        max_bytes: Optional[int] = None,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        banner_timeout: float = 0.25,
        verify_tls: bool = False,
        clock: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> None:
        self.scope = scope
        self.audit = audit or AuditLog()
        deferred_errors = getattr(scope, "_config_errors", None)
        if deferred_errors:
            raise ValueError("scope configuration is invalid: " + "; ".join(deferred_errors))
        if not math.isfinite(float(scope.rate_limit)) or float(scope.rate_limit) <= 0:
            raise ValueError("scope rate_limit must be a finite positive number")
        resolved_timeout = float(timeout if timeout is not None else scope.timeout)
        if not math.isfinite(resolved_timeout) or resolved_timeout <= 0:
            raise ValueError("timeout must be a finite positive number of seconds")
        self.timeout = resolved_timeout
        resolved_max_bytes = int(max_bytes if max_bytes is not None else scope.max_bytes)
        if resolved_max_bytes < 1:
            raise ValueError("max_bytes must be positive")
        self.max_bytes = resolved_max_bytes
        self.max_redirects = int(max_redirects)
        resolved_banner_timeout = float(banner_timeout)
        if not math.isfinite(resolved_banner_timeout) or resolved_banner_timeout <= 0:
            raise ValueError("banner_timeout must be a finite positive number of seconds")
        self.banner_timeout = resolved_banner_timeout
        self.verify_tls = bool(verify_tls)
        self.limiter = TokenBucket(scope.rate_limit, clock=clock, sleep=sleep)
        self._ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if self.verify_tls:
            self._ssl_context.check_hostname = True
            self._ssl_context.verify_mode = ssl.CERT_REQUIRED
            self._ssl_context.load_default_certs()
        else:
            self._ssl_context.check_hostname = False
            self._ssl_context.verify_mode = ssl.CERT_NONE
        self._ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2

    # ------------------------------------------------------------------ audit
    def _log(self, **fields: Any) -> None:
        self.audit.append(**fields)

    # -------------------------------------------------------------------- DNS
    def resolve(self, host: str, port: int, purpose: str = "dns") -> Authorization:
        """Scope-check and resolve a host, logging the DNS event."""
        started = time.perf_counter()
        self.limiter.acquire()
        try:
            auth = self.scope.check_host(host, port)
        except OutOfScopeError as exc:
            self._log(
                kind="dns",
                host=str(host),
                port=port,
                decision="denied",
                status="refused",
                resolved_ips=[],
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                purpose=purpose,
                error=exc.reason,
            )
            raise
        self._log(
            kind="dns",
            host=auth.host,
            port=port,
            decision="allowed",
            status="resolved",
            resolved_ip=auth.ip,
            resolved_ips=list(auth.ips),
            allowed_by=list(auth.allowed_by),
            elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
            purpose=purpose,
        )
        return auth

    def reverse_lookup(self, ip: str, host: str, port: int, purpose: str = "reverse-dns") -> Optional[str]:
        """Scoped reverse DNS lookup for an address already authorised via host:port."""
        started = time.perf_counter()
        self.limiter.acquire()
        try:
            auth = self.scope.check_host(host, port)
        except OutOfScopeError as exc:
            self._log(
                kind="reverse_dns",
                host=str(host),
                port=port,
                ip=str(ip),
                decision="denied",
                status="refused",
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                purpose=purpose,
                error=exc.reason,
            )
            raise
        if str(ip) not in auth.ips:
            reason = f"address {ip} is not an authorised resolved address for {host}:{port}"
            self._log(
                kind="reverse_dns",
                host=auth.host,
                port=port,
                ip=str(ip),
                decision="denied",
                status="refused",
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                purpose=purpose,
                error=reason,
            )
            raise OutOfScopeError(auth.host, port, reason)
        name: Optional[str] = None
        error: Optional[str] = None
        try:
            name = socket.gethostbyaddr(str(ip))[0]
        except (socket.herror, socket.gaierror, OSError) as exc:
            error = str(exc)
        self._log(
            kind="reverse_dns",
            host=auth.host,
            port=port,
            ip=str(ip),
            decision="allowed",
            status="resolved" if name else "unresolved",
            name=name,
            elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
            purpose=purpose,
            error=error,
        )
        return name

    # -------------------------------------------------------------------- TCP
    def tcp_probe(
        self,
        host: str,
        port: int,
        banner_read: int = 512,
        banner_timeout: Optional[float] = None,
        purpose: str = "tcp-probe",
    ) -> Dict[str, Any]:
        """Rate-limited, scoped TCP connect with optional banner grab."""
        try:
            normalized = normalize_host(host)
        except (ValueError, TypeError) as exc:
            reason = f"invalid host: {exc}"
            self._log(
                kind="tcp",
                host=str(host),
                port=port,
                decision="denied",
                status="refused",
                elapsed_ms=0.0,
                purpose=purpose,
                error=reason,
            )
            raise OutOfScopeError(str(host), port, reason) from exc

        self.limiter.acquire()
        started = time.perf_counter()
        try:
            auth = self.scope.check_host(normalized, port)
        except OutOfScopeError as exc:
            self._log(
                kind="tcp",
                host=normalized,
                port=port,
                decision="denied",
                status="refused",
                resolved_ip=None,
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                purpose=purpose,
                error=exc.reason,
            )
            raise

        result: Dict[str, Any] = {
            "host": auth.host,
            "port": port,
            "resolved_ip": auth.ip,
            "connected": False,
            "banner": "",
            "banner_bytes": 0,
            "banner_sha256": sha256_bytes(b""),
            "error": None,
            "elapsed_ms": 0.0,
            "timestamp": utc_now(),
        }
        sock: Optional[socket.socket] = None
        connected_ip = auth.ip
        last_error: Optional[BaseException] = None
        try:
            for candidate_ip in auth.ips:
                try:
                    sock = socket.create_connection((candidate_ip, port), timeout=self.timeout)
                    connected_ip = candidate_ip
                    last_error = None
                    break
                except (OSError, socket.timeout) as exc:
                    last_error = exc
                    continue
            if sock is None:
                result["error"] = str(last_error) or (last_error.__class__.__name__ if last_error else "connect failed")
            else:
                result["connected"] = True
                result["resolved_ip"] = connected_ip
                try:
                    sock.settimeout(self.banner_timeout if banner_timeout is None else banner_timeout)
                    banner = sock.recv(min(max(1, int(banner_read)), 65536))
                except (socket.timeout, TimeoutError, OSError):
                    banner = b""
                if banner:
                    result["banner_bytes"] = len(banner)
                    result["banner_sha256"] = sha256_bytes(banner)
                    result["banner"] = banner.decode("utf-8", errors="replace").replace("\x00", ".")
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
        result["timestamp"] = utc_now()
        self._log(
            kind="tcp",
            host=auth.host,
            port=port,
            resolved_ip=result["resolved_ip"],
            decision="allowed",
            status="open" if result["connected"] else "closed",
            bytes=result["banner_bytes"],
            elapsed_ms=result["elapsed_ms"],
            purpose=purpose,
            error=result["error"],
        )
        return result

    # -------------------------------------------------------------------- TLS
    def _tls_handshake(
        self,
        connect_ips: Sequence[str],
        server_hostname: str,
        port: int,
        context: ssl.SSLContext,
        timeout: float,
    ) -> Tuple[Optional[ssl.SSLSocket], Optional[str], Optional[Exception]]:
        last_error: Optional[Exception] = None
        for connect_ip in connect_ips:
            raw: Optional[socket.socket] = None
            try:
                raw = socket.create_connection((connect_ip, port), timeout=timeout)
                raw.settimeout(timeout)
                wrapped = context.wrap_socket(raw, server_hostname=server_hostname)
                return wrapped, connect_ip, None
            except Exception as exc:  # ssl.SSLError, OSError, socket.timeout
                last_error = exc
                if raw is not None:
                    try:
                        raw.close()
                    except OSError:
                        pass
        return None, None, last_error

    def _probe_protocol(
        self, connect_ips: Sequence[str], server_hostname: str, port: int, version: "ssl.TLSVersion"
    ) -> bool:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                context.minimum_version = version
                context.maximum_version = version
                if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
                    try:
                        context.set_ciphers("DEFAULT:@SECLEVEL=0")
                    except ssl.SSLError:
                        context.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError, AttributeError):
            return False
        self.limiter.acquire()
        sock, _used_ip, _error = self._tls_handshake(
            connect_ips, server_hostname, port, context, timeout=min(self.timeout, 3.0)
        )
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
            return True
        return False

    def tls_info(self, host: str, port: int, purpose: str = "tls", probe_protocols: bool = True) -> Dict[str, Any]:
        """Scoped TLS handshake + certificate metadata + protocol version probes."""
        try:
            normalized = normalize_host(host)
        except (ValueError, TypeError) as exc:
            raise OutOfScopeError(str(host), port, f"invalid host: {exc}") from exc
        self.limiter.acquire()
        started = time.perf_counter()
        try:
            auth = self.scope.check_host(normalized, port)
        except OutOfScopeError as exc:
            self._log(
                kind="tls",
                host=normalized,
                port=port,
                decision="denied",
                status="refused",
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                purpose=purpose,
                error=exc.reason,
            )
            raise

        result: Dict[str, Any] = {
            "host": auth.host,
            "port": port,
            "resolved_ip": auth.ip,
            "connected": False,
            "error": None,
            "version": None,
            "cipher": None,
            "cert": None,
            "protocols": {},
            "protocols_supported": [],
            "weak_protocols": [],
            "timestamp": utc_now(),
            "elapsed_ms": 0.0,
        }

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        sock, used_ip, error = self._tls_handshake(auth.ips, auth.host, port, context, timeout=self.timeout)
        if used_ip:
            result["resolved_ip"] = used_ip
        if sock is None:
            result["error"] = str(error) or (error.__class__.__name__ if error else "TLS handshake failed")
            result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
            self._log(
                kind="tls",
                host=auth.host,
                port=port,
                resolved_ip=result["resolved_ip"],
                decision="allowed",
                status="failed",
                bytes=0,
                elapsed_ms=result["elapsed_ms"],
                purpose=purpose,
                error=result["error"],
            )
            return result

        try:
            result["connected"] = True
            result["version"] = sock.version()
            cipher = sock.cipher()
            result["cipher"] = (
                {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]} if cipher else None
            )
            der = sock.getpeercert(binary_form=True)
        except Exception as exc:  # pragma: no cover - unusual TLS stack errors
            result["error"] = str(exc)
            der = None
        finally:
            try:
                sock.close()
            except OSError:
                pass

        if der:
            result["cert"] = _parse_certificate(der)

        if probe_protocols:
            protocol_versions = [
                ("TLSv1.0", ssl.TLSVersion.TLSv1),
                ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
                ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
                ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
            ]
            for label, version in protocol_versions:
                try:
                    result["protocols"][label] = self._probe_protocol(auth.ips, auth.host, port, version)
                except (ValueError, AttributeError):
                    result["protocols"][label] = False
            result["protocols_supported"] = [name for name, ok in result["protocols"].items() if ok]
            result["weak_protocols"] = [name for name in ("TLSv1.0", "TLSv1.1") if result["protocols"].get(name)]

        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
        self._log(
            kind="tls",
            host=auth.host,
            port=port,
            resolved_ip=result["resolved_ip"],
            decision="allowed",
            status="ok",
            version=result["version"],
            protocols_supported=result["protocols_supported"],
            bytes=len(der) if der else 0,
            elapsed_ms=result["elapsed_ms"],
            purpose=purpose,
            error=result["error"],
        )
        return result

    # ------------------------------------------------------------------- HTTP
    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes | str] = None,
        purpose: str = "request",
        follow_redirects: bool = False,
    ) -> Response:
        """Perform a scope-enforced HTTP(S) request.

        Raises OutOfScopeError for policy refusals (always logged), and
        MethodNotAllowedError / RequestError for invalid caller input. Network
        failures return a Response with ``error`` set and are logged.
        """
        method_upper = (method or "").upper().strip()
        if method_upper not in ALLOWED_METHODS:
            reason = f"method {method!r} is not in the allowlist {ALLOWED_METHODS}"
            self._log(
                kind="http",
                method=method_upper or str(method),
                url=str(url),
                decision="denied",
                status="refused",
                elapsed_ms=0.0,
                purpose=purpose,
                error=reason,
            )
            raise MethodNotAllowedError(reason)
        if body is not None and not isinstance(body, (bytes, bytearray, str)):
            raise RequestError("request body must be bytes, str or None")
        try:
            sanitized = _sanitize_headers(headers)
        except RequestError as exc:
            self._log(
                kind="http",
                method=method_upper,
                url=str(url),
                decision="denied",
                status="refused",
                elapsed_ms=0.0,
                purpose=purpose,
                error=str(exc),
            )
            raise
        return self._request_following(
            method_upper,
            str(url),
            sanitized,
            body,
            purpose,
            follow_redirects,
            self.max_redirects,
            redirected_from=None,
        )

    def _request_following(
        self,
        method: str,
        url: str,
        headers: Dict[str, Tuple[str, str]],
        body: Optional[bytes | str],
        purpose: str,
        follow_redirects: bool,
        redirects_left: int,
        redirected_from: Optional[str],
    ) -> Response:
        self.limiter.acquire()
        started = time.perf_counter()
        try:
            scheme, host, port, path = _parse_http_url(url)
        except ValueError as exc:
            reason = str(exc)
            try:
                parsed = urlsplit(str(url))
                bad_host, bad_port = parsed.hostname, parsed.port
            except Exception:
                bad_host, bad_port = None, None
            self._log(
                kind="http",
                method=method,
                url=str(url),
                host=bad_host,
                port=bad_port,
                decision="denied",
                status="refused",
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                purpose=purpose,
                error=reason,
                redirected_from=redirected_from,
            )
            raise OutOfScopeError(bad_host or "unknown", bad_port, f"refused URL: {reason}") from exc

        try:
            auth = self.scope.check_host(host, port)
        except OutOfScopeError as exc:
            self._log(
                kind="http",
                method=method,
                url=str(url),
                host=host,
                port=port,
                decision="denied",
                status="refused",
                resolved_ip=None,
                elapsed_ms=round((time.perf_counter() - started) * 1000, 2),
                purpose=purpose,
                error=exc.reason,
                redirected_from=redirected_from,
            )
            raise

        request_line = f"{method} {path} HTTP/1.1"
        request_headers: Dict[str, str] = {}
        timestamp = utc_now()
        response = Response(
            method=method,
            url=str(url),
            request_line=request_line,
            path=path,
            host=host,
            port=port,
            resolved_ip=auth.ip,
            elapsed_ms=0.0,
            timestamp=timestamp,
            body_sha256=sha256_bytes(b""),
        )

        # Build the exact outgoing header set (audit/evidence uses this).
        outgoing: List[Tuple[str, str]] = []
        host_header = _host_header(host, port, scheme)
        defaults = {
            "host": ("Host", host_header),
            "user-agent": ("User-Agent", f"sentinel-rt/{__version__}"),
            "accept": ("Accept", "*/*"),
            "accept-encoding": ("Accept-Encoding", "identity"),
            "connection": ("Connection", "close"),
        }
        custom = dict(headers)
        for key in ("user-agent", "accept"):
            if key in custom:
                defaults[key] = custom.pop(key)
        for key in ("host", "accept-encoding", "connection"):
            defaults[key] = defaults[key]
        for key, pair in defaults.items():
            outgoing.append(pair)
        for key in sorted(custom):
            outgoing.append(custom[key])

        body_bytes: Optional[bytes] = None
        if body is not None:
            body_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
            if "content-type" not in custom and method == "POST":
                outgoing.append(("Content-Type", "application/octet-stream"))
            outgoing.append(("Content-Length", str(len(body_bytes))))
        elif method == "POST":
            body_bytes = b""
            outgoing.append(("Content-Length", "0"))
        request_headers = {name: value for name, value in outgoing}

        conn = _PinnedHTTPConnection(
            host,
            port,
            auth.ips,
            timeout=self.timeout,
            ssl_context=self._ssl_context if scheme == "https" else None,
        )
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for name, value in outgoing:
                conn.putheader(name, value)
            conn.endheaders()
            if body_bytes:
                conn.send(body_bytes)
            raw_response = conn.getresponse()
            response.status = int(raw_response.status)
            response.reason = str(raw_response.reason or "")
            response.headers = [(str(k), str(v)) for k, v in raw_response.getheaders()]
            raw_body = raw_response.read(self.max_bytes + 1)
            if len(raw_body) > self.max_bytes:
                response.truncated = True
                raw_body = raw_body[: self.max_bytes]
            response.body = raw_body
            response.body_bytes = len(raw_body)
            response.body_sha256 = sha256_bytes(raw_body)
        except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
            response.error = f"{exc.__class__.__name__}: {exc}"
        finally:
            try:
                conn.close()
            except Exception:
                pass

        response.request_headers = request_headers
        if conn.connected_ip:
            response.resolved_ip = conn.connected_ip
        response.elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        response.timestamp = utc_now()
        self._log(
            kind="http",
            method=method,
            url=str(url),
            host=host,
            port=port,
            resolved_ip=response.resolved_ip,
            decision="allowed",
            status=response.status,
            reason_phrase=response.reason if response.status is not None else None,
            bytes=response.body_bytes,
            truncated=response.truncated,
            elapsed_ms=response.elapsed_ms,
            purpose=purpose,
            error=response.error,
            redirected_from=redirected_from,
        )

        if (
            follow_redirects
            and redirects_left > 0
            and response.status in REDIRECT_STATUSES
            and response.header("location")
        ):
            location = response.header("location") or ""
            next_url = urljoin(str(url), location)
            next_method = method
            next_body = body
            next_headers = dict(headers)
            if response.status in (301, 302, 303) and method == "POST":
                next_method = "GET"
                next_body = None
                next_headers.pop("content-type", None)
            return self._request_following(
                next_method,
                next_url,
                next_headers,
                next_body,
                purpose,
                follow_redirects,
                redirects_left - 1,
                redirected_from=str(url),
            )

        return response
