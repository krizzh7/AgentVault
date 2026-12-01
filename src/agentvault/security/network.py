"""SSRF-resistant HTTP evidence fetching.

The URL is resolved once, every resolved address must be globally routable,
and the TCP connection is pinned to that verified address. This closes the
classic DNS-rebinding gap where a hostname resolves to a public IP during the
check and a private IP during the request.

Redirects are followed manually, re-validating every hop. Credentials in URLs,
non-HTTP schemes, non-standard ports and oversized bodies are refused.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

from ..errors import ValidationError

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}
REDIRECT_CODES = {301, 302, 303, 307, 308}
USER_AGENT = "AgentVault-EvidenceVerifier/0.1 (+https://agentvault.dev)"


class UnsafeURLError(ValidationError):
    code = "unsafe_url"


@dataclass
class FetchResult:
    ok: bool
    url: str
    final_url: str
    status: int | None = None
    body: bytes = b""
    content_type: str | None = None
    error: str | None = None
    redirects: list[str] = field(default_factory=list)
    truncated: bool = False
    sha256: str | None = None
    reachable: bool = False

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "url": self.url,
            "final_url": self.final_url,
            "status": self.status,
            "content_type": self.content_type,
            "error": self.error,
            "redirects": list(self.redirects),
            "truncated": self.truncated,
            "sha256": self.sha256,
            "reachable": self.reachable,
            "bytes": len(self.body),
        }


def _parse_host_port(url: str) -> tuple[str, int, str, str]:
    if not isinstance(url, str) or not url:
        raise UnsafeURLError("URL must be a non-empty string")
    if len(url) > MAX_URL_LENGTH:
        raise UnsafeURLError(f"URL exceeds {MAX_URL_LENGTH} characters")
    if any(ord(ch) < 0x20 for ch in url):
        raise UnsafeURLError("URL contains control characters")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise UnsafeURLError(f"invalid URL: {exc}") from exc
    if parts.scheme not in ALLOWED_SCHEMES:
        raise UnsafeURLError(f"scheme {parts.scheme!r} is not allowed (http/https only)")
    if parts.username or parts.password:
        raise UnsafeURLError("URLs with embedded credentials are not allowed")
    host = (parts.hostname or "").lower()
    if not host:
        raise UnsafeURLError("URL has no host")
    if len(host) > 253:
        raise UnsafeURLError("hostname is too long")
    try:
        port = parts.port
    except ValueError as exc:
        raise UnsafeURLError(f"invalid port: {exc}") from exc
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    if port not in ALLOWED_PORTS:
        raise UnsafeURLError(f"port {port} is not allowed")
    if "\\" in (parts.path or ""):
        raise UnsafeURLError("URL path contains a backslash")
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return host, port, path + query, parts.scheme


def _check_address(address: str) -> None:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise UnsafeURLError(f"invalid resolved address: {address!r}") from exc
    if ip.is_global:
        return
    if ip.is_loopback:
        raise UnsafeURLError("URL resolves to a loopback address")
    if ip.is_link_local:
        raise UnsafeURLError("URL resolves to a link-local address (including cloud metadata)")
    if ip.is_private:
        raise UnsafeURLError("URL resolves to a private network address")
    if ip.is_multicast:
        raise UnsafeURLError("URL resolves to a multicast address")
    if ip.is_reserved or ip.is_unspecified:
        raise UnsafeURLError("URL resolves to a reserved address")
    raise UnsafeURLError("URL resolves to a non-public address")


def resolve_public_host(
    host: str, port: int, *, allow_hosts: tuple[str, ...] = ()
) -> list[tuple[str, int]]:
    if allow_hosts and not any(
        host == allowed or host.endswith("." + allowed) for allowed in allow_hosts
    ):
        raise UnsafeURLError(
            f"host {host!r} is not in the configured network.allow_hosts list"
        )
    # A literal IP is never resolved through DNS.
    try:
        ipaddress.ip_address(host)
        _check_address(host)
        return [(host, port)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeURLError(f"cannot resolve host {host!r}: {exc}") from exc
    addresses: list[tuple[str, int]] = []
    for info in infos:
        address = info[4][0]
        _check_address(address)
        pair = (address, info[4][1])
        if pair not in addresses:
            addresses.append(pair)
    if not addresses:
        raise UnsafeURLError(f"host {host!r} resolved to no addresses")
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP(S) connection to a verified IP while preserving Host/SNI."""

    def __init__(self, host: str, address: str, port: int, *, timeout: float, tls: bool):
        super().__init__(host, port, timeout=timeout)
        self._address = address
        self._tls = tls

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), timeout=self.timeout)
        if self._tls:
            context = ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=self.host)
        self.sock = sock


def _single_request(
    url: str,
    *,
    timeout: float,
    max_bytes: int,
    allow_hosts: tuple[str, ...],
) -> tuple[int, dict[str, str], bytes, bool, str]:
    host, port, target, scheme = _parse_host_port(url)
    addresses = resolve_public_host(host, port, allow_hosts=allow_hosts)
    address = addresses[0][0]
    tls = scheme == "https"
    conn = _PinnedHTTPConnection(host, address, port, timeout=timeout, tls=tls)
    try:
        conn.request(
            "GET",
            target,
            headers={
                "Host": host if port in (80, 443) else f"{host}:{port}",
                "User-Agent": USER_AGENT,
                "Accept": "text/plain, application/json;q=0.9, */*;q=0.1",
                "Connection": "close",
            },
        )
        response = conn.getresponse()
        chunks: list[bytes] = []
        read = 0
        truncated = False
        while read <= max_bytes:
            chunk = response.read(min(65536, max_bytes - read + 1))
            if not chunk:
                break
            chunks.append(chunk)
            read += len(chunk)
            if read > max_bytes:
                truncated = True
                chunks = [b"".join(chunks)[:max_bytes]]
                break
        headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, headers, b"".join(chunks), truncated, url
    finally:
        conn.close()


def fetch_url(
    url: str,
    *,
    timeout: float = 5.0,
    max_redirects: int = 3,
    max_bytes: int = 64 * 1024,
    allow_hosts: tuple[str, ...] = (),
    _transport: Callable[..., tuple[int, dict[str, str], bytes, bool, str]] | None = None,
) -> FetchResult:
    """Fetch a URL safely. Network errors are returned, not raised."""

    import hashlib

    transport = _transport or _single_request
    current = url
    redirects: list[str] = []
    try:
        for _ in range(max_redirects + 1):
            status, headers, body, truncated, _ = transport(
                current, timeout=timeout, max_bytes=max_bytes, allow_hosts=allow_hosts
            )
            location = headers.get("location")
            if status in REDIRECT_CODES and location:
                if len(redirects) >= max_redirects:
                    return FetchResult(
                        ok=False,
                        url=url,
                        final_url=current,
                        status=status,
                        redirects=redirects,
                        error="too many redirects",
                    )
                nxt = urljoin(current, location)
                # Re-validate the redirect target before following it.
                _parse_host_port(nxt)
                redirects.append(nxt)
                current = nxt
                continue
            digest = hashlib.sha256(body).hexdigest()
            return FetchResult(
                ok=200 <= status < 400,
                url=url,
                final_url=current,
                status=status,
                body=body,
                content_type=headers.get("content-type"),
                redirects=redirects,
                truncated=truncated,
                sha256=digest,
                reachable=True,
            )
        return FetchResult(
            ok=False,
            url=url,
            final_url=current,
            redirects=redirects,
            error="too many redirects",
        )
    except UnsafeURLError as exc:
        return FetchResult(ok=False, url=url, final_url=current, redirects=redirects, error=str(exc))
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        return FetchResult(
            ok=False,
            url=url,
            final_url=current,
            redirects=redirects,
            error=f"network error: {type(exc).__name__}: {exc}",
        )
