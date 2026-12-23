"""Shared TLS SHA-256 leaf-certificate pinning and endpoint URL validation.

Used by ``vhir join --cert-fingerprint`` and remote ``vhir setup client`` /
``vhir service`` HTTPS connections so self-signed SIFT gateway certificates
can be cryptographically pinned by their DER SHA-256 fingerprint before any
HTTP request headers or credentials are transmitted over the socket.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import re
import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f-\x9f]")


def parse_sha256_pin(pin: str) -> str:
    """Normalize and validate a SHA-256 certificate fingerprint.

    Accepts 64 hex characters optionally prefixed with ``sha256:`` or
    separated by colons (``AA:BB:...``). Returns lowercase 64-character hex,
    or raises ``ValueError`` if malformed.
    """
    if not isinstance(pin, str):
        raise ValueError("certificate fingerprint must be a string")
    cleaned = pin.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :].strip()
    cleaned = cleaned.replace(":", "")
    if not _HEX64.match(cleaned):
        raise ValueError(
            f"invalid SHA-256 certificate fingerprint {pin!r} "
            "(expected 64 hexadecimal characters)"
        )
    return cleaned


def cert_der_sha256(der_bytes: bytes) -> str:
    """Return lowercase 64-char hex SHA-256 digest of DER-encoded certificate bytes."""
    if not der_bytes:
        raise ValueError("empty peer certificate DER bytes")
    return hashlib.sha256(der_bytes).hexdigest()


def verify_peer_cert_sha256(der_bytes: bytes | None, expected_pin: str) -> None:
    """Verify ``der_bytes`` matches ``expected_pin`` in constant time.

    Raises ``ssl.SSLCertVerificationError`` if ``der_bytes`` is missing or its
    SHA-256 digest differs from ``expected_pin``.
    """
    want = parse_sha256_pin(expected_pin)
    if not der_bytes:
        raise ssl.SSLCertVerificationError(1, "peer presented no TLS certificate")
    got = cert_der_sha256(der_bytes)
    if not hmac.compare_digest(got, want):
        raise ssl.SSLCertVerificationError(
            1,
            f"TLS certificate SHA-256 mismatch: expected {want}, got {got}",
        )


def make_tls12_context(
    *,
    ca_cert: str | None = None,
    verify: bool = True,
) -> ssl.SSLContext:
    """Create an ``ssl.SSLContext`` enforcing TLS 1.2+ floor."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif ca_cert:
        ctx.load_verify_locations(ca_cert)
    return ctx


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that verifies leaf cert DER SHA-256 during ``connect()``."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        expected_sha256: str,
        ca_cert: str | None = None,
        timeout: float | None = None,
        **kwargs: object,
    ) -> None:
        self._expected_sha256 = parse_sha256_pin(expected_sha256)
        ctx = make_tls12_context(
            ca_cert=ca_cert,
            verify=bool(ca_cert),
        )
        conn_kwargs: dict[str, object] = dict(kwargs)
        conn_kwargs["context"] = ctx
        if timeout is not None:
            conn_kwargs["timeout"] = timeout
        super().__init__(host, port=port, **conn_kwargs)  # type: ignore[arg-type,call-overload]

    def connect(self) -> None:
        super().connect()
        try:
            der = self.sock.getpeercert(binary_form=True) if self.sock else None
            verify_peer_cert_sha256(der, self._expected_sha256)
        except BaseException:
            self.close()
            raise


class _NoPinnedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse HTTP redirects on pinned requests so credentials never follow redirects."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Refusing redirect ({code}) on pinned TLS connection",
            headers,  # type: ignore[arg-type]
            fp,  # type: ignore[arg-type]
        )


class PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """``urllib.request`` handler binding every HTTPS request to ``expected_sha256``."""

    def __init__(self, expected_sha256: str, ca_cert: str | None = None) -> None:
        self._expected_sha256 = parse_sha256_pin(expected_sha256)
        self._ca_cert = ca_cert
        ctx = make_tls12_context(ca_cert=ca_cert, verify=bool(ca_cert))
        super().__init__(context=ctx)

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        expected = self._expected_sha256
        ca_cert = self._ca_cert

        def factory(host: str, **kwargs: object) -> PinnedHTTPSConnection:
            kw = dict(kwargs)
            kw.pop("context", None)
            return PinnedHTTPSConnection(
                host,
                expected_sha256=expected,
                ca_cert=ca_cert,
                **kw,  # type: ignore[arg-type]
            )

        return self.do_open(factory, req)  # type: ignore[arg-type]


def build_pinned_opener(
    expected_sha256: str,
    ca_cert: str | None = None,
) -> urllib.request.OpenerDirector:
    """Return a ``urllib.request.OpenerDirector`` enforcing ``expected_sha256``."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        PinnedHTTPSHandler(expected_sha256, ca_cert=ca_cert),
        _NoPinnedRedirectHandler(),
    )


def validate_endpoint_url(
    raw_url: str,
    *,
    allow_loopback: bool = True,
    require_https: bool = False,
) -> str:
    """Validate an HTTP(S) endpoint URL against SSRF / malformed input hazards.

    Refuses:
    - Non-http/https schemes (or http when ``require_https=True``)
    - Control characters or ASCII whitespace
    - Embedded userinfo credentials (``user:pass@host``)
    - Query strings or fragments on base endpoint URLs
    - Missing host or out-of-range port
    - Cloud metadata / link-local addresses (``169.254.0.0/16``, ``fe80::/10``),
      unspecified addresses (``0.0.0.0``, ``::``), multicast, and broadcast
      (``255.255.255.255``)
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("endpoint URL cannot be empty")
    url = raw_url.strip()
    if _CONTROL_OR_SPACE.search(url):
        raise ValueError("endpoint URL contains control characters or whitespace")
    parsed = urlsplit(url)
    allowed_schemes = ("https",) if require_https else ("http", "https")
    if parsed.scheme.lower() not in allowed_schemes:
        raise ValueError(
            f"endpoint URL scheme must be {'https' if require_https else 'http or https'}"
        )
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError("endpoint URL must not contain embedded userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("endpoint URL must not contain a query string or fragment")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("endpoint URL has no hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid port in endpoint URL: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"port {port} is out of range (1-65535)")

    host_clean = hostname.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(host_clean)
    except ValueError:
        addr = None

    if addr is not None:
        mapped = getattr(addr, "ipv4_mapped", None)
        check_addr = mapped if mapped is not None else addr
        if check_addr.is_unspecified:
            raise ValueError(
                f"endpoint IP {hostname} cannot be unspecified (0.0.0.0 / ::)"
            )
        if check_addr.is_link_local:
            raise ValueError(
                f"endpoint IP {hostname} is link-local / cloud metadata range and not permitted"
            )
        if check_addr.is_multicast or str(check_addr) == "255.255.255.255":
            raise ValueError(f"endpoint IP {hostname} cannot be multicast or broadcast")
        if not allow_loopback and check_addr.is_loopback:
            raise ValueError(f"endpoint IP {hostname} cannot be loopback")

    return url
