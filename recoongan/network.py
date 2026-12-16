import socket
import ssl
from urllib.parse import urlsplit, urlunsplit

import httpx

from .models import TransportInfo


def normalize_url(target: str) -> str:
    """Default bare targets to HTTPS while preserving explicit HTTP and ports."""
    value = target.strip()
    if not value:
        raise ValueError("Target must not be empty")
    if "://" not in value:
        value = "https://" + value
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Target must be an HTTP/HTTPS URL or hostname")
    if parsed.port is not None and not 1 <= parsed.port <= 65535:
        raise ValueError("Target port must be between 1 and 65535")
    return urlunsplit(parsed)

def fetch_url(
    url: str,
    timeout: float = 10.0,
    follow_redirects: bool = True,
    verify: bool = True,
) -> httpx.Response:

    return httpx.get(
        url,
        follow_redirects=follow_redirects,
        timeout=timeout,
        verify=verify,
    )


def is_certificate_error(exc: BaseException) -> bool:
    """HTTPX wraps OpenSSL errors; inspect causes without losing their type."""
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        if "CERTIFICATE_VERIFY_FAILED" in str(current):
            return True
        current = current.__cause__ or current.__context__
    return False


def _can_fallback_to_http(exc: httpx.RequestError, url: str) -> bool:
    # A failed redirect is not evidence that the original HTTPS endpoint failed.
    if exc.request.url != httpx.URL(url):
        return False
    if is_certificate_error(exc):
        return False
    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, socket.gaierror):
            return False
        current = current.__cause__ or current.__context__
    return isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout))


def fetch_target(
    target: str,
    timeout: float = 10.0,
    follow_redirects: bool = True,
    verify: bool = True,
) -> tuple[httpx.Response, TransportInfo]:
    """Resolve a bare target's scheme and retain evidence of any fallback.

    Only connection failures on an implicit HTTPS URL permit HTTP fallback.
    Certificate failures require an explicit --insecure choice from the caller.
    """
    url = normalize_url(target)
    fallback_reason = None
    fallback_scheme = None
    try:
        response = fetch_url(url, timeout, follow_redirects, verify)
    except httpx.RequestError as exc:
        if "://" in target or not _can_fallback_to_http(exc, url):
            raise
        fallback_reason = str(exc)
        fallback_scheme = "http"
        parsed = urlsplit(url)
        # An explicit port belongs to the target and survives scheme changes.
        fallback_url = urlunsplit(parsed._replace(scheme="http"))
        response = fetch_url(fallback_url, timeout, follow_redirects, verify)

    scheme = response.url.scheme
    plaintext_urls = list(dict.fromkeys(
        str(hop.url) for hop in [*response.history, response]
        if hop.url.scheme == "http"
    ))
    return response, TransportInfo(
        requested_url=url,
        final_url=str(response.url),
        scheme=scheme,
        tls_available=scheme == "https",
        cert_verified=True if scheme == "https" and verify else None,
        verification_disabled=not verify,
        fallback_scheme=fallback_scheme,
        fallback_reason=fallback_reason,
        tls_status="not_checked" if scheme == "https" else "no_tls",
        plaintext_urls=plaintext_urls,
    )


def parse_tls_endpoint(target: str) -> tuple[str, int]:
    """Only HTTPS URLs describe TLS endpoints; never probe HTTP as TLS."""
    parsed = urlsplit(normalize_url(target))
    if parsed.scheme != "https":
        raise ValueError("TLS inspection requires an HTTPS URL")
    return parsed.hostname, parsed.port if parsed.port is not None else 443
