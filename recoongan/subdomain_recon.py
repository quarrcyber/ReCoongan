"""Asynchronous DNS subdomain discovery using the bundled top-20k wordlist."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import secrets

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from .models import DNSResolution, HostnameCandidate


DEFAULT_SUBDOMAIN_WORDLIST = (
    Path(__file__).resolve().parent / "data" / "subdomains-top1million-20000.txt"
)
CRTSH_ENDPOINT = "https://crt.sh/?q=%25.{domain}&output=json"
DEFAULT_SUBDOMAIN_CONCURRENCY = 100
DEFAULT_SUBDOMAIN_TIMEOUT = 2.0
MAX_SUBDOMAIN_ENTRIES = 20_000


@dataclass
class SubdomainDiscoveryResult:
    base_domain: str | None
    wordlist: str
    checked_count: int = 0
    found_count: int = 0
    crtsh_count: int = 0
    wildcard_detected: bool = False
    wildcard_ips: list[str] = field(default_factory=list)
    interrupted: bool = False
    note: str = ""
    resolutions: list[DNSResolution] = field(default_factory=list)
    candidates: list[HostnameCandidate] = field(default_factory=list)


def query_crtsh_subdomains(base_domain: str, *, timeout: float = 4.0) -> list[str]:
    """Passively fetch subdomain names from Certificate Transparency logs (crt.sh)."""
    try:
        resp = httpx.get(
            CRTSH_ENDPOINT.format(domain=base_domain),
            timeout=timeout,
            follow_redirects=True,
            headers={"Accept": "application/json"},
        )
        if resp.status_code != 200:
            return []
        entries = resp.json()
        if not isinstance(entries, list):
            return []
    except Exception:
        return []

    suffix = "." + base_domain
    discovered: set[str] = set()
    for row in entries:
        if not isinstance(row, dict):
            continue
        raw_names = str(row.get("name_value") or "")
        for line in raw_names.splitlines():
            name = line.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if name.endswith(suffix) and name != base_domain and " " not in name:
                discovered.add(name)
    return sorted(discovered)


def extract_base_domain(hostname: str | None) -> str | None:
    """Return the registrable/base domain for subdomain enumeration, or None for IPs/localhost."""
    if not hostname:
        return None
    normalized = hostname.strip().rstrip(".").lower()
    if not normalized or normalized == "localhost" or "." not in normalized:
        return None
    try:
        ipaddress.ip_address(normalized)
        return None
    except ValueError:
        pass
    if normalized.startswith("www.") and normalized.count(".") >= 2:
        normalized = normalized[4:]
    return normalized


def load_subdomain_labels(
    wordlist_path: Path | None = None,
    *,
    limit: int = MAX_SUBDOMAIN_ENTRIES,
) -> tuple[list[str], str]:
    path = wordlist_path or DEFAULT_SUBDOMAIN_WORDLIST
    if not path.is_file():
        return [], str(path)
    labels: list[str] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8-sig") as stream:
        for raw in stream:
            label = raw.strip().lower().strip(".")
            if not label or label.startswith("#"):
                continue
            if any(ch.isspace() or ch in "/\\:?#" for ch in label):
                continue
            if label in seen:
                continue
            seen.add(label)
            labels.append(label)
            if len(labels) >= limit:
                break
    return labels, path.name


async def _resolve_ips_async(
    resolver: dns.asyncresolver.Resolver,
    fqdn: str,
    timeout: float,
) -> tuple[list[str], list[str], str | None]:
    ipv4: list[str] = []
    ipv6: list[str] = []
    cname: str | None = None

    try:
        ans = await resolver.resolve(fqdn, "A", lifetime=timeout, search=False)
        ipv4 = sorted({r.to_text() for r in ans})
        canon = str(ans.canonical_name).rstrip(".")
        if canon.lower() != fqdn.lower():
            cname = canon
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException):
        pass

    if not ipv4:
        try:
            ans6 = await resolver.resolve(fqdn, "AAAA", lifetime=timeout, search=False)
            ipv6 = sorted({r.to_text() for r in ans6})
            canon6 = str(ans6.canonical_name).rstrip(".")
            if canon6.lower() != fqdn.lower():
                cname = cname or canon6
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException):
            pass

    return ipv4, ipv6, cname


async def _detect_wildcard(
    resolver: dns.asyncresolver.Resolver,
    base_domain: str,
    timeout: float,
) -> tuple[bool, set[str]]:
    probe_sets: list[set[str]] = []
    for _ in range(2):
        probe = f"rcn-wc-{secrets.token_hex(6)}.{base_domain}"
        v4, v6, _ = await _resolve_ips_async(resolver, probe, timeout)
        ips = set(v4) | set(v6)
        if not ips:
            return False, set()
        probe_sets.append(ips)
    shared = probe_sets[0] & probe_sets[1]
    return (bool(shared), shared)


async def _discover_subdomains_async(
    base_domain: str,
    labels: list[str],
    wordlist_name: str,
    *,
    timeout: float,
    concurrency: int,
    progress_callback: Callable[[int, int, str], None] | None,
) -> SubdomainDiscoveryResult:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    wildcard_detected, wildcard_ips = await _detect_wildcard(resolver, base_domain, timeout)
    semaphore = asyncio.Semaphore(max(1, concurrency))
    total = len(labels)
    completed = 0
    found_resolutions: list[DNSResolution] = []
    found_candidates: list[HostnameCandidate] = []

    async def probe_label(label: str) -> None:
        nonlocal completed
        fqdn = f"{label}.{base_domain}"
        async with semaphore:
            v4, v6, cname = await _resolve_ips_async(resolver, fqdn, timeout)
        completed += 1
        ips = set(v4) | set(v6)
        if ips and not (wildcard_detected and ips.issubset(wildcard_ips)):
            found_resolutions.append(
                DNSResolution(
                    hostname=fqdn,
                    source="subdomain-wordlist",
                    canonical_name=cname,
                    ipv4_addresses=v4,
                    ipv6_addresses=v6,
                    resolved=True,
                    errors=[],
                )
            )
            found_candidates.append(
                HostnameCandidate(
                    hostname=fqdn,
                    source="subdomain-wordlist",
                    certificate_fingerprint="",
                )
            )
        if progress_callback and (completed == total or completed % 50 == 0 or ips):
            progress_callback(completed, total, fqdn)

    tasks = [asyncio.create_task(probe_label(label)) for label in labels]
    interrupted = False
    try:
        await asyncio.gather(*tasks)
    except (asyncio.CancelledError, KeyboardInterrupt):
        interrupted = True
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    found_resolutions.sort(key=lambda item: item.hostname)
    found_candidates.sort(key=lambda item: item.hostname)
    return SubdomainDiscoveryResult(
        base_domain=base_domain,
        wordlist=wordlist_name,
        checked_count=completed,
        found_count=len(found_resolutions),
        wildcard_detected=wildcard_detected,
        wildcard_ips=sorted(wildcard_ips),
        interrupted=interrupted,
        note=(
            f"Wildcard DNS detected ({', '.join(sorted(wildcard_ips))}); matching wildcard records filtered."
            if wildcard_detected
            else ""
        ),
        resolutions=found_resolutions,
        candidates=found_candidates,
    )


def discover_subdomains(
    hostname: str | None,
    *,
    wordlist_path: Path | None = None,
    timeout: float = DEFAULT_SUBDOMAIN_TIMEOUT,
    concurrency: int = DEFAULT_SUBDOMAIN_CONCURRENCY,
    limit: int = MAX_SUBDOMAIN_ENTRIES,
    use_crtsh: bool = True,
    progress_callback: Callable[[int, int, str], None] | None = None,
) -> SubdomainDiscoveryResult:
    """Automatically enumerate subdomains via passive CT logs (crt.sh) + bundled 20k wordlist."""
    base_domain = extract_base_domain(hostname)
    if base_domain is None:
        return SubdomainDiscoveryResult(
            base_domain=None,
            wordlist=(wordlist_path.name if wordlist_path else DEFAULT_SUBDOMAIN_WORDLIST.name),
            note="Skipped subdomain enumeration (target is an IP address or localhost).",
        )

    labels, wordlist_name = load_subdomain_labels(wordlist_path, limit=limit)
    crtsh_hosts = query_crtsh_subdomains(base_domain, timeout=min(max(timeout, 2.0), 4.0)) if use_crtsh else []
    suffix = "." + base_domain
    label_set = set(labels)
    for fqdn in crtsh_hosts:
        if fqdn.endswith(suffix):
            sub_label = fqdn[: -len(suffix)]
            if sub_label and sub_label not in label_set:
                label_set.add(sub_label)
                labels.append(sub_label)

    if not labels:
        return SubdomainDiscoveryResult(
            base_domain=base_domain,
            wordlist=wordlist_name,
            note="Subdomain wordlist not found or empty.",
        )

    effective_timeout = min(max(timeout, 0.5), DEFAULT_SUBDOMAIN_TIMEOUT)
    try:
        result = asyncio.run(
            _discover_subdomains_async(
                base_domain,
                labels,
                wordlist_name,
                timeout=effective_timeout,
                concurrency=concurrency,
                progress_callback=progress_callback,
            )
        )
        result.crtsh_count = len(crtsh_hosts)
        if crtsh_hosts:
            crtsh_set = set(crtsh_hosts)
            for cand in result.candidates:
                if cand.hostname in crtsh_set:
                    cand.source = "crt.sh+dns"
            for res in result.resolutions:
                if res.hostname in crtsh_set:
                    res.source = "crt.sh+dns"
        return result
    except KeyboardInterrupt:
        return SubdomainDiscoveryResult(
            base_domain=base_domain,
            wordlist=wordlist_name,
            crtsh_count=len(crtsh_hosts),
            interrupted=True,
            note="Subdomain enumeration interrupted by user.",
        )
