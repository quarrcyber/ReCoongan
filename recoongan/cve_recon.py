"""Passive technology to CVE intelligence mapping with multi-layer false-positive reduction.

This module only uses evidence already collected by the HTTP reconnaissance
pipeline. It never sends a probe or exploit payload to the target. Lookups combine:
  1. A curated, branch-aware offline high-signal CVE database (web servers, TLS, PHP, CMS, JS).
  2. Public OSV ecosystem queries (with local SQLite cache & offline mode).
  3. Optional NVD 2.0 enrichment strictly filtered by structured CPE product + version ranges.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

import httpx

from .models import CVECandidate, CVEIntelligence, HTTPIndicator, HTTPIntelligence, TechEvidence


OSV_ENDPOINT = "https://api.osv.dev/v1/query"
NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_CACHE = Path.home() / ".cache" / "recoongan" / "cve.sqlite3"

_VERSION = r"(?:v)?(?P<version>\d+(?:\.\d+){1,3}(?:[a-z]|p\d+|[-+._][0-9A-Za-z]+)?)"
_PRODUCT_VERSION = re.compile(
    rf"(?P<product>[A-Za-z][A-Za-z0-9_.+\-]{{1,48}})\s*(?:/|@|\s+v?){_VERSION}",
    re.IGNORECASE,
)
_ASSET_VERSION = re.compile(
    rf"(?P<product>[A-Za-z][A-Za-z0-9_.+\-]{{1,48}})[_-]{_VERSION}",
    re.IGNORECASE,
)
_VERSION_ONLY = re.compile(rf"\b{_VERSION}\b", re.IGNORECASE)

# Non-software tokens that frequently appear in HTTP headers/HTML and must never be queried.
IGNORED_PRODUCTS: frozenset[str] = frozenset({
    "http", "https", "html", "xhtml", "xml", "utf", "iso", "ascii", "mozilla",
    "applewebkit", "chrome", "safari", "firefox", "gecko", "trident", "webkit",
    "max-age", "version", "tls", "ssl", "ipv4", "ipv6", "rfc", "w3c", "svg",
})

DISTRO_MARKERS: tuple[str, ...] = (
    "ubuntu", "debian", "centos", "red hat", "rhel", "fedora", "almalinux",
    "rocky", "alpine", "suse", "opensuse", "amzn", "amazon linux",
)
WINDOWS_MARKERS: tuple[str, ...] = ("win32", "win64", "windows", "microsoft-iis", "asp.net")
UNIX_MARKERS: tuple[str, ...] = (*DISTRO_MARKERS, "unix", "linux", "freebsd", "openbsd", "darwin")


# Product names that can be queried reliably through the OSV ecosystem model.
PACKAGE_ALIASES: dict[str, tuple[str, str]] = {
    "jquery": ("npm", "jquery"),
    "bootstrap": ("npm", "bootstrap"),
    "express": ("npm", "express"),
    "react": ("npm", "react"),
    "react-dom": ("npm", "react-dom"),
    "vue": ("npm", "vue"),
    "angular": ("npm", "@angular/core"),
    "lodash": ("npm", "lodash"),
    "axios": ("npm", "axios"),
    "webpack": ("npm", "webpack"),
    "next": ("npm", "next"),
    "next.js": ("npm", "next"),
    "django": ("PyPI", "Django"),
    "flask": ("PyPI", "Flask"),
    "werkzeug": ("PyPI", "Werkzeug"),
    "gunicorn": ("PyPI", "gunicorn"),
    "requests": ("PyPI", "requests"),
    "rails": ("RubyGems", "rails"),
    "ruby-on-rails": ("RubyGems", "rails"),
    "spring": ("Maven", "org.springframework:spring-core"),
    "laravel": ("Packagist", "laravel/framework"),
}

# Canonical product aliases for offline CVE_DB + NVD CPE matching.
CANONICAL_PRODUCTS: dict[str, str] = {
    "apache": "apache",
    "httpd": "apache",
    "apache-httpd": "apache",
    "nginx": "nginx",
    "openssl": "openssl",
    "php": "php",
    "tomcat": "tomcat",
    "apache-tomcat": "tomcat",
    "coyote": "tomcat",
    "iis": "iis",
    "microsoft-iis": "iis",
    "jquery": "jquery",
    "bootstrap": "bootstrap",
    "wordpress": "wordpress",
    "lighttpd": "lighttpd",
    "openssh": "openssh",
    "express": "express",
    "django": "django",
    "flask": "flask",
    "werkzeug": "werkzeug",
    "drupal": "drupal",
    "joomla": "joomla",
}

# Expected NVD CPE (vendor, product) pairs to eliminate unrelated keywordSearch false positives.
CPE_TARGETS: dict[str, tuple[tuple[str | None, str], ...]] = {
    "apache": (("apache", "http_server"),),
    "nginx": (("f5", "nginx"), ("nginx", "nginx")),
    "openssl": (("openssl", "openssl"),),
    "php": (("php", "php"),),
    "tomcat": (("apache", "tomcat"),),
    "iis": (("microsoft", "internet_information_services"), ("microsoft", "iis")),
    "jquery": (("jquery", "jquery"), ("openjsf", "jquery")),
    "bootstrap": (("getbootstrap", "bootstrap"), ("twbs", "bootstrap")),
    "wordpress": (("wordpress", "wordpress"),),
    "lighttpd": (("lighttpd", "lighttpd"),),
    "openssh": (("openbsd", "openssh"),),
    "express": (("expressjs", "express"), ("openjsf", "express")),
    "django": (("djangoproject", "django"),),
    "flask": (("palletsprojects", "flask"),),
    "werkzeug": (("palletsprojects", "werkzeug"),),
}


# Branch-aware curated offline CVE knowledge base.
# Each entry uses `specs` (list of OR-ed branch ranges) so fixed LTS/minor branches
# (e.g. PHP 8.1.29, PHP 8.2.20, nginx 1.20.1, Bootstrap 3.4.1) never trigger false positives.
# Optional `os` ("windows" | "unix") prevents OS-mismatched false positives.
CVE_DB: dict[str, list[dict[str, Any]]] = {
    "apache": [
        {
            "id": "CVE-2021-41773", "cvss": 7.5,
            "specs": [{"exact": ["2.4.49"]}],
            "desc": "Path traversal and file disclosure in Apache HTTP Server 2.4.49; can lead to RCE when mod_cgi is enabled.",
            "rec": "Upgrade to Apache httpd 2.4.51 or later.",
        },
        {
            "id": "CVE-2021-42013", "cvss": 9.8,
            "specs": [{"exact": ["2.4.49", "2.4.50"]}],
            "desc": "Incomplete fix for CVE-2021-41773; path traversal to RCE in Apache 2.4.49/2.4.50.",
            "rec": "Upgrade to Apache httpd 2.4.51 or later.",
        },
        {
            "id": "CVE-2021-40438", "cvss": 9.0,
            "specs": [{"ge": "2.4.0", "lt": "2.4.49"}],
            "desc": "SSRF in mod_proxy allowing an attacker to forward requests to a chosen origin.",
            "rec": "Upgrade to Apache httpd 2.4.49 or later.",
        },
        {
            "id": "CVE-2019-0211", "cvss": 7.8, "os": "unix",
            "specs": [{"ge": "2.4.17", "lt": "2.4.39"}],
            "desc": "Local privilege escalation via Apache scoreboard on Unix systems.",
            "rec": "Upgrade to Apache httpd 2.4.39 or later.",
        },
        {
            "id": "CVE-2017-15715", "cvss": 8.1,
            "specs": [{"ge": "2.4.0", "lt": "2.4.30"}],
            "desc": "Trailing-newline FilesMatch bypass allowing upload filter evasion.",
            "rec": "Upgrade to Apache httpd 2.4.30 or later.",
        },
    ],
    "nginx": [
        {
            "id": "CVE-2021-23017", "cvss": 7.7,
            "specs": [{"ge": "0.6.18", "lt": "1.20.1"}],
            "desc": "Off-by-one in the nginx DNS resolver; may allow memory overwrite or crash.",
            "rec": "Upgrade to nginx 1.20.1 / 1.21.0 or later.",
        },
        {
            "id": "CVE-2019-20372", "cvss": 5.3,
            "specs": [{"ge": "0.7.12", "lt": "1.17.7"}],
            "desc": "HTTP request smuggling via error_page directives in nginx.",
            "rec": "Upgrade to nginx 1.17.7 or later.",
        },
        {
            "id": "CVE-2013-2028", "cvss": 7.5,
            "specs": [{"ge": "1.3.9", "lt": "1.4.1"}],
            "desc": "Stack buffer overflow in chunked transfer decoding.",
            "rec": "Upgrade to nginx 1.4.1 / 1.5.0 or later.",
        },
    ],
    "openssl": [
        {
            "id": "CVE-2014-0160", "cvss": 7.5,
            "specs": [{"ge": "1.0.1", "le": "1.0.1f"}],
            "desc": "Heartbleed — TLS heartbeat over-read leaking process memory.",
            "rec": "Upgrade to OpenSSL 1.0.1g+ and rotate exposed keys/secrets.",
        },
        {
            "id": "CVE-2022-3602", "cvss": 7.5,
            "specs": [{"ge": "3.0.0", "le": "3.0.6"}],
            "desc": "X.509 email address 4-byte stack buffer overflow (punycode).",
            "rec": "Upgrade to OpenSSL 3.0.7 or later.",
        },
        {
            "id": "CVE-2016-2107", "cvss": 5.9,
            "specs": [
                {"ge": "1.0.1", "lt": "1.0.1t"},
                {"ge": "1.0.2", "lt": "1.0.2h"},
            ],
            "desc": "Padding-oracle in AES-NI CBC MAC check.",
            "rec": "Upgrade to OpenSSL 1.0.1t / 1.0.2h or later.",
        },
    ],
    "php": [
        {
            "id": "CVE-2019-11043", "cvss": 9.8,
            "specs": [
                {"ge": "7.1.0", "lt": "7.1.33"},
                {"ge": "7.2.0", "lt": "7.2.24"},
                {"ge": "7.3.0", "lt": "7.3.11"},
            ],
            "desc": "Buffer underflow in php-fpm with certain nginx configurations leading to RCE.",
            "rec": "Upgrade to PHP 7.1.33 / 7.2.24 / 7.3.11 or later.",
        },
        {
            "id": "CVE-2024-4577", "cvss": 9.8, "os": "windows",
            "specs": [
                {"ge": "8.1.0", "lt": "8.1.29"},
                {"ge": "8.2.0", "lt": "8.2.20"},
                {"ge": "8.3.0", "lt": "8.3.8"},
            ],
            "desc": "PHP-CGI argument injection on Windows (Best-Fit encoding) allowing RCE.",
            "rec": "Upgrade to PHP 8.1.29 / 8.2.20 / 8.3.8 or later; avoid php-cgi on Windows.",
        },
        {
            "id": "CVE-2019-11039", "cvss": 5.9,
            "specs": [
                {"ge": "7.1.0", "lt": "7.1.30"},
                {"ge": "7.2.0", "lt": "7.2.19"},
                {"ge": "7.3.0", "lt": "7.3.6"},
            ],
            "desc": "Heap out-of-bounds read in EXIF parsing.",
            "rec": "Upgrade PHP to a supported patched release.",
        },
    ],
    "tomcat": [
        {
            "id": "CVE-2020-1938", "cvss": 9.8,
            "specs": [
                {"ge": "6.0.0", "lt": "7.0.100"},
                {"ge": "8.5.0", "lt": "8.5.51"},
                {"ge": "9.0.0", "lt": "9.0.31"},
            ],
            "desc": "Ghostcat — AJP connector file read/inclusion, can lead to RCE.",
            "rec": "Upgrade Tomcat and disable/secure the AJP connector (port 8009).",
        },
        {
            "id": "CVE-2017-12617", "cvss": 8.1,
            "specs": [
                {"ge": "7.0.0", "lt": "7.0.81"},
                {"ge": "8.0.0", "lt": "8.0.46"},
                {"ge": "8.5.0", "lt": "8.5.20"},
                {"ge": "9.0.0", "lt": "9.0.1"},
            ],
            "desc": "JSP upload RCE when HTTP PUT is enabled (readonly=false).",
            "rec": "Set DefaultServlet readonly=true and upgrade Tomcat.",
        },
    ],
    "iis": [
        {
            "id": "CVE-2015-1635", "cvss": 10.0, "os": "windows",
            "specs": [{"exact": ["7.5", "8.0", "8.5"]}],
            "desc": "HTTP.sys remote code execution via crafted Range header (MS15-034).",
            "rec": "Apply MS15-034 and current Windows security updates.",
        },
    ],
    "jquery": [
        {
            "id": "CVE-2020-11022", "cvss": 6.1,
            "specs": [{"ge": "1.2.0", "lt": "3.5.0"}],
            "desc": "XSS when passing untrusted HTML containing self-closing tags to jQuery DOM methods.",
            "rec": "Upgrade jQuery to 3.5.0 or later.",
        },
        {
            "id": "CVE-2019-11358", "cvss": 6.1,
            "specs": [{"ge": "1.0.0", "lt": "3.4.0"}],
            "desc": "Prototype pollution via jQuery.extend(true, {}, ...).",
            "rec": "Upgrade jQuery to 3.4.0 or later.",
        },
    ],
    "bootstrap": [
        {
            "id": "CVE-2019-8331", "cvss": 6.1,
            "specs": [
                {"ge": "3.0.0", "lt": "3.4.1"},
                {"ge": "4.0.0", "lt": "4.3.1"},
            ],
            "desc": "XSS in the data-template property of Bootstrap tooltip/popover plugins.",
            "rec": "Upgrade Bootstrap to 3.4.1 / 4.3.1 or later.",
        },
        {
            "id": "CVE-2018-14041", "cvss": 6.1,
            "specs": [
                {"ge": "3.0.0", "lt": "3.4.0"},
                {"ge": "4.0.0", "lt": "4.1.2"},
            ],
            "desc": "XSS in the data-target property of the scrollspy component.",
            "rec": "Upgrade Bootstrap to 3.4.0 / 4.1.2 or later.",
        },
    ],
    "wordpress": [
        {
            "id": "CVE-2022-21661", "cvss": 8.0,
            "specs": [{"ge": "3.7.0", "lt": "5.8.3"}],
            "desc": "SQL injection via WP_Query in WordPress core before 5.8.3.",
            "rec": "Update WordPress core to 5.8.3 or latest.",
        },
        {
            "id": "CVE-2019-17671", "cvss": 5.3,
            "specs": [{"ge": "3.7.0", "lt": "5.2.4"}],
            "desc": "Unauthenticated viewing of private/draft posts via static query var.",
            "rec": "Update WordPress core to 5.2.4 or latest.",
        },
    ],
    "lighttpd": [
        {
            "id": "CVE-2019-11072", "cvss": 5.0,
            "specs": [{"ge": "1.4.0", "lt": "1.4.54"}],
            "desc": "Potential mod_cgi buffer over-read.",
            "rec": "Upgrade lighttpd to 1.4.54 or later.",
        },
    ],
}


def _norm_ver(version: str) -> tuple[int, ...] | None:
    """Normalize version strings including letter/patch suffixes (e.g. 1.0.1f, 9.8p1)."""
    if not version:
        return None
    m = re.search(r"(\d+(?:\.\d+)*)(?:([a-z])|p(\d+))?", str(version).strip(), re.IGNORECASE)
    if not m:
        return None
    parts = [int(x) for x in m.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    if m.group(2):
        parts.append(ord(m.group(2).lower()) - ord("a") + 1)
    elif m.group(3):
        parts.append(int(m.group(3)))
    else:
        parts.append(0)
    return tuple(parts)


def _cmp_ver(a: str, b: str) -> int | None:
    na, nb = _norm_ver(a), _norm_ver(b)
    if na is None or nb is None:
        return None
    return (na > nb) - (na < nb)


def _matches_spec(version: str, spec: dict[str, Any]) -> bool:
    if not version:
        return False
    if "exact" in spec:
        return any(_cmp_ver(version, e) == 0 for e in spec["exact"])
    if not any(k in spec for k in ("ge", "gt", "lt", "le")):
        return False
    if "ge" in spec:
        c = _cmp_ver(version, spec["ge"])
        if c is None or c < 0:
            return False
    if "gt" in spec:
        c = _cmp_ver(version, spec["gt"])
        if c is None or c <= 0:
            return False
    if "lt" in spec:
        c = _cmp_ver(version, spec["lt"])
        if c is None or c >= 0:
            return False
    if "le" in spec:
        c = _cmp_ver(version, spec["le"])
        if c is None or c > 0:
            return False
    return True


def _matches_any_spec(version: str, specs: list[dict[str, Any]]) -> bool:
    return any(_matches_spec(version, spec) for spec in specs)


def _severity_from_cvss(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "INFO"


def _cvss_sort_key(candidate: CVECandidate) -> tuple[float, int]:
    try:
        score = float(candidate.cvss) if candidate.cvss is not None else 0.0
    except ValueError:
        score = 0.0
    conf_rank = {"high": 3, "medium": 2, "low": 1}.get(candidate.confidence.lower(), 0)
    return (score, conf_rank)


def _clean_product(value: str) -> str:
    value = value.strip().strip("/:@[](){}")
    value = re.sub(r"\s+", "-", value)
    return value.strip("-_").lower()


def _ecosystem_for(product: str) -> tuple[str | None, str]:
    key = _clean_product(product)
    ecosystem_package = PACKAGE_ALIASES.get(key)
    if ecosystem_package:
        return ecosystem_package
    return None, CANONICAL_PRODUCTS.get(key, key)


def _clean_version(value: str) -> str:
    """Keep release portion including OpenSSL-style letter suffixes (e.g. 1.0.1f, 3.4.1)."""
    match = re.match(r"\d+(?:\.\d+){1,3}(?:[a-z](?![a-z])|p\d+)?", value, re.IGNORECASE)
    return match.group(0) if match else value


def _detect_os_and_distro(http_intelligence: HTTPIntelligence | None) -> tuple[str | None, str | None]:
    """Detect observed OS family ('windows' | 'unix') and Linux distro marker for FP reduction."""
    if http_intelligence is None:
        return None, None
    blob_parts = [
        http_intelligence.server or "",
        http_intelligence.powered_by or "",
        *(i.evidence for i in http_intelligence.technology_hints),
    ]
    blob = " ".join(blob_parts).lower()
    distro = next((d for d in DISTRO_MARKERS if d in blob), None)
    if any(w in blob for w in WINDOWS_MARKERS):
        return "windows", distro
    if distro or any(u in blob for u in UNIX_MARKERS):
        return "unix", distro
    return None, None


def _indicator_pairs(indicator: HTTPIndicator) -> list[tuple[str, str]]:
    """Extract product/version pairs from a single observed indicator."""
    text = f"{indicator.name}: {indicator.evidence}"
    pairs: list[tuple[str, str]] = []
    for pattern in (_PRODUCT_VERSION, _ASSET_VERSION):
        for match in pattern.finditer(text):
            product = _clean_product(match.group("product"))
            if not product or product in IGNORED_PRODUCTS:
                continue
            version = _clean_version(match.group("version"))
            if product and (product, version) not in pairs:
                pairs.append((product, version))

    if not pairs:
        versions = _VERSION_ONLY.findall(indicator.evidence)
        label = indicator.name.lower()
        product = None
        for candidate in (*PACKAGE_ALIASES, *CANONICAL_PRODUCTS):
            if candidate in label:
                product = candidate
                break
        if product is None and "version" in label:
            candidate_prod = _clean_product(label.replace("version", ""))
            if candidate_prod and candidate_prod not in IGNORED_PRODUCTS:
                product = candidate_prod
        if product and versions:
            pairs.append((_clean_product(product), _clean_version(versions[0])))

    return pairs


def _extract_body_versions(body: str) -> list[TechEvidence]:
    """Passively extract JS library & CMS generator versions from already-fetched HTML."""
    if not body:
        return []
    sample = body[:100_000]
    found: list[TechEvidence] = []
    seen: set[tuple[str, str]] = set()

    def add(product: str, version: str, source: str, evidence: str) -> None:
        ecosystem, pkg = _ecosystem_for(product)
        ver = _clean_version(version)
        if (pkg, ver) in seen:
            return
        seen.add((pkg, ver))
        found.append(TechEvidence(
            product=pkg,
            version=ver,
            ecosystem=ecosystem,
            source=source,
            confidence="medium",
            evidence=evidence,
        ))

    asset_patterns = (
        ("jquery", re.compile(r"jquery(?:[-.](\d+\.\d+(?:\.\d+)?))(?:\.min)?\.js", re.IGNORECASE)),
        ("bootstrap", re.compile(r"bootstrap(?:[-/@](\d+\.\d+(?:\.\d+)?))", re.IGNORECASE)),
        ("lodash", re.compile(r"lodash(?:[-/@](\d+\.\d+(?:\.\d+)?))", re.IGNORECASE)),
        ("angular", re.compile(r'ng-version=["\'](\d+\.\d+(?:\.\d+)?)["\']', re.IGNORECASE)),
        ("vue", re.compile(r"vue(?:[-/@](\d+\.\d+(?:\.\d+)?))(?:\.min|\.global|\.runtime)?\.js", re.IGNORECASE)),
    )
    for prod, pattern in asset_patterns:
        for match in pattern.finditer(sample):
            add(prod, match.group(1), "html:asset", match.group(0)[:120])

    gen_match = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
        sample,
        re.IGNORECASE,
    )
    if gen_match:
        gen_val = gen_match.group(1).strip()
        for cms in ("wordpress", "drupal", "joomla"):
            cm = re.search(rf"{cms}\s+(\d+\.\d+(?:\.\d+)?)", gen_val, re.IGNORECASE)
            if cm:
                add(cms, cm.group(1), "html:meta-generator", gen_val[:120])
    return found


def extract_technology_evidence(
    http_intelligence: HTTPIntelligence | None,
    *,
    body_text: str | None = None,
) -> list[TechEvidence]:
    """Convert observed HTTP indicators (and optional HTML body) into versioned evidence."""
    results: list[TechEvidence] = []
    seen: set[tuple[str, str, str]] = set()

    if http_intelligence is not None:
        indicators: list[HTTPIndicator] = []
        indicators.extend(http_intelligence.technology_hints)
        indicators.extend(http_intelligence.framework_indicators)
        indicators.extend(http_intelligence.metadata)

        for indicator in indicators:
            for product, version in _indicator_pairs(indicator):
                ecosystem, package = _ecosystem_for(product)
                key = (package, version, indicator.evidence)
                if key in seen:
                    continue
                seen.add(key)
                results.append(TechEvidence(
                    product=package,
                    version=version,
                    ecosystem=ecosystem,
                    source=f"{indicator.category}:{indicator.name}",
                    confidence=indicator.confidence.lower(),
                    evidence=indicator.evidence,
                ))

    if body_text:
        existing_pv = {(item.product, item.version) for item in results}
        for item in _extract_body_versions(body_text):
            if (item.product, item.version) not in existing_pv:
                existing_pv.add((item.product, item.version))
                results.append(item)

    return results


def _lookup_curated_offline(
    technologies: list[TechEvidence],
    *,
    os_family: str | None,
    distro: str | None,
) -> list[CVECandidate]:
    """Match observed versions against the branch-aware, OS-gated curated CVE_DB."""
    candidates: list[CVECandidate] = []
    for evidence in technologies:
        canonical = CANONICAL_PRODUCTS.get(evidence.product.lower(), evidence.product.lower())
        entries = CVE_DB.get(canonical, [])
        for entry in entries:
            required_os = entry.get("os")
            if required_os and os_family and required_os != os_family:
                # Eliminate OS-mismatched false positives (e.g. Windows-only CVE on Ubuntu).
                continue
            if not _matches_any_spec(evidence.version, entry["specs"]):
                continue
            cvss = float(entry["cvss"])
            severity = _severity_from_cvss(cvss)
            confidence = "low" if distro else ("medium" if evidence.confidence in {"high", "medium"} else "low")
            backport_note = (
                f" [Note: {distro} distro banner detected; verify backported package patch]"
                if distro
                else ""
            )
            summary = f"{entry['desc']} Recommendation: {entry['rec']}{backport_note}"
            candidates.append(
                CVECandidate(
                    cve_id=entry["id"],
                    product=evidence.product,
                    version=evidence.version,
                    summary=summary[:1000],
                    severity=severity,
                    cvss=str(cvss),
                    confidence=confidence,
                    evidence_source=f"curated-db; {evidence.source}; {evidence.evidence}",
                    references=[f"https://nvd.nist.gov/vuln/detail/{entry['id']}"],
                )
            )
    return candidates


def _cache_connection(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute(
        """CREATE TABLE IF NOT EXISTS osv_cache (
            ecosystem TEXT NOT NULL,
            package TEXT NOT NULL,
            version TEXT NOT NULL,
            response TEXT NOT NULL,
            fetched_at TEXT NOT NULL,
            PRIMARY KEY (ecosystem, package, version)
        )"""
    )
    return connection


def _cached_response(path: Path, ecosystem: str, package: str, version: str) -> dict[str, Any] | None:
    try:
        connection = _cache_connection(path)
        try:
            row = connection.execute(
                "SELECT response FROM osv_cache WHERE ecosystem=? AND package=? AND version=?",
                (ecosystem, package, version),
            ).fetchone()
        finally:
            connection.close()
    except (OSError, sqlite3.Error):
        return None
    if not row:
        return None
    try:
        value = json.loads(row[0])
    except (TypeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _store_response(path: Path, ecosystem: str, package: str, version: str, response: dict[str, Any]) -> None:
    from datetime import datetime, timezone

    connection = _cache_connection(path)
    try:
        connection.execute(
            "INSERT OR REPLACE INTO osv_cache(ecosystem, package, version, response, fetched_at) VALUES (?, ?, ?, ?, ?)",
            (ecosystem, package, version, json.dumps(response, ensure_ascii=False), datetime.now(timezone.utc).isoformat()),
        )
        connection.commit()
    finally:
        connection.close()


def query_osv_package(
    ecosystem: str,
    package: str,
    version: str,
    *,
    timeout: float = 5.0,
    cache_path: Path | None = None,
) -> dict[str, Any]:
    """Query OSV and cache the raw response for repeatable offline use."""
    payload = {"package": {"ecosystem": ecosystem, "name": package}, "version": version}
    response = httpx.post(
        OSV_ENDPOINT,
        json=payload,
        timeout=timeout,
        headers={"User-Agent": "ReCoongan passive CVE intelligence"},
    )
    response.raise_for_status()
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("OSV returned a non-object response")
    if cache_path is not None:
        try:
            _store_response(cache_path, ecosystem, package, version, data)
        except (OSError, sqlite3.Error):
            pass
    return data


def _nvd_cvss(cve: dict[str, Any]) -> tuple[str | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        metric = entries[0] if isinstance(entries[0], dict) else {}
        data = metric.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or metric.get("baseSeverity")
        return (
            str(severity).upper() if severity else None,
            str(score) if score is not None else None,
        )
    return None, None


def _nvd_cpe_matches_version(cve: dict[str, Any], product: str, version: str) -> tuple[bool, bool]:
    """Verify whether NVD structured CPE configurations confirm product + version is vulnerable.

    Returns (has_cpe_data, is_match):
      - (True, True)  -> structured CPE confirms product & version range match.
      - (True, False) -> structured CPE exists and proves product or version does NOT match (FP rejected!).
      - (False, False)-> CVE had no structured CPE blocks to verify against.
    """
    configurations = cve.get("configurations") or []
    canonical = CANONICAL_PRODUCTS.get(product.lower(), product.lower())
    expected_pairs = CPE_TARGETS.get(canonical, ((None, canonical.replace("-", "_")), (None, canonical)))

    has_cpe = False
    for config in configurations:
        if not isinstance(config, dict):
            continue
        for node in config.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict):
                    continue
                criteria = str(match.get("criteria") or "")
                parts = criteria.split(":")
                if len(parts) < 6 or not criteria.startswith("cpe:2.3:"):
                    continue
                has_cpe = True
                if not match.get("vulnerable", True):
                    continue
                cpe_vendor, cpe_product, cpe_version = parts[3].lower(), parts[4].lower(), parts[5]
                product_ok = any(
                    (exp_v is None or cpe_vendor == exp_v) and cpe_product == exp_p
                    for exp_v, exp_p in expected_pairs
                )
                if not product_ok:
                    continue

                spec: dict[str, Any] = {}
                if match.get("versionStartIncluding"):
                    spec["ge"] = str(match["versionStartIncluding"])
                if match.get("versionStartExcluding"):
                    spec["gt"] = str(match["versionStartExcluding"])
                if match.get("versionEndIncluding"):
                    spec["le"] = str(match["versionEndIncluding"])
                if match.get("versionEndExcluding"):
                    spec["lt"] = str(match["versionEndExcluding"])

                if spec:
                    if _matches_spec(version, spec):
                        return True, True
                elif cpe_version not in {"*", "-", ""}:
                    if _cmp_ver(version, cpe_version) == 0:
                        return True, True

    return has_cpe, False


def lookup_nvd(
    product: str,
    version: str,
    *,
    timeout: float = 8.0,
    api_key: str | None = None,
) -> list[dict[str, Any]]:
    """Query NVD 2.0 and filter results against structured CPE product + version ranges."""
    headers = {"User-Agent": "ReCoongan passive CVE intelligence"}
    if api_key:
        headers["apiKey"] = api_key
    response = httpx.get(
        NVD_ENDPOINT,
        params={"keywordSearch": f"{product} {version}", "resultsPerPage": 10},
        timeout=timeout,
        headers=headers,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("NVD returned a non-object response")

    findings: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities", [])[:10]:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not cve.get("id"):
            continue
        has_cpe, cpe_ok = _nvd_cpe_matches_version(cve, product, version)
        # Reject CVEs whose structured CPE data proves this product/version is NOT affected.
        if has_cpe and not cpe_ok:
            continue
        descriptions = cve.get("descriptions") or []
        summary = next(
            (entry.get("value", "") for entry in descriptions if entry.get("lang") == "en"),
            "",
        )
        severity, cvss = _nvd_cvss(cve)
        references = [
            str(entry.get("url"))
            for entry in cve.get("references", []) or []
            if isinstance(entry, dict) and entry.get("url")
        ][:5]
        findings.append({
            "cve_id": str(cve["id"]),
            "summary": summary[:1000] or "No summary supplied by NVD",
            "severity": severity,
            "cvss": cvss,
            "cpe_verified": cpe_ok,
            "references": references,
        })
        if len(findings) >= 5:
            break
    return findings


def _severity(vulnerability: dict[str, Any]) -> tuple[str | None, str | None]:
    database = vulnerability.get("database_specific")
    if isinstance(database, dict) and database.get("severity"):
        severity = str(database["severity"])
    else:
        severity = None
    cvss = None
    for item in vulnerability.get("severity", []) or []:
        if not isinstance(item, dict):
            continue
        score = item.get("score")
        if score is not None:
            cvss = str(score)
            break
    return severity, cvss


def _candidate(vulnerability: dict[str, Any], evidence: TechEvidence, *, distro: str | None = None) -> CVECandidate | None:
    aliases = [str(alias) for alias in vulnerability.get("aliases", []) or []]
    cve_id = next((alias for alias in aliases if alias.upper().startswith("CVE-")), None)
    cve_id = cve_id or vulnerability.get("id") or next(iter(aliases), None)
    if not cve_id:
        return None
    severity, cvss = _severity(vulnerability)
    references = [
        str(item.get("url"))
        for item in vulnerability.get("references", []) or []
        if isinstance(item, dict) and item.get("url")
    ][:5]
    summary = str(vulnerability.get("summary") or vulnerability.get("details") or "No summary supplied by OSV")
    confidence = "low" if distro else ("medium" if evidence.confidence in {"high", "medium"} else "low")
    return CVECandidate(
        cve_id=str(cve_id),
        product=evidence.product,
        version=evidence.version,
        summary=summary[:1000],
        severity=severity,
        cvss=cvss,
        confidence=confidence,
        evidence_source=f"{evidence.source}; {evidence.evidence}",
        references=references,
    )


def collect_cve_intelligence(
    http_intelligence: HTTPIntelligence | None,
    *,
    response: httpx.Response | None = None,
    offline: bool = False,
    cache_path: str | Path | None = None,
    timeout: float = 5.0,
    use_nvd: bool = False,
    nvd_timeout: float = 8.0,
    nvd_api_key: str | None = None,
) -> CVEIntelligence:
    """Map observed versions to potential CVEs with branch, OS, distro, and CPE FP reduction."""
    nvd_blocked = offline and use_nvd
    use_nvd = use_nvd and not offline

    body_text = None
    if response is not None:
        try:
            body_text = response.text
        except Exception:
            body_text = None

    technologies = extract_technology_evidence(http_intelligence, body_text=body_text)
    os_family, distro = _detect_os_and_distro(http_intelligence)
    mode = "offline" if offline else "online"
    result = CVEIntelligence(
        enabled=True,
        mode=mode,
        technologies=technologies,
        candidates=[],
        nvd_used=use_nvd,
        nvd_status="requested" if use_nvd else "not_requested",
    )
    if nvd_blocked:
        result.nvd_status = "disabled_offline"
    if not technologies:
        result.lookup_status = "no_versioned_evidence"
        if use_nvd:
            result.nvd_status = "no_versioned_evidence"
        return result

    seen_candidates: set[tuple[str, str, str]] = set()

    # 1. Curated branch-aware & OS-gated offline CVE DB (always runs, zero network traffic).
    for curated in _lookup_curated_offline(technologies, os_family=os_family, distro=distro):
        key = (curated.cve_id, curated.product, curated.version)
        if key not in seen_candidates:
            seen_candidates.add(key)
            result.candidates.append(curated)

    # 2. OSV ecosystem lookup (online or local SQLite cache).
    cache = Path(cache_path).expanduser() if cache_path else DEFAULT_CACHE
    supported = 0
    for evidence in technologies:
        if not evidence.ecosystem:
            continue
        supported += 1
        package_key = f"{evidence.ecosystem}:{evidence.product}@{evidence.version}"
        result.queried_packages.append(package_key)
        data = _cached_response(cache, evidence.ecosystem, evidence.product, evidence.version) if offline else None
        try:
            if data is None and offline:
                raise LookupError("no cached OSV response")
            if data is None:
                data = query_osv_package(
                    evidence.ecosystem,
                    evidence.product,
                    evidence.version,
                    timeout=timeout,
                    cache_path=cache,
                )
        except (httpx.HTTPError, OSError, sqlite3.Error, ValueError, LookupError) as exc:
            result.errors.append(f"{package_key}: {exc}")
            continue
        for vulnerability in data.get("vulns", []) or []:
            if not isinstance(vulnerability, dict):
                continue
            item = _candidate(vulnerability, evidence, distro=distro)
            if item is None:
                continue
            key = (item.cve_id, item.product, item.version)
            if key not in seen_candidates:
                seen_candidates.add(key)
                result.candidates.append(item)

    if supported == 0:
        result.lookup_status = "completed" if result.candidates else "no_supported_packages"
    elif result.errors and result.candidates:
        result.lookup_status = "partial"
    elif result.errors:
        result.lookup_status = "lookup_failed" if not offline else "offline_cache_miss"
    else:
        result.lookup_status = "completed"

    # 3. Optional NVD 2.0 enrichment with structured CPE product + version-range verification.
    if use_nvd:
        api_key = nvd_api_key or os.environ.get("NVD_API_KEY")
        nvd_errors: list[str] = []
        nvd_evidence = list(technologies)
        max_workers = min(2, len(nvd_evidence))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(
                    lookup_nvd,
                    evidence.product,
                    evidence.version,
                    timeout=nvd_timeout,
                    api_key=api_key,
                ): evidence
                for evidence in nvd_evidence
            }
            for future in concurrent.futures.as_completed(futures):
                evidence = futures[future]
                package_key = f"{evidence.product}@{evidence.version}"
                try:
                    nvd_findings = future.result()
                except (httpx.HTTPError, OSError, ValueError) as exc:
                    nvd_errors.append(f"{package_key}: {exc}")
                    continue
                for finding in nvd_findings:
                    key = (finding["cve_id"], evidence.product, evidence.version)
                    if key in seen_candidates:
                        continue
                    seen_candidates.add(key)
                    cpe_verified = bool(finding.get("cpe_verified"))
                    conf = "low" if (distro or not cpe_verified) else "medium"
                    src_prefix = "NVD CPE-verified" if cpe_verified else "NVD keyword match"
                    result.candidates.append(
                        CVECandidate(
                            cve_id=finding["cve_id"],
                            product=evidence.product,
                            version=evidence.version,
                            summary=finding["summary"],
                            severity=finding.get("severity"),
                            cvss=finding.get("cvss"),
                            confidence=conf,
                            evidence_source=f"{src_prefix}; {evidence.source}; {evidence.evidence}",
                            references=finding.get("references", []),
                        )
                    )
        result.errors.extend(f"NVD {error}" for error in nvd_errors)
        if nvd_errors and result.candidates:
            result.nvd_status = "partial"
        elif nvd_errors:
            result.nvd_status = "lookup_failed"
        else:
            result.nvd_status = "completed"

    result.candidates.sort(key=_cvss_sort_key, reverse=True)
    return result
