"""Passive technology to CVE intelligence mapping.

This module only uses evidence already collected by the HTTP reconnaissance
pipeline.  It never sends a probe or exploit payload to the target.  Optional
OSV lookups are made against the public OSV API and can be served entirely
from a small SQLite cache with ``offline=True``.
"""

from __future__ import annotations

import json
import concurrent.futures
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

_VERSION = r"(?:v)?(?P<version>\d+(?:\.\d+){1,3}(?:[-+._][0-9A-Za-z]+)?)"
_PRODUCT_VERSION = re.compile(
    rf"(?P<product>[A-Za-z][A-Za-z0-9_.+\-]{{1,48}})\s*(?:/|@|\s+v?){_VERSION}",
    re.IGNORECASE,
)
_ASSET_VERSION = re.compile(
    rf"(?P<product>[A-Za-z][A-Za-z0-9_.+\-]{{1,48}})[_-]{_VERSION}",
    re.IGNORECASE,
)
_VERSION_ONLY = re.compile(rf"\b{_VERSION}\b", re.IGNORECASE)


# Product names that can be queried reliably through the OSV ecosystem model.
# Generic web servers remain evidence, but are not guessed into a package DB.
PACKAGE_ALIASES: dict[str, tuple[str, str]] = {
    "jquery": ("npm", "jquery"),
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


def _clean_product(value: str) -> str:
    value = value.strip().strip("/:@[](){}")
    value = re.sub(r"\s+", "-", value)
    return value.strip("-_").lower()


def _ecosystem_for(product: str) -> tuple[str | None, str]:
    key = _clean_product(product)
    ecosystem_package = PACKAGE_ALIASES.get(key)
    if ecosystem_package:
        return ecosystem_package
    return None, key


def _clean_version(value: str) -> str:
    """Keep the package release portion of asset names such as 3.4.1.min."""
    match = re.match(r"\d+(?:\.\d+){1,3}", value)
    return match.group(0) if match else value


def _indicator_pairs(indicator: HTTPIndicator) -> list[tuple[str, str]]:
    """Extract product/version pairs from a single observed indicator."""

    text = f"{indicator.name}: {indicator.evidence}"
    pairs: list[tuple[str, str]] = []
    for pattern in (_PRODUCT_VERSION, _ASSET_VERSION):
        for match in pattern.finditer(text):
            product = _clean_product(match.group("product"))
            version = _clean_version(match.group("version"))
            if product and (product, version) not in pairs:
                pairs.append((product, version))

    # Header labels such as ``ASP.NET version`` carry the product name while
    # the evidence carries only the version number.
    if not pairs:
        versions = _VERSION_ONLY.findall(indicator.evidence)
        label = indicator.name.lower()
        product = None
        for candidate in PACKAGE_ALIASES:
            if candidate in label:
                product = candidate
                break
        if product is None and "version" in label:
            product = _clean_product(label.replace("version", ""))
        if product and versions:
            pairs.append((_clean_product(product), _clean_version(versions[0])))

    return pairs


def extract_technology_evidence(http_intelligence: HTTPIntelligence | None) -> list[TechEvidence]:
    """Convert observed HTTP indicators into versioned package evidence."""

    if http_intelligence is None:
        return []

    indicators: list[HTTPIndicator] = []
    indicators.extend(http_intelligence.technology_hints)
    indicators.extend(http_intelligence.framework_indicators)
    indicators.extend(http_intelligence.metadata)

    results: list[TechEvidence] = []
    seen: set[tuple[str, str, str]] = set()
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
    return results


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
            # A read-only cache must never discard a successful OSV response.
            pass
    return data


def _nvd_cvss(cve: dict[str, Any]) -> tuple[str | None, str | None]:
    """Read the newest available NVD CVSS metric."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        metric = entries[0] if isinstance(entries[0], dict) else {}
        data = metric.get("cvssData") or {}
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or metric.get("baseSeverity")
        return (str(severity).upper() if severity else None,
                str(score) if score is not None else None)
    return None, None


def lookup_nvd(
    product: str,
    version: str,
    *,
    timeout: float = 8.0,
    api_key: str | None = None,
) -> list[dict[str, Any]]:
    """Query NVD 2.0 by product/version for optional online enrichment.

    The query is keyword based, so every result remains a potential match and
    is deliberately assigned low confidence until a CPE and deployment are
    verified by the tester.
    """
    headers = {"User-Agent": "ReCoongan passive CVE intelligence"}
    if api_key:
        headers["apiKey"] = api_key
    response = httpx.get(
        NVD_ENDPOINT,
        params={"keywordSearch": f"{product} {version}", "resultsPerPage": 5},
        timeout=timeout,
        headers=headers,
    )
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError("NVD returned a non-object response")

    findings: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities", [])[:5]:
        cve = item.get("cve") if isinstance(item, dict) else None
        if not isinstance(cve, dict) or not cve.get("id"):
            continue
        descriptions = cve.get("descriptions") or []
        summary = next((entry.get("value", "") for entry in descriptions
                        if entry.get("lang") == "en"), "")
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
            "references": references,
        })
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


def _candidate(vulnerability: dict[str, Any], evidence: TechEvidence) -> CVECandidate | None:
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
    confidence = "medium" if evidence.confidence in {"high", "medium"} else "low"
    return CVECandidate(
        cve_id=str(cve_id), product=evidence.product, version=evidence.version,
        summary=summary[:1000], severity=severity, cvss=cvss,
        confidence=confidence, evidence_source=f"{evidence.source}; {evidence.evidence}",
        references=references,
    )


def collect_cve_intelligence(
    http_intelligence: HTTPIntelligence | None,
    *,
    offline: bool = False,
    cache_path: str | Path | None = None,
    timeout: float = 5.0,
    use_nvd: bool = False,
    nvd_timeout: float = 8.0,
    nvd_api_key: str | None = None,
) -> CVEIntelligence:
    """Map observed versions to potential CVEs without active exploitation."""

    nvd_blocked = offline and use_nvd
    use_nvd = use_nvd and not offline
    technologies = extract_technology_evidence(http_intelligence)
    mode = "offline" if offline else "online"
    result = CVEIntelligence(enabled=True, mode=mode, technologies=technologies,
                             candidates=[], nvd_used=use_nvd,
                             nvd_status="requested" if use_nvd else "not_requested")
    if nvd_blocked:
        result.nvd_status = "disabled_offline"
    if not technologies:
        result.lookup_status = "no_versioned_evidence"
        if use_nvd:
            result.nvd_status = "no_versioned_evidence"
        return result

    cache = Path(cache_path).expanduser() if cache_path else DEFAULT_CACHE
    seen_candidates: set[tuple[str, str, str]] = set()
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
                data = query_osv_package(evidence.ecosystem, evidence.product, evidence.version,
                                         timeout=timeout, cache_path=cache)
        except (httpx.HTTPError, OSError, sqlite3.Error, ValueError, LookupError) as exc:
            result.errors.append(f"{package_key}: {exc}")
            continue
        for vulnerability in data.get("vulns", []) or []:
            if not isinstance(vulnerability, dict):
                continue
            item = _candidate(vulnerability, evidence)
            if item is None:
                continue
            key = (item.cve_id, item.product, item.version)
            if key not in seen_candidates:
                seen_candidates.add(key)
                result.candidates.append(item)

    if supported == 0:
        result.lookup_status = "no_supported_packages"
    elif result.errors and result.candidates:
        result.lookup_status = "partial"
    elif result.errors:
        result.lookup_status = "lookup_failed" if not offline else "offline_cache_miss"
    else:
        result.lookup_status = "completed"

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
                    result.candidates.append(CVECandidate(
                        cve_id=finding["cve_id"],
                        product=evidence.product,
                        version=evidence.version,
                        summary=finding["summary"],
                        severity=finding.get("severity"),
                        cvss=finding.get("cvss"),
                        confidence="low",
                        evidence_source=(
                            f"NVD keyword match; {evidence.source}; {evidence.evidence}"
                        ),
                        references=finding.get("references", []),
                    ))
        result.errors.extend(f"NVD {error}" for error in nvd_errors)
        if nvd_errors and result.candidates:
            result.nvd_status = "partial"
        elif nvd_errors:
            result.nvd_status = "lookup_failed"
        else:
            result.nvd_status = "completed"
    return result
