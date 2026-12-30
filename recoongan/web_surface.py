"""Passive HTML surface extraction (forms, params, emails) and read-only cloud storage checks."""

from __future__ import annotations

from html.parser import HTMLParser
import re
from typing import Any
from urllib.parse import urljoin, urlsplit
import xml.etree.ElementTree as ET

import httpx


EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}\b")
IGNORED_EMAIL_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")

S3_HOST_RE = re.compile(r"^[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$", re.IGNORECASE)
S3_PATH_RE = re.compile(r"^s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$", re.IGNORECASE)
AZURE_BLOB_RE = re.compile(r"^[a-z0-9-]+\.blob\.core\.windows\.net$", re.IGNORECASE)
GCS_HOST_RE = re.compile(r"^storage\.googleapis\.com$", re.IGNORECASE)

SENSITIVE_STORAGE_HINTS = (
    ".env",
    ".git",
    ".sql",
    ".bak",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    "backup",
    "secret",
    "password",
    "credential",
    "id_rsa",
    "config.json",
    "wp-config",
)
CSRF_FIELD_HINTS = ("csrf", "xsrf", "_token", "authenticity_token", "__requestverificationtoken")


class _SurfaceHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current_form: dict[str, Any] | None = None
        self.links: list[str] = []
        self.asset_urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        t = tag.lower()

        if t == "form":
            self._current_form = {
                "method": (attr_map.get("method") or "GET").upper(),
                "action": attr_map.get("action") or "",
                "id": attr_map.get("id") or None,
                "inputs": [],
            }
            self.forms.append(self._current_form)
        elif t in {"input", "textarea", "select"} and self._current_form is not None:
            name = attr_map.get("name") or attr_map.get("id") or ""
            input_type = (attr_map.get("type") or ("textarea" if t == "textarea" else "text")).lower()
            if name or input_type:
                self._current_form["inputs"].append({"name": name, "type": input_type})
        elif t == "a":
            href = attr_map.get("href")
            if href:
                self.links.append(href)
        elif t in {"img", "script", "source", "link", "iframe"}:
            ref = attr_map.get("src") or attr_map.get("href")
            if ref:
                self.asset_urls.append(ref)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current_form = None


def _identify_cloud_bucket(raw_url: str) -> tuple[str, str] | None:
    """Return (provider, bucket_root_url) if raw_url points to S3, Azure Blob, or GCS."""
    parsed = urlsplit(raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    segments = [seg for seg in parsed.path.split("/") if seg]

    if S3_HOST_RE.match(host):
        return ("AWS S3", f"https://{host}/")
    if S3_PATH_RE.match(host) and segments:
        return ("AWS S3", f"https://{host}/{segments[0]}/")
    if AZURE_BLOB_RE.match(host) and segments:
        return ("Azure Blob Storage", f"https://{host}/{segments[0]}?restype=container&comp=list")
    if GCS_HOST_RE.match(host) and segments:
        return ("Google Cloud Storage", f"https://{host}/{segments[0]}/")
    return None


def _extract_listed_keys(xml_text: str) -> list[str]:
    keys: list[str] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return keys
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag in {"Key", "Name"} and elem.text:
            val = elem.text.strip()
            if val:
                keys.append(val)
    return keys


def _probe_cloud_bucket(provider: str, bucket_url: str, timeout: float) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "provider": provider,
        "url": bucket_url,
        "public_listing": False,
        "status_code": None,
        "listed_count": 0,
        "sensitive_files": [],
        "error": None,
    }
    try:
        resp = httpx.get(bucket_url, timeout=timeout, follow_redirects=False)
        entry["status_code"] = resp.status_code
        body = resp.text[:200_000]
        if resp.status_code == 200 and ("<ListBucketResult" in body or "<EnumerationResults" in body):
            keys = _extract_listed_keys(body)
            sensitive = [
                k for k in keys
                if any(hint in k.lower() for hint in SENSITIVE_STORAGE_HINTS)
            ][:20]
            entry["public_listing"] = True
            entry["listed_count"] = len(keys)
            entry["sensitive_files"] = sensitive
    except httpx.RequestError as exc:
        entry["error"] = str(exc)
    return entry


def analyze_web_surface(
    response: httpx.Response | None,
    *,
    check_cloud_storage: bool = True,
    storage_timeout: float = 3.0,
    max_buckets: int = 10,
) -> dict[str, Any]:
    """
    Analyze already-fetched HTML for forms, parameterized URLs, exposed emails,
    and referenced cloud storage buckets (read-only public listing check).
    """
    empty: dict[str, Any] = {
        "forms": [],
        "parameterized_urls": [],
        "emails": [],
        "cloud_storage": [],
        "findings": [],
    }
    if response is None:
        return empty
    content_type = (response.headers.get("Content-Type") or "").lower()
    if content_type and "html" not in content_type and "xml" not in content_type:
        return empty

    try:
        html_text = (response.text or "")[:250_000]
    except Exception:
        return empty
    if not html_text:
        return empty

    base_url = str(response.url)
    base_host = (urlsplit(base_url).hostname or "").lower()

    parser = _SurfaceHTMLParser()
    try:
        parser.feed(html_text)
    except Exception:
        pass

    # 1. Normalize forms & evaluate passive findings
    forms_out: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []
    for form in parser.forms[:30]:
        raw_action = form["action"]
        resolved_action = urljoin(base_url, raw_action) if raw_action and raw_action != "#" else base_url
        inputs = form["inputs"]
        input_names = [i["name"] for i in inputs if i["name"]]
        has_password = any(i["type"] == "password" for i in inputs)
        has_csrf = any(
            any(hint in name.lower() for hint in CSRF_FIELD_HINTS)
            for name in input_names
        )
        plaintext_submit = resolved_action.lower().startswith("http://")
        forms_out.append(
            {
                "method": form["method"],
                "action": resolved_action,
                "inputs": input_names[:20],
                "has_password": has_password,
                "has_csrf_hint": has_csrf,
            }
        )
        if has_password and plaintext_submit:
            findings.append(
                {
                    "check": "form-plaintext-password",
                    "status": "FAIL",
                    "severity": "HIGH",
                    "note": "Password form submits credentials over plaintext HTTP.",
                    "evidence": f"{form['method']} {resolved_action}",
                }
            )
        elif form["method"] == "POST" and not has_csrf:
            findings.append(
                {
                    "check": "form-missing-csrf-hint",
                    "status": "INFO",
                    "severity": "LOW",
                    "note": "POST form has no obvious CSRF token input field; verify server-side CSRF protection.",
                    "evidence": f"POST {resolved_action} (inputs={', '.join(input_names[:8]) or 'none'})",
                }
            )

    # 2. Parameterized URLs & Emails
    param_urls: list[str] = []
    emails: list[str] = []
    for href in parser.links:
        if href.lower().startswith("mailto:"):
            addr = href[7:].split("?", 1)[0].strip().lower()
            if addr and "@" in addr:
                emails.append(addr)
            continue
        resolved = urljoin(base_url, href)
        parsed = urlsplit(resolved)
        if parsed.scheme in {"http", "https"} and parsed.query and "=" in parsed.query:
            if (parsed.hostname or "").lower() == base_host:
                param_urls.append(resolved)

    for match in EMAIL_RE.findall(html_text):
        low = match.lower()
        if not low.endswith(IGNORED_EMAIL_SUFFIXES):
            emails.append(low)

    param_urls = list(dict.fromkeys(param_urls))[:100]
    emails = list(dict.fromkeys(emails))[:50]

    # 3. Cloud storage URLs (S3, Azure Blob, GCS)
    bucket_candidates: dict[str, str] = {}
    for ref in (*parser.asset_urls, *parser.links):
        resolved = urljoin(base_url, ref)
        detected = _identify_cloud_bucket(resolved)
        if detected:
            provider, bucket_root = detected
            bucket_candidates.setdefault(bucket_root, provider)

    cloud_results: list[dict[str, Any]] = []
    if check_cloud_storage and bucket_candidates:
        for bucket_root, provider in list(bucket_candidates.items())[:max_buckets]:
            probe = _probe_cloud_bucket(provider, bucket_root, timeout=storage_timeout)
            cloud_results.append(probe)
            if probe["public_listing"]:
                severity = "HIGH" if probe["sensitive_files"] else "MEDIUM"
                findings.append(
                    {
                        "check": "cloud-storage-public-listing",
                        "status": "WEAK",
                        "severity": severity,
                        "note": f"Public {provider} bucket listing is enabled ({probe['listed_count']} objects visible).",
                        "evidence": bucket_root
                        + (f"; sensitive={', '.join(probe['sensitive_files'][:5])}" if probe["sensitive_files"] else ""),
                    }
                )

    return {
        "forms": forms_out,
        "parameterized_urls": param_urls,
        "emails": emails,
        "cloud_storage": cloud_results,
        "findings": findings,
    }
