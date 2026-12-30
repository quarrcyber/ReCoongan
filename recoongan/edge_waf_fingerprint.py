from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, is_dataclass
from typing import Any

from .scan_context import normalize


@dataclass
class EdgeWafSignature:
    provider: str
    category: str  # "CDN / Edge" | "WAF" | "CDN / WAF" | "Edge / Reverse Proxy"
    headers_any: tuple[str, ...] = ()
    header_contains: dict[str, tuple[str, ...]] = field(default_factory=dict)
    cookie_prefixes: tuple[str, ...] = ()
    status_codes: tuple[int, ...] = ()
    body_markers: tuple[str, ...] = ()
    cname_markers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.header_contains is None:
            self.header_contains = {}


SIGNATURES: tuple[EdgeWafSignature, ...] = (
    EdgeWafSignature(
        provider="Cloudflare",
        category="CDN / WAF",
        headers_any=("cf-ray", "cf-cache-status", "cf-mitigated"),
        header_contains={"server": ("cloudflare",)},
        cookie_prefixes=("__cf_bm", "cf_clearance", "__cflb"),
        body_markers=("attention required! | cloudflare", "cf-browser-verification"),
        cname_markers=("cloudflare.net", "cdn.cloudflare.net", "cloudflare.com"),
    ),
    EdgeWafSignature(
        provider="Akamai",
        category="CDN / WAF",
        headers_any=("x-akamai-transformed", "akamai-grn", "x-akamai-request-id"),
        header_contains={
            "server": ("akamaighost", "akamai"),
            "x-cache": ("akamai",),
        },
        cookie_prefixes=("akamai_generated", "ak_bmsc", "bm_sv"),
        cname_markers=("edgekey.net", "edgesuite.net", "akamaiedge.net", "akamai.net", "akadns.net"),
    ),
    EdgeWafSignature(
        provider="AWS CloudFront / WAF",
        category="CDN / WAF",
        headers_any=("x-amz-cf-id", "x-amz-cf-pop", "x-amzn-waf-action"),
        header_contains={
            "via": ("cloudfront",),
            "server": ("cloudfront",),
        },
        cookie_prefixes=("awsalb", "awsalbcors", "aws-waf-token"),
        cname_markers=("cloudfront.net",),
    ),
    EdgeWafSignature(
        provider="Fastly",
        category="CDN / Edge",
        headers_any=("x-fastly-request-id", "fastly-io-info"),
        header_contains={
            "via": ("varnish", "fastly"),
            "x-served-by": ("cache-",),
        },
        cname_markers=("fastly.net", "fastlylb.net"),
    ),
    EdgeWafSignature(
        provider="Imperva / Incapsula",
        category="WAF",
        headers_any=("x-iinfo", "x-cdn"),
        header_contains={"x-cdn": ("imperva", "incapsula")},
        cookie_prefixes=("incap_ses_", "visid_incap_", "nlbi_"),
        cname_markers=("incapdns.net", "impervadns.net"),
    ),
    EdgeWafSignature(
        provider="Sucuri",
        category="CDN / WAF",
        headers_any=("x-sucuri-id", "x-sucuri-cache"),
        header_contains={"server": ("sucuri/cloudproxy",)},
        body_markers=("access denied - sucuri website firewall",),
        cname_markers=("sucuri.net",),
    ),
    EdgeWafSignature(
        provider="F5 BIG-IP ASM / Advanced WAF",
        category="WAF",
        headers_any=("x-wa-info",),
        header_contains={"server": ("big-ip", "bigip")},
        cookie_prefixes=("ts", "bigipserver"),
    ),
    EdgeWafSignature(
        provider="Azure Front Door",
        category="CDN / WAF",
        headers_any=("x-azure-ref", "x-fd-healthprobe"),
        header_contains={"x-cache": ("tcp_hit", "tcp_miss")},
        cname_markers=("azurefd.net", "azureedge.net"),
    ),
    EdgeWafSignature(
        provider="Vercel Edge Network",
        category="CDN / Edge",
        headers_any=("x-vercel-id", "x-vercel-cache"),
        header_contains={"server": ("vercel",)},
        cname_markers=("vercel-dns.com", "vercel.app"),
    ),
    EdgeWafSignature(
        provider="Nginx / Proxy Edge",
        category="Edge / Reverse Proxy",
        headers_any=("x-kong-upstream-latency", "x-envoy-upstream-service-time"),
        header_contains={"server": ("nginx", "envoy", "kong")},
    ),
)


def _normalize_headers(
    raw_headers: Mapping[str, Any] | Iterable[tuple[Any, Any]] | None,
) -> dict[str, str]:
    if not raw_headers:
        return {}
    items = raw_headers.items() if hasattr(raw_headers, "items") else raw_headers
    normalized: dict[str, str] = {}
    for k, v in items:
        if k is None or v is None:
            continue
        key = str(k).strip().lower()
        val = str(v).strip()
        if not key:
            continue
        if key in normalized and val and val not in normalized[key]:
            normalized[key] = f"{normalized[key]}, {val}"
        else:
            normalized[key] = val
    return normalized


def _extract_cookie_names(cookies_data: Any) -> list[str]:
    if not cookies_data:
        return []
    names: list[str] = []

    if isinstance(cookies_data, Mapping):
        cookie_items = cookies_data.get("cookies") or []
        raw_items = cookies_data.get("raw_headers") or []
    elif isinstance(cookies_data, (list, tuple)):
        cookie_items = cookies_data
        raw_items = []
    else:
        return []

    for item in cookie_items:
        if isinstance(item, Mapping) and item.get("name"):
            names.append(str(item["name"]).strip().lower())
        elif hasattr(item, "name") and getattr(item, "name"):
            names.append(str(item.name).strip().lower())
        elif isinstance(item, str):
            cookie_name = item.split("=", 1)[0].strip().lower() if "=" in item else item.strip().lower()
            if cookie_name:
                names.append(cookie_name)

    for raw in raw_items:
        if isinstance(raw, str) and "=" in raw:
            cookie_name = raw.split("=", 1)[0].strip().lower()
            if cookie_name:
                names.append(cookie_name)

    return list(dict.fromkeys(name for name in names if name))


def _headers_from_http_intelligence(http_intel: Mapping[str, Any]) -> dict[str, str]:
    """Recover observed header pairs from HTTPIntelligence when raw headers were not persisted."""
    recovered: dict[str, str] = {}
    if http_intel.get("server"):
        recovered["server"] = str(http_intel["server"]).strip()
    if http_intel.get("powered_by"):
        recovered["x-powered-by"] = str(http_intel["powered_by"]).strip()
    if http_intel.get("via"):
        recovered["via"] = str(http_intel["via"]).strip()
    if http_intel.get("content_type"):
        recovered["content-type"] = str(http_intel["content_type"]).strip()

    for group_key in ("technology_hints", "framework_indicators", "api_indicators", "metadata"):
        for indicator in http_intel.get(group_key) or []:
            if not isinstance(indicator, Mapping):
                continue
            evidence = str(indicator.get("evidence") or "")
            if ":" not in evidence:
                continue
            name, value = evidence.split(":", 1)
            norm_name = name.strip().lower()
            norm_val = value.strip()
            if norm_name and norm_val and " " not in norm_name:
                recovered.setdefault(norm_name, norm_val)
    return recovered


def _extract_from_response(response: Any) -> tuple[dict[str, str], list[str], str, int | None]:
    raw_headers = getattr(response, "headers", None)
    headers = _normalize_headers(raw_headers)

    raw_set_cookies: list[str] = []
    for hop in (*getattr(response, "history", ()), response):
        hop_headers = getattr(hop, "headers", None)
        if hop_headers is None:
            continue
        if hasattr(hop_headers, "get_list"):
            raw_set_cookies.extend(hop_headers.get_list("set-cookie"))
        elif "set-cookie" in hop_headers:
            raw_set_cookies.append(str(hop_headers["set-cookie"]))

    cookie_jar = getattr(response, "cookies", None)
    jar_items = [{"name": k} for k in cookie_jar.keys()] if hasattr(cookie_jar, "keys") else []
    cookie_names = _extract_cookie_names({"cookies": jar_items, "raw_headers": raw_set_cookies})

    body_snippet = ""
    try:
        text = getattr(response, "text", "") or ""
        body_snippet = str(text)[:20_000].lower()
    except Exception:
        body_snippet = ""

    status_code = getattr(response, "status_code", None)
    return headers, cookie_names, body_snippet, status_code


def _extract_from_context(scan_context: Any) -> tuple[dict[str, str], list[str], str, int | None]:
    if scan_context is None:
        return {}, [], "", None

    # Allow passing an httpx.Response directly as the first positional argument.
    if not isinstance(scan_context, Mapping) and not is_dataclass(scan_context) and hasattr(scan_context, "headers"):
        return _extract_from_response(scan_context)

    ctx_dict: Mapping[str, Any]
    if is_dataclass(scan_context):
        normalized = normalize(scan_context)
        if isinstance(normalized, Mapping) and "targets" in normalized:
            targets = normalized.get("targets") or []
            ctx_dict = targets[0] if targets else {}
        else:
            ctx_dict = normalized if isinstance(normalized, Mapping) else {}
    elif isinstance(scan_context, Mapping):
        if "targets" in scan_context and "results" not in scan_context:
            targets = scan_context.get("targets") or []
            ctx_dict = targets[0] if targets else {}
        else:
            ctx_dict = scan_context
    else:
        return {}, [], "", None

    # Schema 1: {"results": {"http_intel": ..., "cookies": ..., "redirects": ...}}
    if isinstance(ctx_dict.get("results"), Mapping):
        results = ctx_dict.get("results") or {}
        http_intel = results.get("http_intel") or results.get("http_intelligence") or {}
        cookies_data = results.get("cookies")
        redirects_data = results.get("redirects") or {}

        headers = _normalize_headers(http_intel.get("headers") if isinstance(http_intel, Mapping) else None)
        if not headers and isinstance(http_intel, Mapping):
            headers = _headers_from_http_intelligence(http_intel)
        if not headers and isinstance(redirects_data, Mapping):
            headers = _normalize_headers(redirects_data.get("final_headers"))

        cookie_names = _extract_cookie_names(cookies_data)
        body_snippet = str((http_intel.get("body_snippet") if isinstance(http_intel, Mapping) else "") or "").lower()
        status_code = http_intel.get("status_code") if isinstance(http_intel, Mapping) else None
        return headers, cookie_names, body_snippet, status_code

    # Schema 2: ReCoongan TargetContext dict (baseline + steps) or legacy build_report_data() dict.
    merged: dict[str, Any] = {}
    if isinstance(ctx_dict.get("baseline"), Mapping):
        merged.update(ctx_dict["baseline"])
    for step in ctx_dict.get("steps") or []:
        if isinstance(step, Mapping) and isinstance(step.get("data"), Mapping):
            merged.update(step["data"])
    for key in ("status_code", "headers", "response_headers", "body_snippet", "http_intelligence", "http_intel", "cookies", "redirects"):
        if key in ctx_dict and key not in merged:
            merged[key] = ctx_dict[key]

    http_intel = merged.get("http_intelligence") or merged.get("http_intel") or {}
    raw_headers = (
        merged.get("response_headers")
        or merged.get("headers")
        or (http_intel.get("headers") if isinstance(http_intel, Mapping) else None)
    )
    headers = _normalize_headers(raw_headers)
    if not headers and isinstance(http_intel, Mapping):
        headers = _headers_from_http_intelligence(http_intel)
    redirects_data = merged.get("redirects")
    if not headers and isinstance(redirects_data, Mapping):
        headers = _normalize_headers(redirects_data.get("final_headers"))

    cookie_names = _extract_cookie_names(merged.get("cookies"))
    body_snippet = str(
        merged.get("body_snippet")
        or (http_intel.get("body_snippet") if isinstance(http_intel, Mapping) else "")
        or ""
    ).lower()
    status_code = merged.get("status_code")
    if status_code is None and isinstance(http_intel, Mapping):
        status_code = http_intel.get("status_code")

    return headers, cookie_names, body_snippet, status_code


def _extract_cnames_from_context(scan_context: Any) -> list[str]:
    if scan_context is None:
        return []
    ctx = normalize(scan_context) if is_dataclass(scan_context) else scan_context
    if not isinstance(ctx, Mapping):
        return []
    if "targets" in ctx and "results" not in ctx:
        targets = ctx.get("targets") or []
        ctx = targets[0] if targets else {}
        if not isinstance(ctx, Mapping):
            return []
    cnames: list[str] = []
    dns_blocks: list[Any] = []
    if isinstance(ctx.get("results"), Mapping):
        dns_blocks.append(ctx["results"].get("dns_intelligence"))
    if isinstance(ctx.get("baseline"), Mapping):
        dns_blocks.append(ctx["baseline"].get("dns_intelligence"))
    for step in ctx.get("steps") or []:
        if isinstance(step, Mapping) and isinstance(step.get("data"), Mapping):
            dns_blocks.append(step["data"].get("dns_intelligence"))
    dns_blocks.append(ctx.get("dns_intelligence"))
    for block in dns_blocks:
        if isinstance(block, Mapping):
            for cname in block.get("cname_chain") or []:
                val = str(cname).strip().rstrip(".").lower()
                if val:
                    cnames.append(val)
    return list(dict.fromkeys(cnames))


def fingerprint_edge_waf(
    scan_context: Any = None,
    *,
    response: Any = None,
    headers: Mapping[str, Any] | None = None,
    cookies: Any = None,
    body_snippet: str | None = None,
    status_code: int | None = None,
    cname_chain: Iterable[str] | None = None,
) -> dict[str, Any]:
    """
    Nhận diện các nhà cung cấp Edge / CDN / WAF từ dữ liệu đã thu thập trong scan_context
    hoặc HTTP response hiện có (không gửi thêm request dư thừa).
    Trả về dict có cấu trúc sẵn sàng cho CLI, JSON và template PDF.
    """
    ctx_headers, ctx_cookies, ctx_body, ctx_status = _extract_from_context(scan_context)

    if response is not None:
        resp_headers, resp_cookies, resp_body, resp_status = _extract_from_response(response)
        merged_headers = {**ctx_headers, **resp_headers}
        merged_cookies = list(dict.fromkeys([*ctx_cookies, *resp_cookies]))
        final_body = resp_body or ctx_body
        final_status = resp_status if resp_status is not None else ctx_status
    else:
        merged_headers = dict(ctx_headers)
        merged_cookies = list(ctx_cookies)
        final_body = ctx_body
        final_status = ctx_status

    if headers is not None:
        merged_headers.update(_normalize_headers(headers))
    if cookies is not None:
        merged_cookies = list(dict.fromkeys([*merged_cookies, *_extract_cookie_names(cookies)]))
    if body_snippet is not None:
        final_body = str(body_snippet).lower()
    if status_code is not None:
        final_status = status_code

    merged_cnames = _extract_cnames_from_context(scan_context)
    if cname_chain:
        merged_cnames = list(
            dict.fromkeys(
                [*merged_cnames, *(str(c).strip().rstrip(".").lower() for c in cname_chain if c)]
            )
        )

    detections: list[dict[str, Any]] = []

    for sig in SIGNATURES:
        evidences: list[str] = []
        score = 0

        for h in sig.headers_any:
            if h in merged_headers:
                evidences.append(f"Header '{h}': {merged_headers[h]}")
                score += 45

        for h, needles in sig.header_contains.items():
            val = merged_headers.get(h, "")
            val_low = val.lower()
            for needle in needles:
                if needle.lower() in val_low:
                    evidences.append(f"Header '{h}' matches '{needle}' ({val})")
                    score += 35
                    break

        for prefix in sig.cookie_prefixes:
            p_low = prefix.lower()
            matched = [c for c in merged_cookies if c.startswith(p_low)]
            if matched:
                evidences.append(f"Cookie match: {', '.join(matched)}")
                score += 35
                break

        for marker in sig.body_markers:
            if marker.lower() in final_body:
                evidences.append(f"Body marker: '{marker}'")
                score += 30
                break

        for cname_marker in sig.cname_markers:
            cm_low = cname_marker.lower()
            matched_cnames = [c for c in merged_cnames if cm_low in c]
            if matched_cnames:
                evidences.append(f"DNS CNAME match: {', '.join(matched_cnames)}")
                score += 40
                break

        if sig.status_codes and evidences and final_status in sig.status_codes:
            evidences.append(f"HTTP status: {final_status}")
            score += 10

        if evidences:
            confidence = min(score, 100)
            level = "High" if confidence >= 70 else ("Medium" if confidence >= 40 else "Low")
            detections.append(
                {
                    "provider": sig.provider,
                    "category": sig.category,
                    "confidence": confidence,
                    "confidence_level": level,
                    "evidence": evidences,
                }
            )

    detections.sort(key=lambda item: item["confidence"], reverse=True)

    return {
        "detected_count": len(detections),
        "primary_provider": detections[0]["provider"] if detections else None,
        "status_code": final_status,
        "matches": detections,
        "summary": (
            f"Phát hiện {len(detections)} lớp Edge/CDN/WAF (ưu tiên: {detections[0]['provider']})"
            if detections
            else "Không phát hiện dấu hiệu Edge/CDN/WAF rõ ràng từ dữ liệu hiện có"
        ),
    }
