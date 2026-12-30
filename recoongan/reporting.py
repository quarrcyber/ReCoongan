"""Structured terminal rendering and JSON report serialization for ReCoongan."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from rich.console import Console
from rich.markup import escape
from rich.rule import Rule
from rich.tree import Tree

from .models import (
    ContentProbe,
    CookieFinding,
    CookieInfo,
    CVEIntelligence,
    DNSIntelligence,
    DNSRecord,
    DNSResolution,
    Finding,
    HostnameCandidate,
    HostServiceProbe,
    HTTPIndicator,
    HTTPIntelligence,
    HttpMetadata,
    ReconCorrelation,
    RedirectHop,
    SecurityTxtInfo,
    SitemapInfo,
    TLSResult,
    TransportInfo,
    URLCandidate,
    WebResource,
    WebResourceAnalysis,
)
from .subdomain_recon import extract_base_domain
from .ui import (
    C_CRITICAL,
    C_HIGH,
    C_INFO,
    C_LOW,
    C_MEDIUM,
    C_MUTED,
    C_PRIMARY,
    C_SECONDARY,
    C_SEP,
    C_SUCCESS,
    C_TEXT,
    create_console,
    format_bytes,
    format_check_status,
    format_confidence,
    format_exec_status,
    format_http_status,
    format_severity,
    grade_color,
    http_status_color,
    make_kv_table,
    make_table,
    render_bar,
    render_muted_note,
    render_phase_header,
    safe,
    sanitize_text,
    severity_color,
    severity_rank,
)

console: Console = create_console()


# =====================================================================
# LEGACY STYLE HELPERS (Preserved for compatibility)
# =====================================================================
def status_style(status: str) -> str:
    if status == "OK":
        return C_SUCCESS
    if status == "WEAK":
        return C_MEDIUM
    if status in {"MISSING", "INVALID", "FAIL"}:
        return C_HIGH
    return C_LOW


def severity_style(severity: str) -> str:
    return severity_color(severity)


def grade_style(grade: str) -> str:
    return grade_color(grade)


def http_status_style(status_code: int) -> str:
    return http_status_color(status_code)


def truncate_text(text: str, max_length: int = 250) -> str:
    clean = sanitize_text(text, single_line=True)
    if len(clean) <= max_length:
        return clean
    return clean[:max_length] + "…"


# =====================================================================
# STARTUP TARGET, TRANSPORT & HTTP METADATA
# =====================================================================
def print_target_info(
    url: str,
    status_code: int,
    final_url: str,
    *,
    mode: str | None = None,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    rows: list[tuple[str, str]] = [
        ("Target", f"[bold {C_TEXT}]{safe(url, single_line=True)}[/bold {C_TEXT}]"),
    ]
    if mode:
        rows.append(("Execution Mode", f"[{C_SECONDARY}]{safe(mode, single_line=True)}[/{C_SECONDARY}]"))

    status_line = format_http_status(status_code)
    if sanitize_text(final_url) != sanitize_text(url):
        status_line += f"  [{C_MUTED}]→[/{C_MUTED}]  [{C_TEXT}]{safe(final_url, single_line=True)}[/{C_TEXT}]"
    else:
        status_line += f"  [{C_MUTED}]·[/{C_MUTED}]  [{C_TEXT}]{safe(final_url, single_line=True)}[/{C_TEXT}]"
    rows.append(("HTTP Response", status_line))
    out.print(make_kv_table(rows))


def print_transport_info(
    transport: TransportInfo,
    *,
    target_console: Console | None = None,
) -> None:
    """Always show transport and certificate verification state cleanly."""
    out = target_console or console
    if transport.scheme == "http":
        proto = f"[{C_MEDIUM}]HTTP (Plaintext — no TLS encryption)[/{C_MEDIUM}]"
        cert = f"[{C_LOW}]– Not applicable (HTTP)[/{C_LOW}]"
    else:
        proto = f"[{C_SUCCESS}]HTTPS (Encrypted transport)[/{C_SUCCESS}]"
        if transport.cert_verified:
            cert = f"[{C_SUCCESS}]✓ Verified against trust store[/{C_SUCCESS}]"
        elif transport.verification_disabled:
            cert = f"[{C_MEDIUM}]! Verification bypassed (--insecure; TLS module still checks trust)[/{C_MEDIUM}]"
        else:
            cert = f"[{C_LOW}]– Unverified[/{C_LOW}]"

    out.print(make_kv_table([("Protocol", proto), ("Certificate", cert)]))
    if transport.fallback_scheme:
        reason = safe(transport.fallback_reason or "connection failed", single_line=True)
        out.print(f"  [{C_MEDIUM}]![/{C_MEDIUM}] [{C_LOW}]HTTPS connect failed; fell back to HTTP ({reason})[/{C_LOW}]")
    if transport.plaintext_urls and transport.scheme == "https":
        hops = ", ".join(safe(u, single_line=True) for u in transport.plaintext_urls[:4])
        out.print(f"  [{C_MEDIUM}]![/{C_MEDIUM}] [{C_LOW}]Plaintext HTTP hop observed prior to HTTPS: {hops}[/{C_LOW}]")


def print_http_metadata(
    metadata: HttpMetadata,
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    summary = (
        f"[{C_TEXT}]{safe(metadata.http_version, single_line=True)}[/{C_TEXT}]  "
        f"[{C_MUTED}]·[/{C_MUTED}]  [{C_TEXT}]{metadata.response_time_ms:.0f} ms[/{C_TEXT}]  "
        f"[{C_MUTED}]·[/{C_MUTED}]  [{C_TEXT}]{safe(metadata.content_type, single_line=True)}[/{C_TEXT}]  "
        f"[{C_MUTED}]·[/{C_MUTED}]  [{C_MUTED}]Size:[/{C_MUTED}] [{C_TEXT}]{escape(format_bytes(metadata.content_length))}[/{C_TEXT}]"
    )
    out.print(make_kv_table([("Baseline HTTP", summary)]))


# =====================================================================
# SECTION 10: HTTP SECURITY HEADERS
# =====================================================================
def print_report(
    findings: list[Finding],
    score: float,
    grade: str,
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    g_col = grade_color(grade)
    bar = render_bar(score, 100.0, width=20, fill_color=g_col)

    issue_counts = Counter(
        f.severity.upper() for f in findings if f.status not in {"OK", "IGNORED"}
    )
    ok_count = sum(1 for f in findings if f.status == "OK")
    dist_parts: list[str] = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if issue_counts[sev]:
            dist_parts.append(f"{format_severity(sev)} [{C_TEXT}]{issue_counts[sev]}[/{C_TEXT}]")
    dist_parts.append(f"[{C_SUCCESS}]PASS[/{C_SUCCESS}] [{C_TEXT}]{ok_count}/{len(findings)}[/{C_TEXT}]")

    out.print(
        make_kv_table(
            [
                (
                    "Header Posture",
                    f"[bold {C_TEXT}]{score:.1f}[/bold {C_TEXT}][{C_MUTED}]/100[/{C_MUTED}]  "
                    f"{bar}  [bold {g_col}]Grade {safe(grade, single_line=True)}[/bold {g_col}]",
                ),
                ("Distribution", "  ·  ".join(dist_parts)),
            ]
        )
    )

    # Order: problematic findings by severity first, then IGNORED, then OK.
    def _sort_key(item: Finding) -> tuple[int, int, str]:
        state_rank = 0 if item.status not in {"OK", "IGNORED"} else (1 if item.status == "IGNORED" else 2)
        return (state_rank, severity_rank(item.severity), item.header.lower())

    ordered = sorted(findings, key=_sort_key)
    table = make_table(
        ("Header", {"no_wrap": True}),
        ("Status", {"no_wrap": True}),
        ("Severity", {"no_wrap": True}),
        ("Assessment & Evidence", {"overflow": "fold"}),
    )

    for item in ordered:
        note_clean = safe(item.note, single_line=True)
        if item.status == "OK":
            ev = sanitize_text(item.evidence, single_line=True)
            detail = f"[{C_LOW}]{note_clean}[/{C_LOW}]"
            if ev and ev.lower() != "header not present":
                detail += f"\n[{C_MUTED}]{escape(ev)}[/{C_MUTED}]"
            sev_cell = f"[{C_MUTED}]–[/{C_MUTED}]"
        else:
            attack_clean = safe(item.attack, single_line=True)
            ev_clean = sanitize_text(item.evidence, single_line=True)
            detail = f"[{C_TEXT}]{note_clean}[/{C_TEXT}]"
            if attack_clean:
                detail += f"  [{C_MUTED}](Surface: {attack_clean})[/{C_MUTED}]"
            if ev_clean and ev_clean.lower() != "header not present":
                detail += f"\n[{C_MUTED}]Evidence: {escape(ev_clean)}[/{C_MUTED}]"
            sev_cell = format_severity(item.severity) if item.status != "IGNORED" else f"[{C_LOW}]INFO[/{C_LOW}]"

        table.add_row(
            f"[bold {C_TEXT}]{safe(item.header, single_line=True)}[/bold {C_TEXT}]",
            format_check_status(item.status),
            sev_cell,
            detail,
        )

    out.print(table)
    render_muted_note(
        out,
        "Missing or weak headers indicate absent browser hardening controls, not confirmed exploitable vulnerabilities.",
    )


# =====================================================================
# SECTION 11: HTTP REDIRECT CHAIN
# =====================================================================
def print_redirect_chain(
    chain: list[RedirectHop],
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    if not chain:
        render_muted_note(out, "No redirect data recorded.")
        return

    if len(chain) == 1:
        hop = chain[0]
        out.print(
            f"  {format_http_status(hop.status_code)}  [{C_TEXT}]{safe(hop.url, single_line=True)}[/{C_TEXT}]  "
            f"[{C_MUTED}](direct response — 0 redirects)[/{C_MUTED}]"
        )
        return

    for idx, hop in enumerate(chain, start=1):
        is_last = idx == len(chain)
        step_num = f"[{C_MUTED}]{idx:02d}[/{C_MUTED}]"
        badge = format_http_status(hop.status_code)
        src = safe(hop.url, single_line=True)
        if not is_last and hop.location:
            dst = safe(hop.location, single_line=True)
            out.print(f"  {step_num}  {badge}  [{C_TEXT}]{src}[/{C_TEXT}]  [{C_PRIMARY}]→[/{C_PRIMARY}]  [{C_LOW}]{dst}[/{C_LOW}]")
        else:
            tag = f"[{C_SUCCESS}]final[/{C_SUCCESS}]" if is_last else ""
            out.print(f"  {step_num}  {badge}  [bold {C_TEXT}]{src}[/bold {C_TEXT}]  {tag}")


# =====================================================================
# SECTION 12: COOKIE SECURITY ANALYSIS
# =====================================================================
def print_http_cookies(
    cookies: list[CookieInfo],
    findings: list[CookieFinding] | None = None,
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    if not cookies:
        render_muted_note(out, "No Set-Cookie headers observed in response.")
        return

    findings_by_cookie: dict[str, list[CookieFinding]] = defaultdict(list)
    for f in findings or []:
        findings_by_cookie[f.cookie].append(f)

    cols: list[tuple[str, dict[str, Any]] | str] = [
        ("Cookie", {"no_wrap": True}),
        ("Secure", {"no_wrap": True}),
        ("HttpOnly", {"no_wrap": True}),
        ("SameSite", {"no_wrap": True}),
        ("Scope", {"overflow": "fold"}),
    ]
    if findings is not None:
        cols.append(("Security Findings", {"overflow": "fold"}))

    table = make_table(*cols)
    for cookie in cookies:
        sec_cell = f"[{C_SUCCESS}]✓ Yes[/{C_SUCCESS}]" if cookie.secure else f"[{C_MEDIUM}]! No[/{C_MEDIUM}]"
        ho_cell = f"[{C_SUCCESS}]✓ Yes[/{C_SUCCESS}]" if cookie.httponly else f"[{C_MEDIUM}]! No[/{C_MEDIUM}]"
        ss_val = sanitize_text(cookie.samesite, single_line=True)
        if not ss_val:
            ss_cell = f"[{C_LOW}]– Unset[/{C_LOW}]"
        elif ss_val.lower() == "none" and not cookie.secure:
            ss_cell = f"[{C_HIGH}]× None (insecure)[/{C_HIGH}]"
        else:
            ss_cell = f"[{C_SUCCESS}]✓ {escape(ss_val)}[/{C_SUCCESS}]"

        scope_parts: list[str] = []
        if cookie.domain:
            scope_parts.append(sanitize_text(cookie.domain, single_line=True))
        scope_parts.append(sanitize_text(cookie.path or "/", single_line=True))
        scope_cell = f"[{C_MUTED}]{escape(''.join(scope_parts))}[/{C_MUTED}]"

        row: list[str] = [
            f"[bold {C_TEXT}]{safe(cookie.name, single_line=True)}[/bold {C_TEXT}]",
            sec_cell,
            ho_cell,
            ss_cell,
            scope_cell,
        ]
        if findings is not None:
            c_findings = findings_by_cookie.get(cookie.name, [])
            if not c_findings:
                row.append(f"[{C_SUCCESS}]✓ Pass[/{C_SUCCESS}]")
            else:
                notes = [
                    f"{format_severity(cf.severity)} [{C_TEXT}]{safe(cf.note, single_line=True)}[/{C_TEXT}]"
                    for cf in c_findings
                ]
                row.append("\n".join(notes))
        table.add_row(*row)

    out.print(table)


def print_cookie_findings(
    findings: list[CookieFinding],
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    if not findings:
        return

    table = make_table(
        ("Cookie", {"no_wrap": True}),
        ("Check", {"no_wrap": True}),
        ("Status", {"no_wrap": True}),
        ("Severity", {"no_wrap": True}),
        ("Detail", {"overflow": "fold"}),
    )
    for finding in findings:
        table.add_row(
            f"[bold {C_TEXT}]{safe(finding.cookie, single_line=True)}[/bold {C_TEXT}]",
            safe(finding.check, single_line=True),
            format_check_status(finding.status),
            format_severity(finding.severity),
            safe(finding.note, single_line=True),
        )
    out.print(table)


# =====================================================================
# SECTION 13: HTTP INTELLIGENCE, EDGE/WAF & WEB SURFACE
# =====================================================================
_SERVER_VER_RE = re.compile(r"(?P<name>[A-Za-z][A-Za-z0-9_.+-]*)/(?P<ver>[0-9][A-Za-z0-9_.:+~-]*)")
_OS_HINTS = (
    ("Ubuntu", "ubuntu"),
    ("Debian", "debian"),
    ("CentOS", "centos"),
    ("Red Hat / RHEL", "rhel"),
    ("Red Hat", "red hat"),
    ("Alpine Linux", "alpine"),
    ("FreeBSD", "freebsd"),
    ("Windows (IIS/Win)", "win64"),
    ("Windows (IIS/Win)", "win32"),
    ("Windows", "microsoft-iis"),
)


def _parse_server_facets(intelligence: HTTPIntelligence) -> tuple[str, str, str]:
    raw_server = sanitize_text(intelligence.server or "", single_line=True)
    if not raw_server:
        server_name, server_ver = "–", "–"
    else:
        m = _SERVER_VER_RE.search(raw_server)
        if m:
            server_name = m.group("name")
            server_ver = m.group("ver")
        else:
            server_name = raw_server
            server_ver = "Not disclosed"

    blob = " ".join(
        [raw_server, intelligence.powered_by or "", *(i.evidence for i in intelligence.technology_hints)]
    ).lower()
    os_name = next((label for label, token in _OS_HINTS if token in blob), "Not disclosed")
    return server_name, server_ver, os_name


def print_http_intelligence(
    intelligence: HTTPIntelligence | None,
    *,
    target_console: Console | None = None,
) -> None:
    if intelligence is None:
        return

    out = target_console or console
    srv_name, srv_ver, os_hint = _parse_server_facets(intelligence)
    kv_rows: list[tuple[str, str]] = [
        ("Web Server", f"[bold {C_TEXT}]{escape(srv_name)}[/bold {C_TEXT}]"),
        ("Server Version", f"[{C_MEDIUM if srv_ver not in {'–', 'Not disclosed'} else C_MUTED}]{escape(srv_ver)}[/{C_MEDIUM if srv_ver not in {'–', 'Not disclosed'} else C_MUTED}]"),
        ("OS / Platform", f"[{C_TEXT if os_hint != 'Not disclosed' else C_MUTED}]{escape(os_hint)}[/{C_TEXT if os_hint != 'Not disclosed' else C_MUTED}]"),
    ]
    if intelligence.powered_by:
        kv_rows.append(("Powered-By", f"[{C_MEDIUM}]{safe(intelligence.powered_by, single_line=True)}[/{C_MEDIUM}]"))
    if intelligence.content_type:
        kv_rows.append(("Content-Type", safe(intelligence.content_type, single_line=True)))
    if intelligence.via or intelligence.cache_status:
        proxy_parts = [p for p in (intelligence.via, f"cache={intelligence.cache_status}" if intelligence.cache_status else None) if p]
        kv_rows.append(("Proxy / Cache", safe(" · ".join(proxy_parts), single_line=True)))

    out.print(make_kv_table(kv_rows))

    # Group all indicators by (category_label, product/signal name) to eliminate repetitive rows.
    grouped: dict[tuple[str, str], tuple[str, list[str]]] = {}
    conf_order = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

    groups: tuple[tuple[str, list[HTTPIndicator]], ...] = (
        ("Server / Edge", intelligence.technology_hints),
        ("Framework / CMS", intelligence.framework_indicators),
        ("API Surface", intelligence.api_indicators),
        ("Authentication", intelligence.auth_surface),
        ("Metadata", intelligence.metadata),
    )
    for cat_label, items in groups:
        for ind in items:
            key = (cat_label, sanitize_text(ind.name, single_line=True))
            ev = sanitize_text(ind.evidence, single_line=True)
            prev_conf, ev_list = grouped.get(key, ("LOW", []))
            best_conf = ind.confidence.upper() if conf_order.get(ind.confidence.upper(), 0) >= conf_order.get(prev_conf, 0) else prev_conf
            if ev and ev not in ev_list:
                ev_list.append(ev)
            grouped[key] = (best_conf, ev_list)

    if grouped:
        ind_table = make_table(
            ("Category", {"no_wrap": True}),
            ("Signal / Component", {"no_wrap": True}),
            ("Confidence", {"no_wrap": True}),
            ("Supporting Evidence", {"overflow": "fold"}),
        )
        for (cat_label, comp_name), (conf, ev_list) in grouped.items():
            preview = "; ".join(ev_list[:3])
            if len(ev_list) > 3:
                preview += f" (+{len(ev_list) - 3} more)"
            ind_table.add_row(
                f"[{C_MUTED}]{escape(cat_label)}[/{C_MUTED}]",
                f"[bold {C_TEXT}]{escape(comp_name)}[/bold {C_TEXT}]",
                format_confidence(conf),
                f"[{C_LOW}]{escape(preview)}[/{C_LOW}]",
            )
        out.print(ind_table)

    # Keep genuine security findings (non-INFO disclosures) visually distinct from ordinary metadata.
    actionable = [f for f in intelligence.findings if f.status not in {"INFO", "OK"}]
    if actionable:
        f_table = make_table(
            ("Exposure Check", {"no_wrap": True}),
            ("Status", {"no_wrap": True}),
            ("Severity", {"no_wrap": True}),
            ("Evidence & Context", {"overflow": "fold"}),
        )
        for finding in sorted(actionable, key=lambda x: severity_rank(x.severity)):
            f_table.add_row(
                f"[bold {C_TEXT}]{safe(finding.check, single_line=True)}[/bold {C_TEXT}]",
                format_check_status(finding.status),
                format_severity(finding.severity),
                f"[{C_TEXT}]{safe(finding.note, single_line=True)}[/{C_TEXT}]  [{C_MUTED}]({safe(finding.evidence, single_line=True)})[/{C_MUTED}]",
            )
        out.print(f_table)


def print_edge_waf_fingerprint(
    edge_waf_info: dict | None,
    target_console: Console | None = None,
) -> None:
    if not edge_waf_info:
        return

    out = target_console or console
    matches = edge_waf_info.get("matches") or []
    detected_count = edge_waf_info.get("detected_count", len(matches))
    primary = sanitize_text(edge_waf_info.get("primary_provider") or "", single_line=True)

    if not matches:
        out.print(
            make_kv_table(
                [("Edge / CDN / WAF", f"[{C_MUTED}]No distinct CDN or WAF signature observed in baseline response[/{C_MUTED}]")]
            )
        )
        return

    cli_summary = (
        f"{detected_count} edge/WAF layer(s) identified (primary: {primary})"
        if primary
        else f"{detected_count} edge/WAF layer(s) identified"
    )
    out.print(f"\n  [bold {C_PRIMARY}]Edge / CDN / WAF Fingerprint[/bold {C_PRIMARY}]  [{C_MUTED}]·  {escape(cli_summary)}[/{C_MUTED}]")
    table = make_table(
        ("Provider", {"no_wrap": True}),
        ("Category", {"no_wrap": True}),
        ("Confidence", {"no_wrap": True}),
        ("Supporting Evidence", {"overflow": "fold"}),
    )
    for match in matches:
        ev_lines = [sanitize_text(ev, single_line=True) for ev in (match.get("evidence") or [])]
        table.add_row(
            f"[bold {C_TEXT}]{safe(match.get('provider', ''), single_line=True)}[/bold {C_TEXT}]",
            f"[{C_LOW}]{safe(match.get('category', ''), single_line=True)}[/{C_LOW}]",
            format_confidence(match.get("confidence", 0), match.get("confidence_level")),
            f"[{C_LOW}]{escape(' · '.join(ev_lines))}[/{C_LOW}]",
        )
    out.print(table)


def print_web_surface(
    surface: dict | None,
    target_console: Console | None = None,
) -> None:
    if not surface:
        return
    forms = surface.get("forms") or []
    params = surface.get("parameterized_urls") or []
    emails = surface.get("emails") or []
    storage = surface.get("cloud_storage") or []
    if not any((forms, params, emails, storage)):
        return

    out = target_console or console
    rows: list[tuple[str, str]] = [
        (
            "HTML Surface",
            f"[{C_TEXT}]Forms:[/{C_TEXT}] [bold {C_TEXT}]{len(forms)}[/bold {C_TEXT}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [{C_TEXT}]Parameterized URLs:[/{C_TEXT}] [bold {C_TEXT}]{len(params)}[/bold {C_TEXT}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [{C_TEXT}]Emails:[/{C_TEXT}] [bold {C_TEXT}]{len(emails)}[/bold {C_TEXT}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [{C_TEXT}]Cloud Buckets:[/{C_TEXT}] [bold {C_TEXT}]{len(storage)}[/bold {C_TEXT}]",
        )
    ]
    if emails:
        rows.append(("Exposed Emails", f"[{C_LOW}]{escape(', '.join(sanitize_text(e, single_line=True) for e in emails[:6]))}[/{C_LOW}]"))
    if params:
        rows.append(("Query Endpoints", f"[{C_LOW}]{escape(', '.join(sanitize_text(p, single_line=True) for p in params[:4]))}[/{C_LOW}]"))
    out.print(make_kv_table(rows))

    for bucket in storage:
        prov = safe(bucket.get("provider"), single_line=True)
        b_url = safe(bucket.get("url"), single_line=True)
        if bucket.get("public_listing"):
            sens = bucket.get("sensitive_files") or []
            sens_note = f" · sensitive: {', '.join(sanitize_text(s, single_line=True) for s in sens[:4])}" if sens else ""
            out.print(
                f"  [{C_HIGH}]× Public Bucket Listing[/{C_HIGH}]  [bold {C_TEXT}]{prov}[/bold {C_TEXT}]  "
                f"[{C_LOW}]{b_url} ({bucket.get('listed_count', 0)} objects{escape(sens_note)})[/{C_LOW}]"
            )
        else:
            code = bucket.get("status_code") or "ERR"
            out.print(f"  [{C_MUTED}]– Cloud Bucket[/{C_MUTED}]  [{C_TEXT}]{prov}[/{C_TEXT}]  [{C_MUTED}]{b_url} (HTTP {escape(str(code))})[/{C_MUTED}]")


# =====================================================================
# SECTION 14: PASSIVE CVE INTELLIGENCE
# =====================================================================
def print_cve_intelligence(
    intelligence: CVEIntelligence | None,
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    if intelligence is None or not intelligence.enabled:
        render_muted_note(out, "Passive CVE assessment skipped.")
        return

    status = (intelligence.lookup_status or "").lower()
    provenance = (
        f"mode={safe(intelligence.mode, single_line=True)} · "
        f"osv={safe(intelligence.lookup_status, single_line=True)} · "
        f"nvd={safe(intelligence.nvd_status, single_line=True)}"
    )

    if intelligence.candidates:
        table = make_table(
            ("Technology", {"overflow": "fold"}),
            ("Version", {"no_wrap": True}),
            ("CVE ID", {"no_wrap": True}),
            ("Severity", {"no_wrap": True}),
            ("Conf.", {"no_wrap": True}),
            ("Status", {"no_wrap": True}),
        )
        for cand in intelligence.candidates:
            raw_sev = sanitize_text(cand.severity or "", single_line=True).upper()
            if raw_sev == "MODERATE":
                raw_sev = "MEDIUM"
            sev_str = format_severity(raw_sev) if raw_sev else f"[{C_MUTED}]UNKNOWN[/{C_MUTED}]"
            cvss_clean = sanitize_text(cand.cvss or "", single_line=True)
            if cvss_clean and not cvss_clean.upper().startswith("CVSS:"):
                sev_str += f" [{C_MUTED}]({escape(cvss_clean)})[/{C_MUTED}]"
            assess = f"[{C_MEDIUM}]! Potential[/{C_MEDIUM}]"
            table.add_row(
                f"[bold {C_TEXT}]{safe(cand.product, single_line=True)}[/bold {C_TEXT}]",
                f"[{C_TEXT}]{safe(cand.version, single_line=True)}[/{C_TEXT}]",
                f"[bold {C_PRIMARY}]{safe(cand.cve_id, single_line=True)}[/bold {C_PRIMARY}]",
                sev_str,
                format_confidence(cand.confidence),
                assess,
            )
        out.print(table)
        render_muted_note(
            out,
            f"{len(intelligence.candidates)} potential CVE(s) correlated passively ({provenance}). Manual verification required.",
        )
    elif status == "no_versioned_evidence":
        render_muted_note(out, f"No versioned software banners observed for passive CVE mapping ({provenance}).")
    elif status == "no_supported_packages":
        render_muted_note(
            out,
            f"No supported packages available in curated DB or OSV ecosystems for {len(intelligence.technologies)} component(s) ({provenance}).",
        )
    elif status in {"lookup_failed", "offline_cache_miss"}:
        out.print(
            f"  [{C_MEDIUM}]! Assessment unavailable:[/{C_MEDIUM}] "
            f"[{C_LOW}]advisory source unreachable or uncached ({provenance}).[/{C_LOW}]"
        )
    else:
        out.print(
            f"  [{C_SUCCESS}]✓ No matching CVEs returned[/{C_SUCCESS}] "
            f"[{C_LOW}]across {len(intelligence.technologies)} observed versioned component(s) ({provenance}).[/{C_LOW}]"
        )

    for error in intelligence.errors[:3]:
        out.print(f"  [{C_MEDIUM}]![/{C_MEDIUM}] [{C_MUTED}]CVE lookup note: {safe(error, single_line=True)}[/{C_MUTED}]")


# =====================================================================
# SECTION 15: TLS & CERTIFICATE INSPECTION
# =====================================================================
def _format_cert_date(raw: str | None) -> str:
    """Format ISO-8601 certificate timestamps into a clean, scannable date."""
    text = sanitize_text(raw or "", single_line=True)
    if not text:
        return "–"
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%d %b %Y")
    except ValueError:
        return text


def print_tls_info(
    result: TLSResult,
    hostname_candidates: list[HostnameCandidate],
    san_limit: int = 12,
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console

    if result.trust_valid is True:
        trust_str = f"[{C_SUCCESS}]✓ Trusted certificate chain[/{C_SUCCESS}]"
    elif result.trust_valid is False:
        err = f" ({safe(result.trust_error, single_line=True)})" if result.trust_error else ""
        trust_str = f"[{C_HIGH}]× Untrusted[/{C_HIGH}][{C_LOW}]{err}[/{C_LOW}]"
    else:
        trust_str = f"[{C_MEDIUM}]! Unknown trust state[/{C_MEDIUM}]"

    host_str = (
        f"[{C_SUCCESS}]✓ Valid for {safe(result.host, single_line=True)}[/{C_SUCCESS}]"
        if result.hostname_match
        else f"[{C_HIGH}]× Hostname mismatch for {safe(result.host, single_line=True)}[/{C_HIGH}]"
    )

    days = result.days_remaining
    if days < 0:
        exp_badge = f"[{C_HIGH}]× Expired ({abs(days)}d ago)[/{C_HIGH}]"
    elif days <= 30:
        exp_badge = f"[{C_MEDIUM}]! Expiring soon ({days}d remaining)[/{C_MEDIUM}]"
    else:
        exp_badge = f"[{C_SUCCESS}]✓ {days}d remaining[/{C_SUCCESS}]"

    weak_str = (
        f"[{C_HIGH}]× {', '.join(safe(w, single_line=True) for w in result.weak_protocols)}[/{C_HIGH}]"
        if result.weak_protocols
        else f"[{C_SUCCESS}]✓ None enabled[/{C_SUCCESS}]"
    )
    cipher_bits = f" ({result.cipher_bits}-bit)" if result.cipher_bits is not None else ""
    alpn_part = f"  [{C_MUTED}]·  ALPN:[/{C_MUTED}] [{C_TEXT}]{safe(result.alpn, single_line=True)}[/{C_TEXT}]" if result.alpn else ""

    san_preview = ", ".join(safe(n, single_line=True) for n in result.dns_names[:san_limit])
    if len(result.dns_names) > san_limit:
        san_preview += f" [{C_MUTED}](+{len(result.dns_names) - san_limit} more)[/{C_MUTED}]"
    if result.ip_addresses:
        ip_part = ", ".join(safe(ip, single_line=True) for ip in result.ip_addresses[:6])
        san_preview = f"{san_preview}  [{C_MUTED}]|  IP:[/{C_MUTED}] {ip_part}" if san_preview else ip_part

    kv_rows: list[tuple[str, str]] = [
        ("Endpoint", f"[bold {C_TEXT}]{safe(result.host, single_line=True)}:{result.port}[/bold {C_TEXT}]"),
        ("Certificate Trust", trust_str),
        ("Hostname Check", host_str),
        ("TLS Protocol", f"[bold {C_PRIMARY}]{safe(result.version or '–', single_line=True)}[/bold {C_PRIMARY}]{alpn_part}"),
        ("Supported TLS", safe(", ".join(result.supported_versions) if result.supported_versions else "–", single_line=True)),
        ("Weak Protocols", weak_str),
        ("Cipher Suite", f"[{C_TEXT}]{safe(result.cipher or '–', single_line=True)}{escape(cipher_bits)}[/{C_TEXT}]"),
        ("Subject", safe(result.subject, single_line=True)),
        ("Issuer", safe(result.issuer, single_line=True)),
        ("Validity", f"[{C_TEXT}]{escape(_format_cert_date(result.valid_from))}[/{C_TEXT}]  [{C_MUTED}]→[/{C_MUTED}]  [{C_TEXT}]{escape(_format_cert_date(result.valid_until))}[/{C_TEXT}] [{C_MUTED}](UTC)[/{C_MUTED}]  ·  {exp_badge}"),
        ("SANs", f"[{C_TEXT}]{len(result.dns_names)} DNS, {len(result.ip_addresses)} IP[/{C_TEXT}]" + (f"  [{C_LOW}]({san_preview})[/{C_LOW}]" if san_preview else "")),
        ("SHA-256", f"[{C_MUTED}]{safe(result.sha256_fingerprint, single_line=True)}[/{C_MUTED}]"),
    ]
    out.print(make_kv_table(kv_rows))

    actionable = [f for f in result.security_findings if f.status not in {"OK", "INFO"}]
    if actionable:
        f_table = make_table(
            ("TLS Finding", {"no_wrap": True}),
            ("Status", {"no_wrap": True}),
            ("Severity", {"no_wrap": True}),
            ("Detail & Evidence", {"overflow": "fold"}),
        )
        for f in sorted(actionable, key=lambda x: severity_rank(x.severity)):
            f_table.add_row(
                f"[bold {C_TEXT}]{safe(f.check, single_line=True)}[/bold {C_TEXT}]",
                format_check_status(f.status),
                format_severity(f.severity),
                f"[{C_TEXT}]{safe(f.note, single_line=True)}[/{C_TEXT}]  [{C_MUTED}]({safe(f.evidence, single_line=True)})[/{C_MUTED}]",
            )
        out.print(f_table)


# =====================================================================
# SECTION 16: DNS & INFRASTRUCTURE DISCOVERY
# =====================================================================
def _format_hostname_display(hostname: str, base_domain: str | None) -> str:
    clean = sanitize_text(hostname, single_line=True)
    if base_domain and clean.lower() == base_domain.lower():
        return f"[bold {C_TEXT}]{escape(clean)}[/bold {C_TEXT}] [{C_MUTED}](@)[/{C_MUTED}]"
    suffix = f".{base_domain.lower()}" if base_domain else ""
    if suffix and clean.lower().endswith(suffix):
        prefix = clean[: -len(suffix)]
        dom_tail = clean[-len(suffix) :]
        return f"[bold {C_TEXT}]{escape(prefix)}[/bold {C_TEXT}][{C_MUTED}]{escape(dom_tail)}[/{C_MUTED}]"
    return f"[bold {C_TEXT}]{escape(clean)}[/bold {C_TEXT}]"


def print_subdomain_discovery(
    summary: dict | None,
    target_console: Console | None = None,
) -> None:
    if not summary:
        return
    out = target_console or console
    base_domain = summary.get("base_domain")
    if not base_domain:
        note = summary.get("note")
        if note:
            render_muted_note(out, str(note))
        return

    checked = summary.get("checked_count", 0)
    found = summary.get("found_count", 0)
    crtsh = summary.get("crtsh_count", 0)
    wordlist = sanitize_text(summary.get("wordlist", ""), single_line=True)
    ct_part = f" + {crtsh} CT logs" if crtsh else ""
    val = (
        f"[bold {C_SUCCESS if found else C_TEXT}]{found}[/bold {C_SUCCESS if found else C_TEXT}] [{C_TEXT}]discovered[/{C_TEXT}]  "
        f"[{C_MUTED}]·[/{C_MUTED}]  [{C_TEXT}]{checked:,}[/{C_TEXT}] [{C_MUTED}]checked ({escape(wordlist)}{escape(ct_part)})[/{C_MUTED}]"
    )
    rows = [("Subdomain Enum", val)]
    if summary.get("note"):
        rows.append(("Wildcard Filter", f"[{C_MEDIUM}]{safe(summary['note'], single_line=True)}[/{C_MEDIUM}]"))
    out.print(make_kv_table(rows))


def print_rdap_intelligence(
    rdap: dict | None,
    target_console: Console | None = None,
) -> None:
    if not rdap or rdap.get("status") != "completed":
        return
    out = target_console or console
    rows: list[tuple[str, str]] = []
    if rdap.get("registrar"):
        exp = f"  [{C_MUTED}](expires {safe(rdap['expires_at'], single_line=True)})[/{C_MUTED}]" if rdap.get("expires_at") else ""
        rows.append(("Registrar", f"[{C_TEXT}]{safe(rdap['registrar'], single_line=True)}[/{C_TEXT}]{exp}"))
    if rdap.get("organization"):
        cidr = f"  [{C_MUTED}]({safe(rdap['cidr'], single_line=True)})[/{C_MUTED}]" if rdap.get("cidr") else ""
        rows.append(("ASN / Network", f"[{C_TEXT}]{safe(rdap['organization'], single_line=True)}[/{C_TEXT}]{cidr}"))
    if rows:
        out.print(make_kv_table(rows))


def print_dns_resolutions(
    results: list[DNSResolution],
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    if not results:
        render_muted_note(out, "No hostname candidates available for DNS resolution.")
        return

    base_domain = extract_base_domain(results[0].hostname)
    resolved_count = sum(1 for r in results if r.resolved)
    unique_ips = {
        ip for r in results for ip in (*r.ipv4_addresses, *r.ipv6_addresses)
    }
    out.print(
        make_kv_table(
            [
                (
                    "Host Resolution",
                    f"[bold {C_TEXT}]{resolved_count}[/bold {C_TEXT}][{C_MUTED}]/{len(results)} resolved[/{C_MUTED}]  "
                    f"[{C_MUTED}]·[/{C_MUTED}]  [bold {C_TEXT}]{len(unique_ips)}[/bold {C_TEXT}] [{C_MUTED}]unique IP(s)[/{C_MUTED}]",
                )
            ]
        )
    )

    table = make_table(
        ("Hostname", {"overflow": "fold"}),
        ("Source", {"no_wrap": True}),
        ("Status", {"no_wrap": True}),
        ("IPv4 / IPv6", {"overflow": "fold"}),
        ("CNAME / Note", {"overflow": "fold"}),
    )
    for res in results:
        ips = [*res.ipv4_addresses, *res.ipv6_addresses]
        ip_cell = escape(", ".join(ips)) if ips else f"[{C_MUTED}]–[/{C_MUTED}]"
        detail = res.canonical_name or ("; ".join(res.errors) if res.errors else "")
        table.add_row(
            _format_hostname_display(res.hostname, base_domain),
            f"[{C_MUTED}]{safe(res.source, single_line=True)}[/{C_MUTED}]",
            format_check_status("RESOLVED" if res.resolved else "UNRESOLVED"),
            ip_cell,
            f"[{C_LOW}]{safe(detail, single_line=True) if detail else '–'}[/{C_LOW}]",
        )
    out.print(table)


def print_dns_records(
    records: list[DNSRecord],
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    populated = [r for r in records if r.values or (r.error and r.error != "NXDOMAIN")]
    if not populated:
        render_muted_note(out, "No DNS resource records returned.")
        return

    table = make_table(
        ("Record", {"no_wrap": True}),
        ("Host", {"no_wrap": True}),
        ("Values / Response", {"overflow": "fold"}),
    )
    for record in populated:
        if record.values:
            val_text = "\n".join(safe(v, single_line=True) for v in record.values[:8])
            if len(record.values) > 8:
                val_text += f"\n[{C_MUTED}](+{len(record.values) - 8} more)[/{C_MUTED}]"
        else:
            val_text = f"[{C_MUTED}]{safe(record.error or '–', single_line=True)}[/{C_MUTED}]"
        table.add_row(
            f"[bold {C_PRIMARY}]{safe(record.record_type, single_line=True)}[/bold {C_PRIMARY}]",
            f"[{C_LOW}]{safe(record.hostname, single_line=True)}[/{C_LOW}]",
            val_text,
        )
    out.print(table)


def print_dns_intelligence(
    intelligence: DNSIntelligence | None,
    *,
    target_console: Console | None = None,
) -> None:
    if intelligence is None:
        return
    out = target_console or console
    kv_rows: list[tuple[str, str]] = []
    if intelligence.cname_chain:
        kv_rows.append(("CNAME Chain", f"[{C_TEXT}]{escape(' → '.join(sanitize_text(c, single_line=True) for c in intelligence.cname_chain))}[/{C_TEXT}]"))
    kv_rows.append(("SPF Policy", f"[{C_SUCCESS}]✓ Present[/{C_SUCCESS}] [{C_LOW}]{safe(' | '.join(intelligence.spf_records), single_line=True)}[/{C_LOW}]" if intelligence.spf_records else f"[{C_MEDIUM}]! No SPF record[/{C_MEDIUM}]"))
    kv_rows.append(("DMARC Policy", f"[{C_SUCCESS}]✓ Present[/{C_SUCCESS}] [{C_LOW}]{safe(' | '.join(intelligence.dmarc_records), single_line=True)}[/{C_LOW}]" if intelligence.dmarc_records else f"[{C_MEDIUM}]! No DMARC record[/{C_MEDIUM}]"))
    out.print(make_kv_table(kv_rows))

    actionable = [f for f in intelligence.findings if f.status not in {"OK", "INFO"}]
    if actionable:
        f_table = make_table(
            ("DNS Check", {"no_wrap": True}),
            ("Status", {"no_wrap": True}),
            ("Severity", {"no_wrap": True}),
            ("Detail", {"overflow": "fold"}),
        )
        for finding in sorted(actionable, key=lambda x: severity_rank(x.severity)):
            f_table.add_row(
                f"[bold {C_TEXT}]{safe(finding.check, single_line=True)}[/bold {C_TEXT}]",
                format_check_status(finding.status),
                format_severity(finding.severity),
                safe(finding.note, single_line=True),
            )
        out.print(f_table)


def print_service_probes(
    results: list[HostServiceProbe],
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    if not results:
        render_muted_note(out, "No DNS-resolved hosts available for HTTP/80 & HTTPS/443 service checks.")
        return

    reachable = [r for r in results if r.reachable]
    base_domain = extract_base_domain(results[0].hostname)
    out.print(
        make_kv_table(
            [
                (
                    "Web Services",
                    f"[bold {C_SUCCESS if reachable else C_TEXT}]{len(reachable)}[/bold {C_SUCCESS if reachable else C_TEXT}]"
                    f"[{C_MUTED}]/{len(results)} reachable on HTTP/80 & HTTPS/443 (not a general port scan)[/{C_MUTED}]",
                )
            ]
        )
    )

    table = make_table(
        ("Host", {"overflow": "fold"}),
        ("Endpoint", {"no_wrap": True}),
        ("HTTP", {"no_wrap": True, "justify": "right"}),
        ("Delivery", {"no_wrap": True}),
        ("Destination / Note", {"overflow": "fold"}),
    )
    for res in results:
        endpoint = f"{res.scheme.upper()}:{res.port}"
        if not res.reachable:
            table.add_row(
                _format_hostname_display(res.hostname, base_domain),
                f"[{C_MUTED}]{escape(endpoint)}[/{C_MUTED}]",
                f"[{C_MUTED}]–[/{C_MUTED}]",
                f"[{C_LOW}]– Unreachable[/{C_LOW}]",
                f"[{C_MUTED}]{safe(res.error or 'No response', single_line=True)}[/{C_MUTED}]",
            )
            continue

        delivery = f"[{C_PRIMARY}]→ Redirected[/{C_PRIMARY}]" if res.redirected else f"[{C_SUCCESS}]✓ Direct[/{C_SUCCESS}]"
        dest = safe(res.final_url or res.url, single_line=True)
        table.add_row(
            _format_hostname_display(res.hostname, base_domain),
            f"[{C_TEXT}]{escape(endpoint)}[/{C_TEXT}]",
            format_http_status(res.status_code),
            delivery,
            f"[{C_LOW}]{dest}[/{C_LOW}]",
        )
    out.print(table)


# =====================================================================
# SECTION 17: WELL-KNOWN FILES & METADATA
# =====================================================================
def print_web_resources(
    resources: list[WebResource],
    *,
    target_console: Console | None = None,
) -> None:
    out = target_console or console
    if not resources:
        render_muted_note(out, "No well-known resource checks executed.")
        return

    table = make_table(
        ("Resource", {"no_wrap": True}),
        ("HTTP", {"no_wrap": True, "justify": "right"}),
        ("Discovery", {"no_wrap": True}),
        ("URL / Detail", {"overflow": "fold"}),
    )
    for res in resources:
        if res.found:
            disc = f"[{C_SUCCESS}]✓ Discovered[/{C_SUCCESS}]"
            name_cell = f"[bold {C_TEXT}]{safe(res.name, single_line=True)}[/bold {C_TEXT}]"
            url_cell = f"[{C_TEXT}]{safe(res.url, single_line=True)}[/{C_TEXT}]"
        elif res.error:
            disc = f"[{C_MEDIUM}]! Request error[/{C_MEDIUM}]"
            name_cell = f"[{C_LOW}]{safe(res.name, single_line=True)}[/{C_LOW}]"
            url_cell = f"[{C_MUTED}]{safe(res.error, single_line=True)}[/{C_MUTED}]"
        else:
            disc = f"[{C_MUTED}]– Not present[/{C_MUTED}]"
            name_cell = f"[{C_MUTED}]{safe(res.name, single_line=True)}[/{C_MUTED}]"
            url_cell = f"[{C_MUTED}]{safe(res.url, single_line=True)}[/{C_MUTED}]"

        table.add_row(name_cell, format_http_status(res.status_code), disc, url_cell)
    out.print(table)


def print_sitemap_info(
    sitemap: SitemapInfo | None,
    *,
    target_console: Console | None = None,
) -> None:
    if sitemap is None:
        return
    out = target_console or console
    if sitemap.error:
        out.print(f"  [{C_MEDIUM}]![/{C_MEDIUM}] [{C_LOW}]Sitemap parse warning: {safe(sitemap.error, single_line=True)}[/{C_LOW}]")
        return
    if not sitemap.urls and not sitemap.sitemaps:
        return

    preview = ", ".join(safe(u, single_line=True) for u in (sitemap.urls + sitemap.sitemaps)[:5])
    extra = len(sitemap.urls) + len(sitemap.sitemaps) - 5
    if extra > 0:
        preview += f" (+{extra} more)"
    out.print(
        make_kv_table(
            [
                (
                    "Sitemap Entries",
                    f"[bold {C_TEXT}]{len(sitemap.urls)}[/bold {C_TEXT}] [{C_MUTED}]URL(s),[/{C_MUTED}] "
                    f"[bold {C_TEXT}]{len(sitemap.sitemaps)}[/bold {C_TEXT}] [{C_MUTED}]nested sitemap(s)[/{C_MUTED}]"
                    + (f"\n[{C_LOW}]{preview}[/{C_LOW}]" if preview else ""),
                )
            ]
        )
    )


def print_security_txt_info(
    info: SecurityTxtInfo | None,
    *,
    target_console: Console | None = None,
) -> None:
    if info is None:
        return
    out = target_console or console
    rows: list[tuple[str, str]] = []
    if info.contacts:
        rows.append(("Security Contact", safe(", ".join(info.contacts[:4]), single_line=True)))
    if info.policy:
        rows.append(("Disclosure Policy", safe(", ".join(info.policy[:2]), single_line=True)))
    if info.expires:
        rows.append(("security.txt Exp", safe(info.expires, single_line=True)))
    if info.preferred_languages:
        rows.append(("Languages", safe(", ".join(info.preferred_languages), single_line=True)))
    if rows:
        out.print(make_kv_table(rows))


# =====================================================================
# SECTION 18: CONTENT & PATH DISCOVERY
# =====================================================================
def _display_path_from_url(url: str) -> str:
    parsed = urlsplit(sanitize_text(url, single_line=True))
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _resource_type_label(result: ContentProbe) -> str:
    path = urlsplit(result.url).path
    if path.endswith("/") or (
        result.status_code in {301, 302, 307, 308}
        and result.redirect_to
        and result.redirect_to.endswith("/")
    ):
        return "DIR"
    ct = (result.content_type or "").lower()
    if "json" in ct:
        return "JSON"
    if "xml" in ct:
        return "XML"
    if "javascript" in ct or path.endswith(".js"):
        return "JS"
    if "html" in ct:
        return "HTML"
    if "text/plain" in ct:
        return "TEXT"
    return "PATH"


def print_url_candidates(
    candidates: list[URLCandidate],
    limit: int = 20,
    *,
    target_console: Console | None = None,
) -> None:
    if not candidates:
        return
    out = target_console or console
    same_host = sum(1 for c in candidates if c.same_host)
    sources = Counter(c.source for c in candidates)
    src_summary = ", ".join(f"{safe(k, single_line=True)}:{v}" for k, v in sources.most_common(5))
    out.print(
        make_kv_table(
            [
                (
                    "URL Candidates",
                    f"[bold {C_TEXT}]{len(candidates)}[/bold {C_TEXT}] [{C_MUTED}]total "
                    f"({same_host} same-host, {len(candidates) - same_host} external · {src_summary})[/{C_MUTED}]",
                )
            ]
        )
    )


def _render_discovery_table(
    out: Console,
    results: list[ContentProbe],
    *,
    empty_msg: str,
) -> None:
    if not results:
        render_muted_note(out, empty_msg)
        return

    table = make_table(
        ("HTTP", {"no_wrap": True, "justify": "right"}),
        ("Class", {"no_wrap": True}),
        ("Type", {"no_wrap": True}),
        ("Length", {"no_wrap": True, "justify": "right"}),
        ("Path", {"overflow": "fold"}),
        ("Redirect", {"overflow": "fold"}),
    )
    for res in results:
        cls_raw = sanitize_text(res.classification, single_line=True).upper()
        if cls_raw == "FOUND":
            cls_cell = f"[{C_SUCCESS}]FOUND[/{C_SUCCESS}]"
        elif cls_raw == "REDIRECT":
            cls_cell = f"[{C_PRIMARY}]REDIRECT[/{C_PRIMARY}]"
        elif cls_raw == "PROTECTED":
            cls_cell = f"[{C_MEDIUM}]PROTECTED[/{C_MEDIUM}]"
        else:
            cls_cell = f"[{C_MUTED}]{escape(cls_raw)}[/{C_MUTED}]"

        redir = f"[{C_PRIMARY}]→[/{C_PRIMARY}] [{C_LOW}]{safe(res.redirect_to, single_line=True)}[/{C_LOW}]" if res.redirect_to else f"[{C_MUTED}]–[/{C_MUTED}]"
        table.add_row(
            format_http_status(res.status_code),
            cls_cell,
            f"[{C_MUTED}]{escape(_resource_type_label(res))}[/{C_MUTED}]",
            f"[{C_LOW}]{escape(format_bytes(res.content_length))}[/{C_LOW}]",
            f"[bold {C_TEXT}]{escape(_display_path_from_url(res.url))}[/bold {C_TEXT}]",
            redir,
        )
    out.print(table)


def print_content_results(
    results: list[ContentProbe],
    title: str = "Content Discovery",
    *,
    target_console: Console | None = None,
) -> None:
    _render_discovery_table(
        target_console or console,
        results,
        empty_msg="No reachable passive URL candidates observed.",
    )


def print_path_discovery_results(
    results: list[ContentProbe],
    *,
    target_console: Console | None = None,
) -> None:
    _render_discovery_table(
        target_console or console,
        results,
        empty_msg="No existing paths or directories discovered from wordlist.",
    )


# =====================================================================
# SECTION 19: EVIDENCE CORRELATION
# =====================================================================
def print_correlation(
    correlation: ReconCorrelation | None,
    *,
    target_console: Console | None = None,
) -> None:
    if correlation is None:
        return
    out = target_console or console
    rels = correlation.relationships
    if not rels:
        render_muted_note(out, "No cross-module relationships established from collected evidence.")
        return

    total = len(rels)
    conf_counts = Counter(r.confidence.upper() for r in rels)
    type_counts = Counter(r.relationship_type for r in rels)

    conf_parts: list[str] = []
    for level, col in (("HIGH", C_INFO), ("MEDIUM", C_SECONDARY), ("LOW", C_MUTED)):
        cnt = conf_counts[level]
        bar = render_bar(cnt, total, width=10, fill_color=col)
        conf_parts.append(f"[{col}]{level.capitalize()}[/{col}] {bar} [{C_TEXT}]{cnt}[/{C_TEXT}]")

    types_summary = "  ·  ".join(
        f"[{C_TEXT}]{safe(rtype, single_line=True)}[/{C_TEXT}] [{C_MUTED}]({cnt})[/{C_MUTED}]"
        for rtype, cnt in type_counts.most_common(6)
    )
    out.print(
        make_kv_table(
            [
                ("Correlations", f"[bold {C_TEXT}]{total}[/bold {C_TEXT}] [{C_MUTED}]cross-module links[/{C_MUTED}]"),
                ("Confidence", "   ".join(conf_parts)),
                ("Link Types", types_summary),
            ]
        )
    )

    # Group repetitive relationships under a Rich Tree: Source -> Relationship Type -> Target (confidence + evidence).
    grouped: dict[str, dict[str, list[tuple[str, str, str]]]] = defaultdict(lambda: defaultdict(list))
    for rel in rels:
        grouped[sanitize_text(rel.source, single_line=True)][sanitize_text(rel.relationship_type, single_line=True)].append(
            (
                sanitize_text(rel.target, single_line=True),
                rel.confidence,
                sanitize_text(rel.evidence, single_line=True),
            )
        )

    tree = Tree(f"[bold {C_PRIMARY}]Correlation Graph[/bold {C_PRIMARY}]", guide_style=C_SEP)
    for src, by_type in grouped.items():
        src_branch = tree.add(f"[bold {C_TEXT}]{escape(src)}[/bold {C_TEXT}]")
        for rtype, targets in by_type.items():
            if len(targets) == 1:
                tgt, conf, ev = targets[0]
                src_branch.add(
                    f"[{C_SECONDARY}]{escape(rtype)}[/{C_SECONDARY}] → "
                    f"[{C_TEXT}]{escape(tgt)}[/{C_TEXT}]  {format_confidence(conf)}  "
                    f"[{C_MUTED}]({escape(ev)})[/{C_MUTED}]"
                )
            else:
                type_branch = src_branch.add(
                    f"[{C_SECONDARY}]{escape(rtype)}[/{C_SECONDARY}] [{C_MUTED}]({len(targets)})[/{C_MUTED}]"
                )
                for tgt, conf, ev in targets:
                    type_branch.add(
                        f"[{C_TEXT}]{escape(tgt)}[/{C_TEXT}]  {format_confidence(conf)}  "
                        f"[{C_MUTED}]({escape(ev)})[/{C_MUTED}]"
                    )
    out.print(tree)


# =====================================================================
# SECTION 20: FINAL SESSION SUMMARY
# =====================================================================
def render_session_summary(
    console_out: Console,
    *,
    targets_summary: list[dict[str, Any]],
    elapsed_seconds: float | None = None,
    report_status: str | None = None,
) -> None:
    """Render the unified intelligence session summary with severity distribution bars."""
    render_phase_header(console_out, None, "SESSION SUMMARY")

    total_completed = sum(t.get("completed_modules", 0) for t in targets_summary)
    total_failed = sum(t.get("failed_modules", 0) for t in targets_summary)
    total_skipped = sum(t.get("skipped_modules", 0) for t in targets_summary)
    total_hosts = sum(t.get("hostnames", 0) for t in targets_summary)
    total_ips = sum(t.get("unique_ips", 0) for t in targets_summary)
    total_services = sum(t.get("reachable_services", 0) for t in targets_summary)
    total_paths = sum(t.get("discovered_paths", 0) for t in targets_summary)
    total_findings = sum(t.get("findings_count", 0) for t in targets_summary)
    total_correlations = sum(t.get("correlations", 0) for t in targets_summary)

    sev_totals: Counter[str] = Counter()
    for t in targets_summary:
        sev_totals.update(t.get("severities") or {})

    if len(targets_summary) == 1:
        t0 = targets_summary[0]
        target_label = f"[bold {C_TEXT}]{safe(t0['target'], single_line=True)}[/bold {C_TEXT}]"
        session_state = format_exec_status(t0.get("status", "completed"))
    else:
        target_label = f"[bold {C_TEXT}]{len(targets_summary)} targets scanned[/bold {C_TEXT}]"
        any_fail = any(t.get("status") in {"failed", "completed_with_errors", "interrupted"} for t in targets_summary)
        session_state = format_exec_status("warning" if any_fail else "completed")

    kv_rows: list[tuple[str, str]] = [
        ("Target", target_label),
        ("Session Status", session_state),
        (
            "Modules",
            f"[{C_SUCCESS}]✓ {total_completed} completed[/{C_SUCCESS}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [{C_HIGH if total_failed else C_MUTED}]× {total_failed} failed[/{C_HIGH if total_failed else C_MUTED}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [{C_LOW}]– {total_skipped} skipped[/{C_LOW}]",
        ),
        (
            "Infrastructure",
            f"[bold {C_TEXT}]{total_hosts}[/bold {C_TEXT}] [{C_MUTED}]hostnames[/{C_MUTED}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [bold {C_TEXT}]{total_ips}[/bold {C_TEXT}] [{C_MUTED}]unique IPs[/{C_MUTED}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [bold {C_TEXT}]{total_services}[/bold {C_TEXT}] [{C_MUTED}]reachable web services[/{C_MUTED}]",
        ),
        (
            "Web & Findings",
            f"[bold {C_TEXT}]{total_paths}[/bold {C_TEXT}] [{C_MUTED}]discovered paths[/{C_MUTED}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [bold {C_TEXT}]{total_findings}[/bold {C_TEXT}] [{C_MUTED}]security findings[/{C_MUTED}]  "
            f"[{C_MUTED}]·[/{C_MUTED}]  [bold {C_TEXT}]{total_correlations}[/bold {C_TEXT}] [{C_MUTED}]correlations[/{C_MUTED}]",
        ),
    ]
    if elapsed_seconds is not None:
        kv_rows.append(("Execution Time", f"[{C_TEXT}]{elapsed_seconds:.2f}s[/{C_TEXT}]"))
    if report_status:
        kv_rows.append(("Report Export", report_status))

    console_out.print(make_kv_table(kv_rows))

    if len(targets_summary) > 1:
        t_table = make_table(
            ("Target", {"overflow": "fold"}),
            ("Status", {"no_wrap": True}),
            ("Done", {"justify": "right", "no_wrap": True}),
            ("Skip/Fail", {"justify": "right", "no_wrap": True}),
            ("Hosts", {"justify": "right", "no_wrap": True}),
            ("Paths", {"justify": "right", "no_wrap": True}),
            ("Findings", {"justify": "right", "no_wrap": True}),
        )
        for item in targets_summary:
            t_table.add_row(
                f"[bold {C_TEXT}]{safe(item['target'], single_line=True)}[/bold {C_TEXT}]",
                format_exec_status(item.get("status", "completed")),
                str(item.get("completed_modules", 0)),
                f"{item.get('skipped_modules', 0)}/{item.get('failed_modules', 0)}",
                str(item.get("hostnames", 0)),
                str(item.get("discovered_paths", 0)),
                str(item.get("findings_count", 0)),
            )
        console_out.print(t_table)

    # Severity distribution horizontal bar chart
    max_sev = max([sev_totals[s] for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")], default=0)
    sev_grid = make_table(
        ("Severity", {"no_wrap": True}),
        ("Distribution", {"no_wrap": True}),
        ("Count", {"justify": "right", "no_wrap": True}),
        show_header=False,
    )
    sev_palette = (
        ("CRITICAL", C_CRITICAL),
        ("HIGH", C_HIGH),
        ("MEDIUM", C_MEDIUM),
        ("LOW", C_LOW),
        ("INFO", C_INFO),
    )
    for sev_name, col in sev_palette:
        cnt = sev_totals[sev_name]
        bar = render_bar(cnt, max(max_sev, 1), width=24, fill_color=col)
        sev_grid.add_row(format_severity(sev_name), bar, f"[bold {C_TEXT}]{cnt}[/bold {C_TEXT}]")

    console_out.print()
    console_out.print(f"  [bold {C_MUTED}]FINDING SEVERITY DISTRIBUTION[/bold {C_MUTED}]")
    console_out.print(sev_grid)
    render_muted_note(
        console_out,
        "Counts reflect observed misconfigurations, missing controls, and passive indicators — not confirmed exploitable vulnerabilities.",
    )
    console_out.print(Rule(style=C_SEP))


# =====================================================================
# JSON REPORT SERIALIZATION (100% unchanged data schema)
# =====================================================================
def build_report_data(
    target: str,
    final_url: str,
    status_code: int,
    metadata: HttpMetadata,
    http_intelligence: HTTPIntelligence | None,
    redirect_chain: list[RedirectHop],
    findings: list[Finding],
    cookies: list[CookieInfo],
    cookie_findings: list[CookieFinding],
    web_resources: list[WebResource],
    web_analysis: WebResourceAnalysis,
    security_txt: SecurityTxtInfo | None,
    content_results: list[ContentProbe],
    wordlist_candidates: list[URLCandidate],
    wordlist_results: list[ContentProbe],
    tls_result: TLSResult | None,
    hostname_candidates: list[HostnameCandidate],
    dns_records: list[DNSRecord],
    dns_intelligence: DNSIntelligence | None,
    dns_resolutions: list[DNSResolution],
    service_probes: list[HostServiceProbe],
    correlation: ReconCorrelation | None,
    cve_intelligence: CVEIntelligence | None,
    score: float,
    grade: str,
    transport: TransportInfo | None = None,
    edge_waf_fingerprint: dict | None = None,
) -> dict:
    return {
        "target": target,
        "final_url": final_url,
        "status_code": status_code,
        "transport": asdict(transport) if transport is not None else None,
        "http": asdict(metadata),
        "http_intelligence": (
            asdict(http_intelligence) if http_intelligence is not None else None
        ),
        "redirect_chain": [asdict(hop) for hop in redirect_chain],
        "tls": asdict(tls_result) if tls_result is not None else None,
        "hostname_candidates": [asdict(candidate) for candidate in hostname_candidates],
        "score": score,
        "grade": grade,
        "findings": [asdict(finding) for finding in findings],
        "cookies": [asdict(cookie) for cookie in cookies],
        "cookie_findings": [asdict(finding) for finding in cookie_findings],
        "web_resources": [
            {
                "name": resource.name,
                "url": resource.url,
                "status_code": resource.status_code,
                "content_type": resource.content_type,
                "found": resource.found,
                "error": resource.error,
            }
            for resource in web_resources
        ],
        "web_discovery": {
            "robots": asdict(web_analysis.robots) if web_analysis.robots else None,
            "sitemap": asdict(web_analysis.sitemap) if web_analysis.sitemap else None,
            "security_txt": (
                asdict(web_analysis.security_txt) if web_analysis.security_txt else None
            ),
            "candidates": [asdict(candidate) for candidate in web_analysis.candidates],
        },
        "dns_records": [asdict(record) for record in dns_records],
        "dns_intelligence": (
            asdict(dns_intelligence) if dns_intelligence is not None else None
        ),
        "dns_validation": [asdict(result) for result in dns_resolutions],
        "service_validation": [asdict(result) for result in service_probes],
        "content_discovery": [asdict(result) for result in content_results],
        "wordlist_discovery": {
            "candidates": [asdict(candidate) for candidate in wordlist_candidates],
            "results": [asdict(result) for result in wordlist_results],
        },
        "correlation": asdict(correlation) if correlation is not None else None,
        "cve_intelligence": (
            asdict(cve_intelligence) if cve_intelligence is not None else None
        ),
        "edge_waf_fingerprint": edge_waf_fingerprint,
    }


def write_json_report(
    data: dict,
    file_path: str,
    *,
    overwrite: bool = True,
) -> None:
    path = Path(file_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w" if overwrite else "x", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)
