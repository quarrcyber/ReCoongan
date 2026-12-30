"""Jinja templates render evidence; the optional browser only prints the HTML."""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .edge_waf_fingerprint import fingerprint_edge_waf
from .scan_context import normalize
from .subdomain_recon import extract_base_domain


TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"


@dataclass(frozen=True)
class ReportExport:
    html_path: Path
    pdf_path: Path | None
    error: str | None = None


def discover_templates(directory: Path | None = None) -> list[Path]:
    return sorted((directory or TEMPLATE_DIR).glob("report_*.html"))


def report_view(context) -> dict:
    session = normalize(context)
    targets = []
    for item in session["targets"]:
        data = dict(item.get("baseline", {}))
        for step in item.get("steps", []):
            data.update(step.get("data", {}))
        if not data.get("edge_waf_fingerprint"):
            data["edge_waf_fingerprint"] = fingerprint_edge_waf(item)
        edge_waf = data["edge_waf_fingerprint"]
        http = data.get("http_intelligence") or {}
        web_surface = data.get("web_surface") or {}
        dns = data.get("dns_intelligence") or {}
        tls = data.get("tls") or {}
        technologies = http.get("technology_hints", []) + http.get("framework_indicators", [])
        findings = list(data.get("findings", [])) + list(data.get("cookie_findings", []))
        findings += http.get("findings", []) + web_surface.get("findings", []) + dns.get("findings", []) + tls.get("security_findings", [])
        findings = [f for f in findings if f.get("status") not in {"OK", "INFO"}]
        ips = {ip for result in data.get("dns_resolutions", [])
               for ip in result.get("ipv4_addresses", []) + result.get("ipv6_addresses", [])}
        paths = data.get("content_results", []) + data.get("wordlist_results", [])
        cve = data.get("cve_intelligence") or {}
        found_paths = {p["url"] for p in paths if p.get("classification") in {"FOUND", "REDIRECT", "PROTECTED"} and not p.get("soft_404")}
        host = urlsplit(item["target"] if "://" in item["target"] else "https://" + item["target"]).hostname or ""
        base_host = extract_base_domain(host) or host
        subdomains = {c["hostname"] for c in data.get("hostname_candidates", [])
                      if base_host and c["hostname"].endswith("." + base_host)}
        targets.append(dict(context=item, data=data, results=data, technologies=technologies,
                            findings=findings, ips=sorted(ips), paths=paths,
                            counts=dict(subdomains=len(subdomains), ips=len(ips),
                                        services=sum(bool(p.get("reachable")) for p in data.get("service_probes", [])),
                                        technologies=len(technologies), paths=len(found_paths), findings=len(findings),
                                        cves=len(cve.get("candidates", [])),
                                        edge_waf=edge_waf.get("detected_count", 0))))
    return dict(session=session, targets=targets,
                results=targets[0]["results"] if targets else {},
                exported_at=datetime.now().astimezone().isoformat(timespec="seconds"))


def render_report(context, template: Path | None = None) -> str:
    template = template or TEMPLATE_DIR / "report_default.html"
    environment = Environment(loader=FileSystemLoader(template.parent),
                              autoescape=select_autoescape(["html", "xml"]), trim_blocks=True, lstrip_blocks=True)
    def display_time(value):
        return datetime.fromisoformat(value).strftime("%d/%m/%Y %H:%M:%S %z") if value else "Chưa có thời gian"
    environment.filters["display_time"] = display_time
    css_path = template.parent / "report.css"
    css = css_path.read_text(encoding="utf-8") if css_path.is_file() else ""
    return environment.get_template(template.name).render(**report_view(context), css=css)


def print_pdf(html: str) -> bytes:
    # Import lazily so a normal CLI scan never needs a browser installation.
    from playwright.sync_api import sync_playwright
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page(java_script_enabled=False)
            # Untrusted scan evidence cannot load external resources while printing.
            page.route("**/*", lambda route: route.abort())
            page.set_default_timeout(30_000)
            page.set_content(html, wait_until="load")
            return page.pdf(format="A4", print_background=True, display_header_footer=True,
                            header_template="<span></span>",
                            footer_template='<div style="font:9px Arial;width:100%;text-align:center;color:#64748b">recoongan | Web Reconnaissance Report | <span class="pageNumber"></span> / <span class="totalPages"></span></div>',
                            margin=dict(top="15mm", bottom="19mm", left="15mm", right="15mm"))
        finally:
            browser.close()


def generate_pdf_report(context, output_path: Path, *, template: Path | None = None) -> ReportExport:
    """Persist rendered HTML before attempting PDF; never replace old reports."""
    output_path = Path(output_path)
    if output_path.suffix.lower() != ".pdf":
        raise ValueError("The report path must end in .pdf")
    html_path = output_path.with_suffix(".html")
    if output_path.exists() or html_path.exists():
        raise FileExistsError(f"A report already exists: {output_path}")
    html = render_report(context, template)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with html_path.open("x", encoding="utf-8") as stream:
        stream.write(html)
    try:
        pdf = print_pdf(html)
        if not pdf.startswith(b"%PDF-"):
            raise ValueError("The browser did not produce a PDF document")
        # Write complete bytes only after printing succeeds.
        with output_path.open("xb") as stream:
            stream.write(pdf)
    except Exception as exc:
        return ReportExport(html_path, None, f"{type(exc).__name__}: {exc}")
    return ReportExport(html_path, output_path)
