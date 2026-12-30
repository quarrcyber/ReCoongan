"""Thin per-step adapter over the existing scanners; no implicit module runs."""

from urllib.parse import urlsplit

from . import reporting as output
from .content_discovery import discover_content, ContentDiscoveryInterrupted
from .cve_recon import collect_cve_intelligence
from .correlation import correlate_recon_evidence
from .edge_waf_fingerprint import fingerprint_edge_waf
from .dns_recon import (
    build_target_hostname_candidate,
    collect_dns_intelligence,
    merge_hostname_candidates,
    resolve_hostname_candidates,
)
from .headers import analyze_headers
from .http_recon import (
    analyze_cookie_security,
    collect_http_cookies,
    collect_http_intelligence,
    collect_http_metadata,
    collect_redirect_chain,
)
from .network import fetch_target, parse_tls_endpoint
from .rdap_recon import collect_rdap_intelligence
from .scoring import calculate_grade, calculate_score
from .subdomain_recon import discover_subdomains
from .tls_recon import probe_tls, collect_tls_hostname_candidates, TLSProbeError
from .ui import render_module_header, render_phase_header
from .web_resources import analyze_web_resources, collect_web_resources
from .web_surface import analyze_web_surface
from .wordlist_discovery import (
    load_wordlist,
    expand_wordlist_entries,
    build_wordlist_candidates,
    discover_wordlist_paths,
    PathDiscoveryInterrupted,
)


class StepRunner:
    def __init__(self, context, *, timeout=10.0, insecure=False, console=None, mode=None):
        self.context = context
        self.timeout = timeout
        self.verify = not insecure
        self.console = console or output.console
        self.mode = mode
        self.response = None
        self.transport = None
        self.hostnames = []
        self.data = {}
        self._defer_output = False

    def initialize(self):
        self.response, self.transport = fetch_target(
            self.context.target, timeout=self.timeout, verify=self.verify
        )
        self.url = str(self.response.url)
        self.hostname = urlsplit(self.url).hostname
        candidate = build_target_hostname_candidate(self.hostname)
        self.hostnames = [candidate] if candidate else []
        findings = analyze_headers(self.response.headers, scheme=self.transport.scheme)
        score = calculate_score(findings)
        grade = calculate_grade(score)
        http_meta = collect_http_metadata(self.response)
        self.context.baseline.update(
            final_url=self.url,
            status_code=self.response.status_code,
            transport=self.transport,
            http=http_meta,
            findings=findings,
            score=score,
            grade=grade,
            edge_waf_fingerprint=fingerprint_edge_waf(response=self.response),
        )
        output.print_target_info(
            self.context.target,
            self.response.status_code,
            self.url,
            mode=self.mode,
            target_console=self.console,
        )
        output.print_transport_info(self.transport, target_console=self.console)
        output.print_http_metadata(http_meta, target_console=self.console)
        render_phase_header(self.console, 1, "RECONNAISSANCE")
        render_module_header(self.console, 1, "HTTP SECURITY HEADERS", status="completed")
        output.print_report(findings, score, grade, target_console=self.console)

    def execute(self, step, progress=None, *, defer_output=False, **options):
        """Commit each completed operation before the next interruptible call."""
        prev = self._defer_output
        self._defer_output = defer_output
        try:
            getattr(self, "run_" + step.key)(step, progress, **options)
        finally:
            self._defer_output = prev
            self.data.update(step.data)

    def render_step(self, step) -> None:
        """Render structured output for a completed step after progress clears."""
        renderer = getattr(self, "_render_" + step.key, None)
        if renderer is not None:
            renderer(step)

    def run_redirects(self, step, progress):
        step.data["redirect_chain"] = collect_redirect_chain(self.response)
        if not self._defer_output:
            self._render_redirects(step)

    def _render_redirects(self, step):
        output.print_redirect_chain(step.data.get("redirect_chain", []), target_console=self.console)

    def run_cookies(self, step, progress):
        step.data["cookies"] = collect_http_cookies(self.response)
        step.data["cookie_findings"] = analyze_cookie_security(step.data["cookies"])
        self.context.baseline["edge_waf_fingerprint"] = fingerprint_edge_waf(
            self.context, response=self.response, cookies=step.data["cookies"],
        )
        if not self._defer_output:
            self._render_cookies(step)

    def _render_cookies(self, step):
        output.print_http_cookies(
            step.data.get("cookies", []),
            findings=step.data.get("cookie_findings", []),
            target_console=self.console,
        )

    def run_http(self, step, progress):
        step.data["http_intelligence"] = collect_http_intelligence(self.response)
        step.data["web_surface"] = analyze_web_surface(
            self.response, storage_timeout=min(self.timeout, 3.0),
        )
        edge_waf_info = fingerprint_edge_waf(
            self.context, response=self.response, cookies=self.data.get("cookies"),
        )
        step.data["edge_waf_fingerprint"] = edge_waf_info
        self.context.baseline["edge_waf_fingerprint"] = edge_waf_info
        if not self._defer_output:
            self._render_http(step)

    def _render_http(self, step):
        output.print_http_intelligence(step.data.get("http_intelligence"), target_console=self.console)
        output.print_web_surface(step.data.get("web_surface"), target_console=self.console)

    def run_cve(self, step, progress, *, offline=False, cache_path=None, timeout=5.0, use_nvd=False):
        intelligence = self.data.get("http_intelligence")
        if intelligence is None:
            step.status = "blocked"
            step.note = "Run HTTP Intelligence first so CVE mapping has observed version evidence."
            return
        step.data["cve_intelligence"] = collect_cve_intelligence(
            intelligence,
            response=self.response,
            offline=offline,
            cache_path=cache_path,
            timeout=timeout,
            use_nvd=use_nvd,
        )
        if not self._defer_output:
            self._render_cve(step)

    def _render_cve(self, step):
        if "cve_intelligence" in step.data:
            output.print_cve_intelligence(step.data["cve_intelligence"], target_console=self.console)

    def run_tls(self, step, progress):
        if not self.transport.tls_available:
            step.status = "not_applicable"
            step.note = "No TLS on the final HTTP connection."
            return
        host, port = parse_tls_endpoint(self.url)
        try:
            result = probe_tls(host, port, self.timeout)
        except TLSProbeError as exc:
            self.transport.tls_status = "probe_failed"
            self.transport.failure_reason = str(exc)
            raise
        step.data["tls"] = result
        self.transport.tls_status = "inspected"
        self.hostnames = merge_hostname_candidates(self.hostnames, collect_tls_hostname_candidates(result))
        step.data["hostname_candidates"] = self.hostnames
        if not self._defer_output:
            self._render_tls(step)

    def _render_tls(self, step):
        if "tls" in step.data:
            output.print_tls_info(step.data["tls"], step.data.get("hostname_candidates", self.hostnames), target_console=self.console)

    def run_dns(self, step, progress):
        base_resolutions = resolve_hostname_candidates(
            self.hostnames, timeout=self.timeout, max_candidates=50, progress_callback=progress
        )
        subdomain_result = discover_subdomains(
            self.hostname, timeout=self.timeout, progress_callback=progress
        )
        if subdomain_result.candidates:
            self.hostnames = merge_hostname_candidates(self.hostnames, subdomain_result.candidates)
            step.data["hostname_candidates"] = self.hostnames
        seen_hosts = {item.hostname.lower() for item in base_resolutions}
        merged_resolutions = list(base_resolutions)
        for item in subdomain_result.resolutions:
            if item.hostname.lower() not in seen_hosts:
                seen_hosts.add(item.hostname.lower())
                merged_resolutions.append(item)
        step.data["dns_resolutions"] = merged_resolutions
        step.data["subdomain_discovery"] = {
            "base_domain": subdomain_result.base_domain,
            "wordlist": subdomain_result.wordlist,
            "checked_count": subdomain_result.checked_count,
            "found_count": subdomain_result.found_count,
            "crtsh_count": subdomain_result.crtsh_count,
            "wildcard_detected": subdomain_result.wildcard_detected,
            "wildcard_ips": subdomain_result.wildcard_ips,
            "interrupted": subdomain_result.interrupted,
            "note": subdomain_result.note,
            "subdomains": [item.hostname for item in subdomain_result.resolutions],
        }
        dns_intel = collect_dns_intelligence(
            self.hostname, timeout=self.timeout, progress_callback=progress
        )
        step.data["dns_intelligence"] = dns_intel

        if dns_intel.cname_chain:
            enriched_edge = fingerprint_edge_waf(
                self.context,
                response=self.response,
                cookies=self.data.get("cookies"),
                cname_chain=dns_intel.cname_chain,
            )
            step.data["edge_waf_fingerprint"] = enriched_edge
            self.context.baseline["edge_waf_fingerprint"] = enriched_edge

        resolved_ips = [
            ip
            for res in merged_resolutions
            for ip in (*res.ipv4_addresses, *res.ipv6_addresses)
        ]
        step.data["rdap"] = collect_rdap_intelligence(
            self.hostname, resolved_ips, timeout=min(self.timeout, 4.0),
        )
        if not self._defer_output:
            self._render_dns(step)

    def _render_dns(self, step):
        output.print_subdomain_discovery(step.data.get("subdomain_discovery"), target_console=self.console)
        output.print_rdap_intelligence(step.data.get("rdap"), target_console=self.console)
        output.print_dns_resolutions(step.data.get("dns_resolutions", []), target_console=self.console)
        dns_intel = step.data.get("dns_intelligence")
        if dns_intel is not None:
            output.print_dns_records(dns_intel.records, target_console=self.console)
            output.print_dns_intelligence(dns_intel, target_console=self.console)

    def run_services(self, step, progress):
        from .service_recon import probe_resolved_host_services

        resolutions = self.data.get("dns_resolutions", [])
        if not any(item.resolved for item in resolutions):
            step.status = "blocked"
            step.note = "DNS has not run or returned no resolved hosts; no services were probed."
            return
        step.note = "Checks HTTP/80 and HTTPS/443 reachability (not a general port scan)."
        step.data["service_probes"] = probe_resolved_host_services(
            resolutions, timeout=self.timeout, max_hosts=25, progress_callback=progress
        )
        if not self._defer_output:
            self._render_services(step)

    def _render_services(self, step):
        if "service_probes" in step.data:
            output.print_service_probes(step.data["service_probes"], target_console=self.console)

    def run_resources(self, step, progress):
        step.data["web_resources"] = collect_web_resources(
            self.url, timeout=self.timeout, verify=self.verify
        )
        step.data["web_analysis"] = analyze_web_resources(
            self.url, step.data["web_resources"], self.data.get("redirect_chain", [])
        )
        if not self._defer_output:
            self._render_resources(step)

    def _render_resources(self, step):
        if "web_resources" in step.data:
            output.print_web_resources(step.data["web_resources"], target_console=self.console)
        analysis = step.data.get("web_analysis")
        if analysis is not None:
            output.print_sitemap_info(analysis.sitemap, target_console=self.console)
            output.print_security_txt_info(analysis.security_txt, target_console=self.console)

    def run_content(self, step, progress):
        analysis = analyze_web_resources(
            self.url, self.data.get("web_resources", []), self.data.get("redirect_chain", [])
        )
        step.data["url_candidates"] = analysis.candidates
        if not analysis.candidates:
            step.status = "blocked"
            step.note = "No collected URL candidates. Run Redirect Chain or Well-known Files first."
            return
        try:
            step.data["content_results"] = discover_content(
                self.url,
                analysis.candidates,
                timeout=self.timeout,
                max_candidates=50,
                progress_callback=progress,
                verify=self.verify,
            )
        except ContentDiscoveryInterrupted as exc:
            step.data["content_results"] = exc.results
            raise
        if not self._defer_output:
            self._render_content(step)

    def _render_content(self, step):
        output.print_url_candidates(step.data.get("url_candidates", []), target_console=self.console)
        if "content_results" in step.data:
            output.print_content_results(step.data["content_results"], target_console=self.console)

    def run_correlation(self, step, progress):
        step.data["correlation"] = correlate_recon_evidence(
            target=self.hostname,
            transport=self.transport,
            tls_result=self.data.get("tls"),
            dns_intelligence=self.data.get("dns_intelligence"),
            dns_resolutions=self.data.get("dns_resolutions", []),
            hostname_candidates=self.hostnames,
            service_probes=self.data.get("service_probes", []),
            redirect_chain=self.data.get("redirect_chain", []),
            http_intelligence=self.data.get("http_intelligence"),
            cve_intelligence=self.data.get("cve_intelligence"),
        )
        if not self._defer_output:
            self._render_correlation(step)

    def _render_correlation(self, step):
        output.print_correlation(step.data.get("correlation"), target_console=self.console)

    def run_wordlist(self, step, progress, *, path, extensions=(), depth=0, rate=None):
        entries, source = load_wordlist(path, limit=50_000)
        entries = expand_wordlist_entries(entries, extensions)
        candidates = build_wordlist_candidates(self.url, entries, source)
        step.data["configuration"] = dict(
            path=str(path) if path is not None else "embedded default list",
            extensions=extensions,
            depth=depth,
            rate=rate,
            limit=50_000,
            concurrency=40,
        )
        step.data["candidate_count"] = len(candidates)
        try:
            step.data["wordlist_results"] = discover_wordlist_paths(
                self.url,
                candidates,
                timeout=self.timeout,
                rate_limit=rate,
                depth_limit=depth,
                progress_callback=progress,
                verify=self.verify,
            )
        except PathDiscoveryInterrupted as exc:
            step.data["wordlist_results"] = exc.results
            raise
        if not self._defer_output:
            self._render_wordlist(step)

    def _render_wordlist(self, step):
        if "wordlist_results" in step.data:
            output.print_path_discovery_results(step.data["wordlist_results"], target_console=self.console)
