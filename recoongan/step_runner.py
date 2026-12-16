"""Thin per-step adapter over the existing scanners; no implicit module runs."""

from urllib.parse import urlsplit

from . import reporting as output
from .content_discovery import discover_content, ContentDiscoveryInterrupted
from .cve_recon import collect_cve_intelligence
from .correlation import correlate_recon_evidence
from .edge_waf_fingerprint import fingerprint_edge_waf
from .dns_recon import (build_target_hostname_candidate, collect_dns_intelligence,
                        merge_hostname_candidates, resolve_hostname_candidates)
from .headers import analyze_headers
from .http_recon import (analyze_cookie_security, collect_http_cookies,
                         collect_http_intelligence, collect_http_metadata, collect_redirect_chain)
from .network import fetch_target, parse_tls_endpoint
from .scoring import calculate_grade, calculate_score
from .tls_recon import probe_tls, collect_tls_hostname_candidates, TLSProbeError
from .web_resources import analyze_web_resources, collect_web_resources
from .wordlist_discovery import (load_wordlist, expand_wordlist_entries, build_wordlist_candidates,
                                 discover_wordlist_paths, PathDiscoveryInterrupted)


class StepRunner:
    def __init__(self, context, *, timeout=10.0, insecure=False):
        self.context = context
        self.timeout = timeout
        self.verify = not insecure
        self.response = None
        self.transport = None
        self.hostnames = []
        self.data = {}

    def initialize(self):
        self.response, self.transport = fetch_target(
            self.context.target, timeout=self.timeout, verify=self.verify)
        self.url = str(self.response.url)
        self.hostname = urlsplit(self.url).hostname
        candidate = build_target_hostname_candidate(self.hostname)
        self.hostnames = [candidate] if candidate else []
        findings = analyze_headers(self.response.headers, scheme=self.transport.scheme)
        score = calculate_score(findings)
        self.context.baseline.update(
            final_url=self.url, status_code=self.response.status_code,
            transport=self.transport, http=collect_http_metadata(self.response),
            findings=findings, score=score, grade=calculate_grade(score),
            edge_waf_fingerprint=fingerprint_edge_waf(response=self.response))
        output.print_target_info(self.context.target, self.response.status_code, self.url)
        output.print_transport_info(self.transport)
        output.print_report(findings, score, calculate_grade(score))

    def execute(self, step, progress=None, **options):
        """Commit each completed operation before the next interruptible call."""
        try:
            getattr(self, "run_" + step.key)(step, progress, **options)
        finally:
            self.data.update(step.data)

    def run_redirects(self, step, progress):
        step.data["redirect_chain"] = collect_redirect_chain(self.response)
        output.print_redirect_chain(step.data["redirect_chain"])

    def run_cookies(self, step, progress):
        step.data["cookies"] = collect_http_cookies(self.response)
        step.data["cookie_findings"] = analyze_cookie_security(step.data["cookies"])
        self.context.baseline["edge_waf_fingerprint"] = fingerprint_edge_waf(
            self.context, response=self.response, cookies=step.data["cookies"],
        )
        output.print_http_cookies(step.data["cookies"])
        output.print_cookie_findings(step.data["cookie_findings"])

    def run_http(self, step, progress):
        step.data["http_intelligence"] = collect_http_intelligence(self.response)
        edge_waf_info = fingerprint_edge_waf(
            self.context, response=self.response, cookies=self.data.get("cookies"),
        )
        step.data["edge_waf_fingerprint"] = edge_waf_info
        self.context.baseline["edge_waf_fingerprint"] = edge_waf_info
        output.print_http_intelligence(step.data["http_intelligence"])

    def run_cve(self, step, progress, *, offline=False, cache_path=None, timeout=5.0, use_nvd=False):
        intelligence = self.data.get("http_intelligence")
        if intelligence is None:
            step.status = "blocked"
            step.note = "Run HTTP Intelligence first so CVE mapping has observed version evidence."
            return
        step.data["cve_intelligence"] = collect_cve_intelligence(
            intelligence,
            offline=offline,
            cache_path=cache_path,
            timeout=timeout,
            use_nvd=use_nvd,
        )
        output.print_cve_intelligence(step.data["cve_intelligence"])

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
        output.print_tls_info(result, self.hostnames)

    def run_dns(self, step, progress):
        step.data["dns_resolutions"] = resolve_hostname_candidates(
            self.hostnames, timeout=self.timeout, max_candidates=50, progress_callback=progress)
        step.data["dns_intelligence"] = collect_dns_intelligence(
            self.hostname, timeout=self.timeout, progress_callback=progress)
        output.print_dns_resolutions(step.data["dns_resolutions"])
        output.print_dns_records(step.data["dns_intelligence"].records)

    def run_services(self, step, progress):
        from .service_recon import probe_resolved_host_services
        resolutions = self.data.get("dns_resolutions", [])
        if not any(item.resolved for item in resolutions):
            step.status = "blocked"
            step.note = "DNS has not run or returned no resolved hosts; no services were probed."
            return
        step.note = "Checks HTTP/80 and HTTPS/443 reachability, with certificate verification disabled by the existing service scanner."
        step.data["service_probes"] = probe_resolved_host_services(
            resolutions, timeout=self.timeout, max_hosts=25, progress_callback=progress)
        output.print_service_probes(step.data["service_probes"])

    def run_resources(self, step, progress):
        step.data["web_resources"] = collect_web_resources(
            self.url, timeout=self.timeout, verify=self.verify)
        step.data["web_analysis"] = analyze_web_resources(
            self.url, step.data["web_resources"], self.data.get("redirect_chain", []))
        output.print_web_resources(step.data["web_resources"])
        output.print_sitemap_info(step.data["web_analysis"].sitemap)
        output.print_security_txt_info(step.data["web_analysis"].security_txt)

    def run_content(self, step, progress):
        # Derive candidates only from evidence already collected. In particular,
        # skipping resources must not secretly fetch robots.txt or sitemap.xml.
        analysis = analyze_web_resources(
            self.url, self.data.get("web_resources", []), self.data.get("redirect_chain", []))
        step.data["url_candidates"] = analysis.candidates
        output.print_url_candidates(analysis.candidates)
        if not analysis.candidates:
            step.status = "blocked"
            step.note = "No collected URL candidates. Run Redirect Chain or Well-known Files first."
            return
        try:
            step.data["content_results"] = discover_content(
                self.url, analysis.candidates, timeout=self.timeout, max_candidates=50,
                progress_callback=progress, verify=self.verify)
        except ContentDiscoveryInterrupted as exc:
            step.data["content_results"] = exc.results
            raise
        output.print_content_results(step.data["content_results"])

    def run_correlation(self, step, progress):
        step.data["correlation"] = correlate_recon_evidence(
            target=self.hostname, transport=self.transport, tls_result=self.data.get("tls"),
            dns_intelligence=self.data.get("dns_intelligence"),
            dns_resolutions=self.data.get("dns_resolutions", []), hostname_candidates=self.hostnames,
            service_probes=self.data.get("service_probes", []),
            redirect_chain=self.data.get("redirect_chain", []),
            http_intelligence=self.data.get("http_intelligence"),
            cve_intelligence=self.data.get("cve_intelligence"))
        output.print_correlation(step.data["correlation"])

    def run_wordlist(self, step, progress, *, path, extensions=(), depth=0, rate=None):
        entries, source = load_wordlist(path, limit=50_000)
        entries = expand_wordlist_entries(entries, extensions)
        candidates = build_wordlist_candidates(self.url, entries, source)
        step.data["configuration"] = dict(path=str(path) if path is not None else "embedded default list", extensions=extensions, depth=depth,
                                           rate=rate, limit=50_000, concurrency=40)
        step.data["candidate_count"] = len(candidates)
        try:
            step.data["wordlist_results"] = discover_wordlist_paths(
                self.url, candidates, timeout=self.timeout, rate_limit=rate,
                depth_limit=depth, progress_callback=progress, verify=self.verify)
        except PathDiscoveryInterrupted as exc:
            step.data["wordlist_results"] = exc.results
            raise
        output.print_path_discovery_results(step.data["wordlist_results"])
