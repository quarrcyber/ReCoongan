# ReCoongan

**ReCoongan** is an evidence-driven HTTP security reconnaissance and reporting CLI for pentesters, security engineers, and defensive analysts.

With a single command — **`recoongan start <target>`** — ReCoongan executes an end-to-end, non-destructive reconnaissance pipeline across HTTP headers, cookies, redirects, Edge/CDN/WAF layers, web technologies, passive CVE advisories, SSL/TLS certificates, DNS infrastructure, host services, public resources, and controlled path discovery, then exports a **ready-to-deliver PDF/HTML or JSON report**.

> ReCoongan **never exploits targets**. Every finding is backed by observable protocol evidence, confidence levels, and explicit scope boundaries.

---

## At a Glance

| Item | Details |
| :--- | :--- |
| **Version** | `0.2.1` |
| **Primary Workflow** | `recoongan start <target>` (automated end-to-end recon & report export) |
| **Granular CLI** | `recoongan <target> [flags]` (modular checks & CI/CD policy gating) |
| **Offline Review** | `recoongan start --edge-config <cloudfront.json>` (zero-network config audit) |
| **Report Formats** | Styled A4 **PDF** (+ self-contained **HTML** fallback) and structured **JSON** |
| **Package Footprint** | `~0.65 MB` uncompressed (`<200 KB` zipped), zero external scanner binaries |
| **Python** | Python `3.10+` (`httpx`, `rich`, `cryptography`, `dnspython`, `jinja2`) |

---

## Evaluation Overview: Verified Metrics, Accuracy Profile & Enterprise Value

### Verified Local Test & Engineering Metrics

*(All figures below are measured directly from the codebase and local Windows/Python 3.14 integration test bench — no synthetic field percentages.)*

| Metric | Measured Result | Verification Basis |
| :--- | :--- | :--- |
| **Local Test Suite** | **`193` passed · `0` failed** | `46.6s` local `pytest` run (`12` Linux-PTY/host-specific tests skipped on Windows) covering live loopback HTTP/1.1, self-signed/expired TLS sockets, DNS, CVE, Edge/WAF, and PDF/HTML export |
| **Baseline Request Reuse** | **`1` HTTP fetch -> `6` passive checks** | Initial response is reused across HTTP Metadata, Header Grading (`6` rules), Redirect Chain, Cookie Audit, HTTP Intel, and Edge/WAF Fingerprinting (`0` extra target requests) |
| **Header, Cookie & TLS Checks** | **Rule-based (RFC / X.509)** | Evaluates exact wire evidence: RFC 6797 §8.1 HSTS-over-HTTP invalidation, `__Host-`/`__Secure-` cookie invariants, SAN single-label wildcard matching, and separate `CERT_REQUIRED` trust validation |
| **Edge / CDN / WAF Fingerprinting** | **`9` signatures · `0–100%` confidence** | Weighted multi-signal model (`+45` dedicated header, `+35` header token, `+35` cookie prefix, `+30` body marker -> `High >=70%`, `Medium 40–69%`, `Low <40%`) with raw evidence attached |
| **Path Discovery Noise Control** | **Baseline Soft-404 filtering** | Calibrates against baseline responses and body similarity to suppress wildcard `200 OK` trap pages across `36,036` built-in `wordlist.txt` paths (`40` async workers default, `50,000` entry cap) |
| **Package Footprint** | **`661 KB` (`~0.65 MB`, `42` files)** | Pure Python source, Jinja2/CSS report templates, and built-in wordlists (`<200 KB` zipped) with zero external scanner binaries |

### Accuracy Boundaries (What ReCoongan Claims — and Does Not Claim)

* **Passive Edge/WAF Detection**: Achieves `High` confidence when providers emit standard headers/cookies (e.g., `CF-Ray`, `X-Amz-Cf-Id`, `incap_ses_*`), and intentionally downgrades single generic banners (e.g., `Server: nginx` alone = `35% Low`) because banners can be customized. Silent/transparent WAFs that strip all identifying headers cannot be confirmed passively without active payload probing (which ReCoongan intentionally avoids).
* **Passive CVE Mapping**: Queries OSV (and optional NVD 2.0) strictly from observed version banners and marks every match `potential` (`medium` or `low` confidence), because Linux distributions frequently backport security fixes without incrementing banner versions.
* **Security Header Grade (`A`–`F`)**: Evaluates browser security header posture only; it is reported alongside—never conflated with—TLS trust, application logic, or overall system security.

### How ReCoongan Helps Enterprises

* **External Attack Surface Visibility**: Inventories public web assets, certificate-derived subdomains (SANs), plaintext HTTP exposures, public files (`/admin`, `robots.txt`, `security.txt`), and expiring or untrusted TLS certificates before attackers do.
* **Production-Safe Posture & CI/CD Release Gating**: Sends zero exploit payloads and enforces configurable rate/timeout limits, while `--minimum-grade {A..F}` provides automated security-header gating in **CI/CD & DevSecOps pipelines**.
* **Cloud & Edge Perimeter Verification**: Passively checks whether live endpoints traverse expected **CDN / WAF** layers and audits exported AWS CloudFront configs **100% offline** (`--edge-config`) without exposing cloud credentials or internal ARNs.
* **Standardized Audit Deliverables**: Replaces manual note-taking with a consistent **8-section A4 PDF/HTML report** for management/compliance review and structured **JSON** for SIEM/SOAR pipelines.

---

## Highlight: One-Command Automated Reconnaissance (`recoongan start`)

`recoongan start` is designed for **streamlined, repeatable reconnaissance**. Run `recoongan start` (or `recoongan start --auto`) and choose a single URL/domain/IP or a `targets.txt` file right after launch — or pass a target inline for unattended scripting:

```powershell
# Windows (PowerShell or CMD) — prompts for target or targets file after start
.\recoongan.cmd start
.\recoongan.cmd start --auto
.\recoongan.cmd start --format json

# Optional inline target or targets file
.\recoongan.cmd start https://example.com
.\recoongan.cmd start --targets-file targets.txt --format json
```

```bash
# Linux / macOS
recoongan start
recoongan start --auto --format json
recoongan start https://example.com
```

### Automated Pipeline Architecture

When you run `recoongan start <target>`, ReCoongan executes two coordinated phases while reusing baseline responses to avoid redundant traffic:

1. **Baseline Transport & Security Header Audit**
   * Connects once (with smart HTTPS-to-HTTP fallback for bare hosts) and grades browser security headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`) from **A to F**.
2. **Phase 1 — Multi-Angle Passive & Low-Noise Reconnaissance**
   * **HTTP Redirect Chain**: Records every hop, status code, and plaintext HTTP exposure.
   * **Cookie Security Analysis**: Evaluates `Secure`, `HttpOnly`, `SameSite`, `__Secure-`, and `__Host-` invariants on session/auth cookies.
   * **HTTP Intelligence**: Extracts server banners, framework markers, API surfaces (JSON/GraphQL/CORS/rate-limit headers), auth indicators, and leaked version metadata.
   * **Passive Edge / CDN / WAF Fingerprinting**: Immediately analyzes collected headers, cookies, status codes, and body markers—**sending zero extra requests**—to identify protective edge layers with confidence scores (`High` / `Medium` / `Low`) and raw evidence.
   * **Passive CVE Intelligence**: Maps observed technology versions against **OSV** (with local SQLite caching and `--cve-offline` support) plus optional **NVD 2.0** enrichment (`--cve-nvd`).
   * **SSL/TLS & X.509 Inspection**: Probes TLS protocol versions, cipher suites, ALPN, certificate validity, SAN hostnames, and independent trust verification (even when `--insecure` is used for HTTP fetching).
   * **DNS Resolution & Infrastructure Intelligence**: Resolves target and certificate-derived hostnames (up to 50) and enumerates `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SPF`, and `DMARC` records.
   * **HTTP/HTTPS Service Reachability**: Checks `HTTP/80` and `HTTPS/443` responsiveness across resolved hosts (up to 25).
   * **Well-Known Files & Passive Content Discovery**: Fetches `robots.txt`, `sitemap.xml`, and `security.txt`, extracts same-host URL candidates, and probes up to 50 passive candidates.
   * **Cross-Module Evidence Correlation**: Connects findings across transport, TLS SANs, DNS CNAME/IPs, redirects, technologies, and potential CVEs.
3. **Phase 2 — Controlled Active Path Discovery**
   * Automatically selects `wordlist-congan/wordlist.txt` (or a custom `--wordlist`), filters soft-404 responses, and supports extension expansion (`-x`), recursion (`--depth`), and rate limiting (`--rate`).
4. **Resilient Report Generation**
   * Exports a structured bilingual/Vietnamese 8-section **HTML + A4 PDF report** (or **JSON** via `--format json`).
   * Pressing **`Ctrl+C`** mid-scan safely preserves all completed step evidence and exports a partial report instead of losing progress.

---

## Key Capabilities & New Features

### 1. Edge / CDN / WAF Identification (Live Passive & Offline Config Audit)

ReCoongan supports both **live passive fingerprinting** and **offline cloud configuration review**:

* **Live Passive Fingerprinting** (`recoongan/edge_waf_fingerprint.py`):
  * Detects **Cloudflare**, **Akamai**, **AWS CloudFront / AWS WAF**, **Fastly**, **Imperva / Incapsula**, **Sucuri**, **F5 BIG-IP ASM / Advanced WAF**, **Vercel Edge Network**, and **Nginx / Envoy / Kong** reverse-proxy edges.
  * Combines multi-signal scoring across response headers, redirect headers, cookie prefixes, and challenge body markers into a `0–100%` confidence score (`High`, `Medium`, `Low`) with verifiable evidence lines.
  * Runs automatically inside `recoongan start`, or standalone via `--detect-edge` / `--waf-intel`:
    ```powershell
    .\recoongan.cmd https://example.com --detect-edge --save-report ".\reports\edge.json"
    ```
  * Renders a dedicated **Edge / CDN / WAF Identification** table (`.edge-waf-section`) in HTML/PDF reports and under `"edge_waf_fingerprint"` in JSON exports.

* **Offline AWS CloudFront & WAF Configuration Review** (`--edge-config`):
  * Audits a local AWS CloudFront `GetDistribution` / `GetDistributionConfig` JSON export (up to 2 MiB) completely offline—no target requests and no AWS API calls:
    ```powershell
    .\recoongan.cmd start --edge-config examples\cloudfront.json
    .\recoongan.cmd start --edge-config examples\cloudfront.json --format json
    ```
  * Summarizes distribution state, `WebACLId` declaration status (`declared`, `empty`, `unknown`), cache behaviors, CloudFront Functions, and Lambda@Edge associations while redacting account IDs, ARNs, and origin addresses.

---

### 2. Passive CVE Intelligence (OSV + Local Cache + NVD 2.0)

Maps versioned technology banners (e.g., `Server`, `X-Powered-By`, framework headers) to potential advisories without sending any exploit or intrusive probe traffic to the target:

```powershell
# Included automatically in `recoongan start`, or run via modular CLI:
.\recoongan.cmd https://example.com --cve
.\recoongan.cmd https://example.com --cve-offline --cve-cache ".\reports\osv.sqlite3"
.\recoongan.cmd https://example.com --cve --cve-nvd
```

* **Local SQLite Cache**: OSV responses are cached in `~/.cache/recoongan/cve.sqlite3` by default. `--cve-offline` queries only the local cache and never contacts external advisory APIs.
* **Optional NVD 2.0 Enrichment**: `--cve-nvd` enriches results via the NVD 2.0 API (honors `NVD_API_KEY` if set in the environment).
* **Honest Confidence Labelling**: Every match is marked `potential` with its evidence source so analysts can verify backported distribution patches manually.

---

### 3. Styled PDF, Self-Contained HTML & Structured JSON Reports

* **HTML-First Persistence**: In `--format pdf` mode (the default for `recoongan start`), ReCoongan writes a self-contained, CSP-locked `.html` report **before** invoking headless Chromium to print the A4 `.pdf`.
* **Zero Data Loss Without Chromium**: If Playwright/Chromium is not installed, your full visual report and normalized `<script id="scan-context" type="application/json">` payload remain intact in the `.html` file ready to view or print from any browser.
* **Safe Rendering**: All target evidence is HTML-escaped, JavaScript execution is disabled during PDF printing, and all outbound network requests from the renderer are aborted.
* **Never Overwrites**: Report filenames include timestamps (and report ID suffixes on collision), with automatic temporary-folder recovery if an output path is unwritable.

---

### 4. Accurate Transport & TLS Semantics (HTTP-Only & Self-Signed Labs)

* Bare targets (`example.com` or `127.0.0.1:8080`) try `HTTPS` first and fall back to `HTTP` only on connection failure/timeout—never on TLS certificate verification errors.
* Explicit `https://` targets never silently downgrade to plaintext HTTP.
* `--insecure` disables certificate verification for HTTP fetching and path discovery so you can inspect self-signed or expired lab targets, **while the TLS inspection module still independently validates trust** and reports certificate findings.
* HSTS headers served over plaintext HTTP are recorded as `IGNORED` with `0` score credit per [RFC 6797 §8.1](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1).

---

## Installation

### Windows (PowerShell or CMD — Recommended)

Requires **Python 3.10+**. No `PATH` edits, virtual-environment activation, PowerShell execution-policy changes, or Administrator privileges are required:

```powershell
.\install-windows.cmd
.\recoongan.cmd --help
```

*(Optional)* Enable direct `.pdf` generation for `recoongan start`:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[pdf]"
.\.venv\Scripts\python.exe -m playwright install chromium
```

### Linux / macOS

```bash
git clone https://github.com/quarrcyber/ReCoongan.git
cd ReCoongan
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .

# Optional: direct PDF rendering
python -m pip install -e ".[pdf]"
python -m playwright install chromium
```

---

## CLI Usage Guide

### 1. Automated Workflow (`recoongan start`)

```powershell
# Launch and enter a single target or targets.txt file interactively -> HTML + PDF report in .\reports\
.\recoongan.cmd start
.\recoongan.cmd start --auto
.\recoongan.cmd start --format json

# Optional: pass target or targets file inline directly
.\recoongan.cmd start https://example.com
.\recoongan.cmd start --targets-file targets.txt --format pdf

# Self-signed lab target with custom wordlist, extensions, recursion, and rate limit
.\recoongan.cmd start https://localhost:8443 --insecure --wordlist ".\wordlist-congan\wps-list.txt" -x php,json --depth 1 --rate 10

# Enrich passive CVE lookup with NVD 2.0 or run strictly from local OSV cache
.\recoongan.cmd start https://example.com --cve-nvd
.\recoongan.cmd start https://example.com --cve-offline

# Offline AWS CloudFront / WAF configuration review
.\recoongan.cmd start --edge-config examples\cloudfront.json
```

### 2. Modular / Granular CLI (`recoongan <target> [flags]`)

Use the direct flag interface when you only want specific modules or CI/CD security-header gating:

```powershell
# Baseline HTTP info + security header grade only
.\recoongan.cmd https://example.com

# Targeted HTTP intelligence + Edge/CDN/WAF fingerprinting + Cookie & Redirect audit
.\recoongan.cmd https://example.com --http-intel --detect-edge --check-cookies --show-redirects

# Infrastructure & TLS inspection
.\recoongan.cmd https://example.com --check-tls --dns --dns-records --check-services --correlate

# All safe passive/lightweight modules + passive CVE mapping + JSON export
.\recoongan.cmd https://example.com --all --cve --save-report ".\reports\full-scan.json"

# Active directory/file discovery with extension expansion & CI/CD minimum grade check
.\recoongan.cmd https://example.com --discover-paths ".\wordlist-congan\wordlist.txt" --wordlist-limit 500 -x php,html,txt --rate 20 --minimum-grade B
```

### Common CLI Flags Reference

| Flag | Description |
| :--- | :--- |
| `start <target>` | Run the automated end-to-end reconnaissance & report workflow |
| `--targets-file FILE` | Scan up to 100 targets from a UTF-8 file in a single `start` session |
| `--format {pdf,json}` | Report output format for `recoongan start` (default: `pdf`) |
| `--edge-config FILE` | Offline AWS CloudFront & WAF JSON configuration review (`start` mode) |
| `--detect-edge`, `--waf-intel` | Passively fingerprint CDN, Edge, and WAF providers from HTTP evidence |
| `--http-intel` | Inspect technology banners, frameworks, API indicators, and auth surface |
| `--check-cookies` | Audit `Set-Cookie` security flags (`Secure`, `HttpOnly`, `SameSite`, prefixes) |
| `--show-redirects` | Display the full HTTP redirect hop chain |
| `--check-tls` | Inspect TLS versions, cipher, certificate trust, expiry, and SAN hostnames |
| `--dns [N]`, `--dns-records` | Resolve discovered hostnames (default `50`) and query `A/AAAA/CNAME/MX/NS/TXT` |
| `--check-services [N]` | Probe `HTTP/80` and `HTTPS/443` reachability on resolved hosts (default `25`) |
| `--known-files` | Probe `robots.txt`, `sitemap.xml`, and `security.txt` |
| `--discover-content [N]` | Probe passive same-host URL candidates discovered from public files |
| `--discover-paths FILE` | Run active path discovery using a wordlist (`-x EXTS`, `--depth 0..3`, `--rate RPS`) |
| `--cve`, `--cve-offline`, `--cve-nvd` | Passive CVE mapping via OSV, local SQLite cache, and optional NVD 2.0 |
| `--correlate` | Cross-link evidence across HTTP, TLS, DNS, services, redirects, and CVEs |
| `--all` | Enable all safe reconnaissance modules (excluding active wordlist scan) |
| `--insecure` | Skip certificate verification for HTTP fetches while keeping TLS trust audit |
| `--save-report FILE`, `--json FILE` | Write full structured JSON output in modular CLI mode |
| `--minimum-grade {A..F}` | Exit with code `1` if the HTTP security header grade is below threshold |

---

## Project Layout

```text
ReCoongan/
├── recoongan/
│   ├── app.py                   # Entry point & modular CLI scan engine
│   ├── start_workflow.py        # Automated `recoongan start` pipeline & report exporter
│   ├── step_runner.py           # Per-step execution adapter & shared HTTP session state
│   ├── scan_context.py          # Serializable session & target evidence models
│   ├── edge_waf_fingerprint.py  # Passive Edge / CDN / WAF signature & confidence engine
│   ├── edge_config.py           # Offline AWS CloudFront / WAF configuration analyzer
│   ├── cve_recon.py             # Passive OSV + SQLite cache + NVD 2.0 CVE mapper
│   ├── http_recon.py            # HTTP metadata, cookies, redirects & tech fingerprinting
│   ├── headers.py / scoring.py  # Security header rules & A–F grading
│   ├── tls_recon.py             # X.509 certificate, SAN & TLS protocol inspector
│   ├── dns_recon.py             # Host resolution, DNS records & SPF/DMARC checks
│   ├── service_recon.py         # HTTP/80 & HTTPS/443 service reachability prober
│   ├── web_resources.py         # robots.txt, sitemap.xml & security.txt analyzer
│   ├── content_discovery.py     # Passive same-host URL candidate prober
│   ├── wordlist_discovery.py    # Async rate-limited active path discovery & soft-404 filter
│   ├── correlation.py           # Cross-module evidence correlation engine
│   ├── pdf_report.py            # Jinja2 HTML renderer & headless Chromium PDF exporter
│   ├── reporting.py             # Rich terminal tables & JSON serializer
│   └── templates/
│       ├── report_default.html  # Structured 8-section HTML/PDF report template
│       └── report.css           # Print-optimized A4 stylesheet (incl. .edge-waf-section)
├── wordlist-congan/             # Built-in wordlists (wordlist.txt, wps-list.txt, juice-paths.txt)
├── examples/cloudfront.json     # Synthetic AWS CloudFront config for offline review
├── scripts/install_windows.py   # Zero-config Windows .venv installer
├── install-windows.cmd          # Windows one-step setup launcher
├── recoongan.cmd                # Windows UTF-8 CLI launcher
└── pyproject.toml               # Package metadata & dependencies
```

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan (and requested report export) completed successfully |
| `1` | Target header grade fell below `--minimum-grade` |
| `2` | Invalid CLI arguments, unreadable input file, or report/PDF export error (HTML fallback preserved) |
| `3` | Target connection error or one or more scan modules failed |
| `130` | Scan cancelled by user (`Ctrl+C`, partial report saved in `start` mode) |

---

## Roadmap

* **Scope & Request Budget Engine**: Per-session request caps, strict domain/CIDR scope guards, and adaptive rate backoff when WAF throttling is detected.
* **Extensible Signature & Rule Packs**: External YAML/JSON signature packs for custom WAF/CDN providers, internal corporate headers, and framework fingerprints.
* **Actionable Remediation Playbooks**: Context-aware hardening snippets (Nginx, Cloudflare, CloudFront, Express, ASP.NET) attached directly to report findings.

---

## Disclaimer & Ethical Use

> [!CAUTION]
> **Authorized Testing Only.** Scanning networks, domains, or web applications without prior, explicit written permission from the asset owner may violate applicable computer misuse and cybersecurity laws.

1. **Authorized Scope Only**: ReCoongan is developed strictly for **authorized security assessments, defensive posture reviews, academic research, and security education**. You must only run this tool against systems you own or have explicit written authorization to test.
2. **Active Network Traffic Notice**: While ReCoongan never sends exploit payloads, certain modules — specifically **Phase 2 of `recoongan start`**, `--discover-paths`, `--discover-content`, and `--check-services` — generate active HTTP/HTTPS probe traffic that can appear in access logs, consume bandwidth, trigger IDS/IPS alerts, or cause WAF rate-limiting/IP blocks on target infrastructure. Configure `--rate`, `--concurrency`, and `--wordlist-limit` appropriately for your engagement rules.
3. **No Guarantee of Complete Security**: Reconnaissance results reflect observable external signals at scan time only. A high header grade (`A`), zero passive CVE candidates, or a detected WAF/CDN layer **does not guarantee** that an application is free of vulnerabilities or properly configured internally. All findings require manual analyst verification.
4. **Limitation of Liability ("AS IS")**: This software is provided **"AS IS"**, without warranty of any kind, express or implied. The authors and contributors assume **no liability or responsibility** for any misuse, service disruption, data loss, legal consequences, or damages direct or indirect arising from the use of this tool. The end user bears full legal and operational responsibility for their actions.
