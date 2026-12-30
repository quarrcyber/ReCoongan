# ReCoongan

**ReCoongan** is an evidence-driven HTTP security reconnaissance and reporting CLI for pentesters, security engineers, and defensive analysts.

One command — **`recoongan start`** — runs an end-to-end, non-exploitative reconnaissance pipeline covering HTTP security headers, redirects, cookies, technology and version disclosure, Edge/CDN/WAF layers, passive CVE mapping, TLS certificates, DNS and subdomains, registration (RDAP) data, web service reachability, public files, HTML attack surface, cloud storage exposure, and controlled path discovery. It then exports a **PDF/HTML or JSON report**.

> ReCoongan **does not exploit targets**. Findings are backed by observable evidence with explicit confidence levels, and are labelled as *potential* where they cannot be verified passively.

---

## At a Glance

| Item | Details |
| :--- | :--- |
| **Version** | `0.3.5` |
| **Entry point** | `recoongan start` — prompts for a target (or targets file), runs every module, then offers report export |
| **Offline review** | `recoongan start --edge-config <cloudfront.json>` — local AWS CloudFront / WAF config audit, no network traffic |
| **Report formats** | A4 **PDF** (with self-contained **HTML** fallback) and structured **JSON** |
| **Footprint** | 49 tracked files, `~0.87 MB` uncompressed (source, templates and bundled wordlists); no external scanner binaries |
| **Runtime** | Python `3.10+` — `httpx`, `rich`, `cryptography`, `dnspython`, `jinja2`, `questionary` (`playwright` optional, for PDF) |

---

## Automated Workflow (`recoongan start`)

```powershell
# Windows (PowerShell or CMD)
.\recoongan.cmd start            # prompts: single target or targets file
.\recoongan.cmd start --auto     # identical behaviour (compatibility alias)
.\recoongan.cmd start --format json
```

```bash
# Linux / macOS
recoongan start
recoongan start --format json
```

After launch you choose either a single URL / domain / IP or a `targets.txt` file (UTF-8, up to 100 unique targets, `#` comments allowed). A target can also be passed inline for scripting (`recoongan start https://example.com`).

When the scan finishes, ReCoongan asks **"Do you want to export a report?"** and, if yes, lets you pick **PDF** or **JSON**. Passing `--format pdf|json` skips the question. `Ctrl+C` during a scan preserves completed evidence and offers a partial report.

### Pipeline

Modules run in a fixed order and reuse the baseline HTTP response wherever possible.

**Phase 01 — Reconnaissance**

| # | Module | What it does |
| :-: | :--- | :--- |
| 01 | HTTP Security Headers | Grades `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` from A to F |
| 02 | HTTP Redirect Chain | Every hop, status code and plaintext-HTTP exposure |
| 03 | Cookie Security Analysis | `Secure`, `HttpOnly`, `SameSite`, `__Host-` / `__Secure-` rules |
| 04 | HTTP Intelligence | Server / framework / API / auth indicators, version disclosure, Edge/CDN/WAF fingerprint, HTML forms, parameterised URLs, exposed e-mails, referenced cloud buckets |
| 05 | Passive CVE Intelligence | Maps observed versions to *potential* CVEs (see below) |
| 06 | TLS & Certificate Inspection | Protocols, cipher, SANs, validity, hostname match and **independent** trust validation |
| 07 | DNS & Infrastructure Discovery | Subdomain enumeration, host resolution, DNS records, SPF/DMARC, RDAP registrar and network owner |
| 08 | HTTP/HTTPS Service Check | Reachability of `HTTP/80` and `HTTPS/443` on resolved hosts (up to 25) — not a general port scan |
| 09 | Well-known Files & Metadata | `robots.txt`, `sitemap.xml`, `security.txt` |
| 10 | Passive Content Discovery | Probes up to 50 same-host URL candidates collected from earlier modules |
| 11 | Evidence Correlation | Links evidence across modules (TLS SANs, DNS, redirects, technologies, CVEs) |

**Phase 02 — Active Discovery**

| # | Module | What it does |
| :-: | :--- | :--- |
| 12 | Active Path Discovery | Wordlist scan with soft-404 filtering; supports `-x`, `--depth`, `--rate` |

A **Session Summary** closes every run: module outcomes, hostnames / IPs / services / paths found, finding counts, a severity distribution chart, execution time and report status.

---

## Capabilities

### Edge / CDN / WAF identification

Passive, weighted fingerprinting with `10` signatures: Cloudflare, Akamai, AWS CloudFront / WAF, Fastly, Imperva / Incapsula, Sucuri, F5 BIG-IP, Azure Front Door, Vercel, and Nginx / Envoy / Kong proxy edges.

* Signals: dedicated headers (`+45`), header tokens (`+35`), cookie prefixes (`+35`), challenge-page body markers (`+30`) and **DNS `CNAME` markers (`+40`)**, capped at `100`.
* Bands: `High ≥ 70`, `Medium 40–69`, `Low < 40`, with every matching evidence line attached.
* A lone generic banner such as `Server: nginx` scores `35` (Low) because banners can be customised. WAFs that hide every identifying signal cannot be confirmed passively.
* The same analysis is available offline for **AWS CloudFront**: `--edge-config` reads a `GetDistribution` / `GetDistributionConfig` JSON export (≤ 2 MiB), reports `WebACLId` state (`declared` / `empty` / `unknown`), cache behaviours and function associations, and never retains account IDs, ARNs or origin addresses.

### Passive CVE intelligence with false-positive controls

Version evidence comes from `Server`, `X-Powered-By`, framework indicators, and — from the page already fetched — `jQuery` / `Bootstrap` / `Lodash` / `Angular` / `Vue` asset names and `WordPress` / `Drupal` / `Joomla` generator tags.

Matches come from three sources:

1. A **curated offline database** — `24` advisories across `10` products (Apache httpd, nginx, OpenSSL, PHP, Tomcat, IIS, jQuery, Bootstrap, WordPress, lighttpd) using **branch-aware version ranges**, so patched point releases (for example PHP `8.1.29`) are not flagged.
2. **OSV** ecosystem lookups, cached in `~/.cache/recoongan/cve.sqlite3`; `--cve-offline` uses only that cache.
3. Optional **NVD 2.0** (`--cve-nvd`, honours `NVD_API_KEY`). Results are kept only if the structured CPE data confirms the product **and** the observed version is in an affected range; unrelated or already-fixed CVEs are dropped.

False-positive reduction:

* **OS gating** — Windows-only advisories are skipped on Unix banners and vice-versa.
* **Distro backport awareness** — when a banner names a distribution (Ubuntu, Debian, RHEL…), confidence is lowered to `Low` with a note, because distributions patch without changing the version string.
* Noise tokens (`HTTP/1.1`, `Mozilla/5.0`, …) are never queried; results are sorted by CVSS.

Every match is labelled **potential**. A CVE candidate is not a confirmed vulnerability and needs manual verification.

### DNS, subdomains and registration data

* **Subdomain enumeration** combines a bundled `20,000`-label wordlist, passive **Certificate Transparency** names from `crt.sh`, and certificate SANs. Resolution is asynchronous, and **wildcard DNS is detected and filtered** so catch-all records are not reported as real hosts.
* **RDAP** (pure Python, no `whois` binary) fills in the registrar, expiry date, network owner and CIDR in the report.
* `CNAME` chains feed back into Edge/WAF fingerprinting without extra requests.

### HTML attack surface and cloud storage

From the HTML already fetched, ReCoongan extracts forms (flagging password forms that submit over plaintext HTTP, and POST forms with no CSRF hint), query-parameter URLs and public e-mail addresses. Referenced **AWS S3**, **Azure Blob** and **Google Cloud Storage** buckets receive a single read-only `GET`; a public listing and any sensitive-looking object names are reported.

### Reports

* **HTML first** — the `.html` report is written *before* Chromium runs, so a missing Playwright or browser failure never loses data. The normalised evidence is embedded in the file.
* **Safe rendering** — evidence is HTML-escaped, JavaScript is disabled while printing, and network requests from the renderer are blocked.
* Existing reports are never overwritten, and an unwritable destination falls back to a temporary directory.
* Report text is Vietnamese; the terminal interface is English.

### Terminal interface

A compact "reconnaissance terminal" layout built on `rich`:

* Numbered module headings, `PHASE` separators, and consistent execution icons: `✓ Completed`, `● Running`, `! Warning`, `× Failed`, `– Skipped`.
* Severity, confidence, execution status and HTTP status each use distinct colours, so *High confidence* is never confused with *High severity*.
* Transient progress bars (count, percentage, rate, elapsed time, ETA) that clear before results print.
* Remote strings are stripped of control / ANSI sequences and escaped before rendering. Layout adapts to the terminal width.

### Transport and TLS semantics

* A bare target tries HTTPS first and falls back to HTTP only on a connection failure or connect timeout — never on a certificate error. An explicit `https://` URL never downgrades.
* `--insecure` skips certificate verification for HTTP fetching and discovery, **while the TLS module still validates trust independently** and reports problems.
* `Strict-Transport-Security` received over plaintext HTTP is recorded as `IGNORED` and earns no credit ([RFC 6797 §8.1](https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1)).

---

## Accuracy and limitations

* The A–F grade reflects **HTTP security headers only**. It is not a verdict on TLS, application logic or overall security.
* Missing headers are missing controls, not confirmed exploitable vulnerabilities. A completed module does not mean the target is secure.
* Passive CVE mapping depends on banner accuracy. Hidden, spoofed or backported versions can cause misses or false positives.
* Service checks cover only `HTTP/80` and `HTTPS/443`.
* **Test suite:** an automated test suite is not included in this repository snapshot, so no pass-rate is claimed here.

---

## Third-party services contacted

Besides the target, a scan may send the target's domain or discovered versions to public services:

| Service | Used for | Disable |
| :--- | :--- | :--- |
| `crt.sh` | Certificate Transparency subdomains | — (skipped for IP / localhost targets) |
| `rdap.org` | Registrar and network ownership | — (skipped for private IPs) |
| `api.osv.dev` | OSV advisories | `--cve-offline` |
| `services.nvd.nist.gov` | Optional NVD enrichment | omit `--cve-nvd` |
| Public cloud buckets | Listing check for buckets referenced in the page | — |

Failures in these lookups are recorded and never abort the scan.

---

## Installation

### Windows (PowerShell or CMD)

Requires **Python 3.10+**. No `PATH` changes, environment activation, execution-policy changes or administrator rights.

```powershell
.\install-windows.cmd
.\recoongan.cmd --help
```

Optional — direct PDF generation:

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

# Optional: direct PDF generation
python -m pip install -e ".[pdf]"
python -m playwright install chromium
```

---

## Options

All modules run as part of `recoongan start`; the standalone per-flag mode has been removed.

| Option | Description |
| :--- | :--- |
| `--auto` | Compatibility alias — automation is the default |
| `--targets-file [FILE]` | Scan targets from a UTF-8 file (prompts for the path if omitted) |
| `--format {pdf,json}` | Export directly in this format and skip the export prompt |
| `--edge-config FILE` | Offline CloudFront / WAF configuration review (use on its own) |
| `--insecure` | Skip certificate verification for HTTP fetching; TLS trust is still checked independently |
| `--timeout SECONDS` | Per-request timeout (default `10`) |
| `--wordlist FILE` | Wordlist for Phase 02 (default `wordlist-congan/wordlist.txt`) |
| `-x`, `--extensions EXTS` | Expand wordlist entries, for example `php,html,json` |
| `--depth {0..3}` | Recursive discovery depth (default `0`) |
| `--rate RPS` | Maximum request rate for Phase 02 |
| `--cve-offline` | Use only the local OSV cache |
| `--cve-nvd` | Add NVD 2.0 enrichment |
| `--cve-cache FILE` | Custom OSV cache path |
| `--cve-timeout SECONDS` | Timeout per advisory lookup (default `5`) |

Examples:

```powershell
.\recoongan.cmd start --insecure --wordlist ".\wordlist-congan\wps-list.txt" -x php,json --depth 1 --rate 10
.\recoongan.cmd start --cve-nvd --format json
.\recoongan.cmd start --edge-config examples\cloudfront.json
```

### Exit codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan (and any requested export) completed |
| `2` | Invalid arguments or input, or report / PDF export failure (the HTML report is preserved) |
| `3` | Target connection failure, or at least one module failed |
| `130` | Cancelled by the user (partial report offered) |

---

## Project layout

```text
ReCoongan/
├── recoongan/
│   ├── app.py, cli.py, menu.py         # entry point, argument handling
│   ├── start_workflow.py               # recoongan start pipeline, summary and export
│   ├── step_runner.py                  # per-module execution and shared HTTP state
│   ├── ui.py                           # rich theme, indicators, tables, progress
│   ├── reporting.py                    # terminal renderers and JSON serialisation
│   ├── branding.py                     # startup header
│   ├── scan_context.py, models.py      # session and evidence models
│   ├── headers.py, scoring.py          # security-header rules and A–F grade
│   ├── http_recon.py, network.py       # HTTP, cookies, redirects, transport
│   ├── edge_waf_fingerprint.py         # Edge / CDN / WAF engine
│   ├── edge_config.py                  # offline CloudFront / WAF review
│   ├── cve_recon.py                    # curated DB, OSV, NVD, false-positive filters
│   ├── tls_recon.py                    # certificate and protocol inspection
│   ├── dns_recon.py, subdomain_recon.py, rdap_recon.py
│   ├── service_recon.py                # HTTP/80 and HTTPS/443 reachability
│   ├── web_resources.py, web_surface.py, content_discovery.py
│   ├── wordlist_discovery.py, wordlist_picker.py
│   ├── correlation.py                  # cross-module correlation
│   ├── pdf_report.py                   # Jinja2 renderer and Chromium PDF export
│   ├── data/subdomains-top1million-20000.txt
│   └── templates/report_default.html, report.css
├── wordlist-congan/                    # bundled path wordlists
├── examples/cloudfront.json            # synthetic CloudFront config
├── scripts/install_windows.py
├── install-windows.cmd, recoongan.cmd
└── pyproject.toml
```

---

## Roadmap

* **Scope and request-budget engine** — per-session request caps, domain / CIDR scope guards, adaptive back-off.
* **Extensible signature packs** — external YAML/JSON rules for WAF / CDN providers and framework fingerprints.
* **Remediation playbooks** — hardening snippets attached to report findings.
* **Automated test suite** — restore regression and live-socket tests for the new modules.

---

## Disclaimer & Ethical Use

> [!CAUTION]
> **Authorized testing only.** Scanning networks, domains or web applications without explicit written permission from the owner may violate computer-misuse and cybersecurity laws.

1. **Authorized scope only.** ReCoongan is intended for authorized security assessments, defensive reviews, research and education. Run it only against systems you own or are explicitly permitted to test.
2. **Network traffic notice.** ReCoongan sends no exploit payloads, but several modules generate real traffic that can appear in logs, trigger IDS/IPS or WAF rate limiting, or lead to IP blocks: subdomain brute-forcing (DNS queries), the HTTP/HTTPS service check, passive content discovery, cloud-bucket listing checks, and **Phase 02 path discovery**. Tune `--rate`, `--depth` and `--wordlist` to your engagement rules.
3. **Third-party disclosure.** Lookups to `crt.sh`, `rdap.org`, OSV and (optionally) NVD reveal the target's domain or software versions to those services.
4. **No guarantee of security.** Results reflect externally observable signals at scan time. A high header grade, zero CVE candidates or a detected WAF does **not** mean an application is free of vulnerabilities. All findings require manual verification.
5. **Limitation of liability ("AS IS").** The software is provided without warranty of any kind. The authors and contributors accept no liability for misuse, service disruption, data loss, legal consequences or any other damages arising from its use. The user is fully responsible for their actions.
