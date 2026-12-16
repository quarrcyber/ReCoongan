from dataclasses import dataclass, field
from collections.abc import Callable


@dataclass
class HeaderRule:
    name: str
    severity: str
    weight: int
    attack: str
    validator: Callable[[str | None], tuple[str, str]]


@dataclass
class Finding:
    header: str
    status: str
    severity: str
    weight: int
    note: str
    attack: str
    evidence: str

@dataclass
class HttpMetadata:
    http_version: str
    response_time_ms: float
    content_type: str
    content_length: str

@dataclass
class CookieInfo:
    name: str
    secure: bool
    httponly: bool
    samesite: str | None
    path: str | None
    domain: str | None

@dataclass
class CookieFinding:
    cookie: str
    check: str
    status: str
    severity: str
    note: str
    evidence: str

@dataclass
class HTTPIndicator:
    category: str
    name: str
    confidence: str
    evidence: str


@dataclass
class HTTPFinding:
    check: str
    status: str
    severity: str
    note: str
    evidence: str


@dataclass
class HTTPIntelligence:
    url: str
    final_url: str
    status_code: int

    server: str | None
    powered_by: str | None
    via: str | None

    cache_status: str | None
    content_type: str | None

    technology_hints: list[HTTPIndicator]
    framework_indicators: list[HTTPIndicator]
    api_indicators: list[HTTPIndicator]
    auth_surface: list[HTTPIndicator]
    metadata: list[HTTPIndicator]

    findings: list[HTTPFinding]


@dataclass
class TechEvidence:
    """Observed product/version evidence used for passive CVE lookup."""

    product: str
    version: str
    ecosystem: str | None
    source: str
    confidence: str
    evidence: str


@dataclass
class CVECandidate:
    """A potential CVE mapped to observed technology evidence."""

    cve_id: str
    product: str
    version: str
    summary: str
    severity: str | None
    cvss: str | None
    confidence: str
    evidence_source: str
    status: str = "potential"
    references: list[str] = field(default_factory=list)


@dataclass
class CVEIntelligence:
    """Passive CVE results and lookup provenance for one target."""

    enabled: bool
    mode: str
    technologies: list[TechEvidence]
    candidates: list[CVECandidate]
    queried_packages: list[str] = field(default_factory=list)
    lookup_status: str = "not_requested"
    errors: list[str] = field(default_factory=list)
    nvd_used: bool = False
    nvd_status: str = "not_requested"



@dataclass
class RedirectHop:
    url: str
    status_code: int
    location: str | None

#-------------------------Web Resources--------------------------
@dataclass
class WebResource:
    name: str
    url: str
    status_code: int | None
    content_type: str | None
    found: bool
    body: str | None
    error: str | None

@dataclass
class RobotsInfo:
    disallow: list[str]
    allow: list[str]
    sitemaps: list[str]

@dataclass
class SitemapInfo:
    urls: list[str]
    sitemaps: list[str]
    error: str | None

@dataclass
class SecurityTxtInfo:
    contacts: list[str]
    canonical: list[str]
    policy: list[str]
    acknowledgments: list[str]
    expires: str | None
    preferred_languages: list[str]

@dataclass
class URLCandidate:
    url: str
    source: str
    same_host: bool


@dataclass
class WebResourceAnalysis:
    robots: RobotsInfo | None
    sitemap: SitemapInfo | None
    security_txt: SecurityTxtInfo | None
    candidates: list[URLCandidate]
#Content Discovery
@dataclass
class ContentProbe:
    url: str
    source: str
    status_code: int | None
    classification: str

    content_type: str | None
    content_length: int | None
    redirect_to: str | None

    soft_404: bool
    error: str | None


# ---------------- TLS Intelligence ----------------
@dataclass
class TransportInfo:
    """Observed HTTP transport, separate from optional certificate inspection."""

    requested_url: str
    final_url: str
    scheme: str
    tls_available: bool
    cert_verified: bool | None
    verification_disabled: bool
    fallback_scheme: str | None = None
    fallback_reason: str | None = None
    tls_status: str = "not_checked"
    failure_reason: str | None = None
    plaintext_urls: list[str] = field(default_factory=list)


@dataclass
class HostnameCandidate:
    hostname: str
    source: str
    certificate_fingerprint: str
@dataclass
class DNSResolution:
    hostname: str
    source: str

    canonical_name: str | None

    ipv4_addresses: list[str]
    ipv6_addresses: list[str]

    resolved: bool
    errors: list[str]
@dataclass
class DNSRecord:
    hostname: str
    record_type: str
    values: list[str]
    error: str | None

@dataclass
class DNSFinding:
    check: str
    status: str
    severity: str
    note: str
    evidence: str


@dataclass
class DNSIntelligence:
    hostname: str
    records: list[DNSRecord]

    cname_chain: list[str]
    nameservers: list[str]
    mail_exchangers: list[str]
    txt_records: list[str]
    spf_records: list[str]
    dmarc_records: list[str]

    findings: list[DNSFinding]




@dataclass
class HostServiceProbe:
    hostname: str
    source: str

    scheme: str
    port: int
    url: str

    reachable: bool
    status_code: int | None

    final_url: str | None
    redirected: bool

    error: str | None

@dataclass
class TLSCertificateSummary:
    subject: str
    issuer: str
    serial_number: str
    sha256_fingerprint: str
    valid_from: str
    valid_until: str
    is_ca: bool | None


@dataclass
class TLSSecurityFinding:
    check: str
    status: str
    severity: str
    note: str
    evidence: str


@dataclass
class TLSResult:
    host: str
    port: int

    version: str | None
    cipher: str | None
    cipher_bits: int | None
    alpn: str | None

    subject: str
    issuer: str
    serial_number: str
    sha256_fingerprint: str

    valid_from: str
    valid_until: str
    days_remaining: int

    dns_names: list[str]
    ip_addresses: list[str]

    hostname_match: bool
    warnings: list[str]

    trust_valid: bool | None
    trust_error: str | None
    supported_versions: list[str]
    weak_protocols: list[str]
    certificate_chain: list[TLSCertificateSummary]
    security_findings: list[TLSSecurityFinding]

@dataclass
class ReconRelationship:
    source: str
    target: str
    relationship_type: str
    confidence: str
    evidence: str


@dataclass
class ReconCorrelation:
    target: str
    relationships: list[ReconRelationship]
    summary: list[str]
