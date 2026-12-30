import argparse
import math
import sys
from pathlib import Path

import httpx

from .network import normalize_url


START_USAGE = (
    "  recoongan start                         (prompt for target or targets file)\n"
    "  recoongan start --auto                  (same automated flow; prompt for target)\n"
    "  recoongan start <target>                (optional inline target)\n"
    "  recoongan start --targets-file [FILE]   (optional inline or prompted targets file)\n"
    "  recoongan start --edge-config FILE      (offline CloudFront/WAF review)\n"
)
START_HELP = (
    "ReCoongan  |  Automated start\n\n"
    + START_USAGE
    + "\nReports: --format pdf (default) or --format json\n"
    "Automation is the default. --auto is optional.\n"
)
ROOT_HELP = START_HELP + "Legacy CLI: recoongan <target> [flags]\n"


class MinimalArgumentParser(argparse.ArgumentParser):
    """Show a short guide for both help and invalid arguments."""

    def format_help(self) -> str:
        return self.description

    def error(self, message: str) -> None:
        self.exit(2, f"Error: {message}\n\n{START_USAGE}")


def path_value(value: str) -> Path:
    # Accept paths pasted from Explorer with enclosing quotes.
    return Path(value.strip().strip('"')).expanduser()


def validate_target(value: str) -> bool | str:
    try:
        value = value.strip()
        if value.startswith("-"):
            return "The target must not start with '-'."
        if any(character.isspace() for character in value):
            return "URLs must not contain whitespace; use %20 in paths."
        parsed = httpx.URL(normalize_url(value))
        if not parsed.host:
            return "Enter a valid URL, domain or IP address."
        if parsed.username or parsed.password:
            return "Do not include credentials in the URL."
    except (ValueError, httpx.InvalidURL) as exc:
        return str(exc)
    return True


def read_targets(path: Path) -> list[str]:
    """Validate the entire UTF-8 file before any target is scanned."""
    if path.stat().st_size > 1_048_576:
        raise ValueError("The target file must be 1 MiB or smaller.")
    targets: list[str] = []
    seen: set[str] = set()
    with path.open(encoding="utf-8-sig") as lines:
        for line_number, line in enumerate(lines, 1):
            value = line.strip()
            if not value or value.startswith("#"):
                continue
            valid = validate_target(value)
            if valid is not True:
                raise ValueError(f"Line {line_number}: {valid}")
            # Preserve an explicit scheme versus a bare target: fallback differs.
            if value not in seen:
                seen.add(value)
                targets.append(value)
            if len(targets) > 100:
                raise ValueError("Each session supports up to 100 targets.")
    if not targets:
        raise ValueError("The file contains no targets.")
    return targets


def ask(question):
    # Let the entry point handle Ctrl+C / Ctrl+D consistently.
    answer = question.unsafe_ask()
    if answer is None:
        raise EOFError
    return answer


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be an integer"
        ) from exc

    if number < 1:
        raise argparse.ArgumentTypeError(
            "must be greater than 0"
        )

    return number

def positive_float(
    value: str,
) -> float:
    try:
        number = float(
            value
        )
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be a number"
        ) from exc

    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError(
            "must be greater than 0"
        )

    return number

def non_negative_int(
    value: str,
) -> int:
    try:
        number = int(
            value
        )
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be an integer"
        ) from exc

    if number < 0:
        raise argparse.ArgumentTypeError(
            "must be greater than or equal to 0"
        )

    return number

def wordlist_limit_int(
    value: str,
) -> int:
    number = positive_int(
        value
    )

    if number > 50_000:
        raise argparse.ArgumentTypeError(
            "wordlist limit must not "
            "exceed 50.000"
        )

    return number

def depth_int(
    value: str,
) -> int:
    try:
        number = int(
            value
        )
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "must be an integer"
        ) from exc

    if number < 0:
        raise argparse.ArgumentTypeError(
            "must be greater than or equal to 0"
        )

    if number > 3:
        raise argparse.ArgumentTypeError(
            "depth must not exceed 3"
        )

    return number

def extension_list(
    value: str,
) -> tuple[str, ...]:
    extensions: list[str] = []
    seen: set[str] = set()

    for raw_extension in value.split(","):
        extension = (
            raw_extension
            .strip()
            .lower()
            .lstrip(".")
        )

        if not extension:
            continue

        if any(
            character in extension
            for character in (
                "/",
                "\\",
                "?",
                "#",
                ":",
                "*",
                " ",
            )
        ):
            raise argparse.ArgumentTypeError(
                f"invalid extension: {raw_extension!r}"
            )

        if extension in seen:
            continue

        seen.add(
            extension
        )

        extensions.append(
            extension
        )

    if not extensions:
        raise argparse.ArgumentTypeError(
            "at least one extension is required"
        )

    if len(extensions) > 20:
        raise argparse.ArgumentTypeError(
            "extensions must not exceed 20 values"
        )

    return tuple(
        extensions
    )

def parse_args(argv: list[str] | None = None):
    requested = sys.argv[1:] if argv is None else argv
    parser = MinimalArgumentParser(
        prog="recoongan",
        description=ROOT_HELP,
    )

    if not requested and sys.stdin.isatty() and sys.stdout.isatty():
        parser.print_help()
        parser.exit()

    parser.add_argument(
        "target",
        nargs="?",
        help="Target URL or domain to scan",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version="ReCoongan 0.2.1",
    )

    # =========================================================
    # NETWORK OPTIONS
    # =========================================================
    network_group = parser.add_argument_group(
        "Network options"
    )

    network_group.add_argument(
        "--insecure",
        action="store_true",
        help=(
            "Disable certificate verification for HTTP requests, redirects, "
            "and discovery. TLS inspection still checks certificate trust."
        ),
    )

    network_group.add_argument(
        "--timeout",
        type=positive_float,
        default=10.0,
        metavar="SECONDS",
        help="Request timeout in seconds (default: 10)",
    )

    network_group.add_argument(
        "--concurrency",
        type=positive_int,
        default=40,
        metavar="N",
        help=(
            "Concurrent requests for active path discovery "
            "(default: 40)"
        ),
    )

    network_group.add_argument(
        "--rate",
        type=positive_float,
        default=None,
        metavar="RPS",
        help=(
            "Maximum active path discovery request rate "
            "in requests per second "
            "(default: unlimited)"
        ),
    )

    network_group.add_argument(
        "--max-response-bytes",
        type=positive_int,
        default=16_384,
        metavar="N",
        help=(
            "Maximum response bytes sampled per discovered path "
            "(default: 16384)"
        ),
    )
    network_group.add_argument(
        "--min-response-size",
        type=non_negative_int,
        default=None,
        metavar="N",
        help=(
            "Only keep active path discovery results "
            "with response size greater than or equal to N bytes."
        ),
    )

    network_group.add_argument(
        "--max-response-size",
        type=non_negative_int,
        default=None,
        metavar="N",
        help=(
            "Only keep active path discovery results "
            "with response size less than or equal to N bytes."
        ),
    )

    network_group.add_argument(
        "--no-redirect",
        dest="no_redirect",
        action="store_true",
        help=(
            "Do not follow HTTP redirects when fetching "
            "the main target."
        ),
    )

    # =========================================================
    # RECONNAISSANCE MODULES
    # =========================================================
    recon_group = parser.add_argument_group(
        "Reconnaissance modules"
    )

    recon_group.add_argument(
        "--check-cookies",
        dest="cookies",
        action="store_true",
        help=(
            "Analyze Set-Cookie security attributes "
            "(Secure, HttpOnly, SameSite)."
        ),
    )

    recon_group.add_argument(
        "--show-redirects",
        dest="redirects",
        action="store_true",
        help=(
            "Show the HTTP redirect chain from the "
            "original target to the final URL."
        ),
    )

    recon_group.add_argument(
        "--http-intel",
        dest="http_intel",
        action="store_true",
        help=(
            "Inspect HTTP technology hints, API indicators, "
            "authentication surface, and interesting metadata."
        ),
    )

    recon_group.add_argument(
        "--detect-edge",
        "--waf-intel",
        dest="edge_waf",
        action="store_true",
        help=(
            "Passively identify CDN, Edge, and WAF providers "
            "from collected HTTP headers, cookies, and response body."
        ),
    )

    recon_group.add_argument(
        "--check-tls",
        dest="tls",
        action="store_true",
        help=(
            "Inspect TLS protocol, certificate issuer, "
            "expiry, SAN names, and certificate-derived hosts."
        ),
    )

    recon_group.add_argument(
        "--dns",
        "--target-ip",
        dest="resolve_hosts",
        nargs="?",
        const=50,
        default=None,
        type=positive_int,
        metavar="N",
        help=(
            "Resolve the target and discovered hostnames "
            "to IP addresses using DNS. Optionally limit to "
            "N hostnames (default: 50)."
        ),
    )
    recon_group.add_argument(
        "--dns-records",
        action="store_true",
        help=(
            "Query DNS records for the target domain "
            "(A, AAAA, CNAME, MX, NS, TXT)"
        ),
    )
    recon_group.add_argument(
        "--check-services",
        dest="services",
        nargs="?",
        const=25,
        default=None,
        type=positive_int,
        metavar="N",
        help=(
            "Check HTTP/80 and HTTPS/443 services on "
            "DNS-resolved hosts. Optionally limit to "
            "N hosts (default: 25)."
        ),
    )

    recon_group.add_argument(
        "--known-files",
        dest="resources",
        action="store_true",
        help=(
            "Probe common well-known files such as "
            "robots.txt, sitemap.xml, and security.txt."
        ),
    )

    recon_group.add_argument(
        "--show-sitemap",
        dest="sitemap",
        action="store_true",
        help=(
            "Fetch, parse, and display sitemap.xml "
            "entries."
        ),
    )

    recon_group.add_argument(
        "--show-security-txt",
        dest="security_txt",
        action="store_true",
        help=(
            "Fetch, parse, and display security.txt "
            "contact and policy information."
        ),
    )

    recon_group.add_argument(
        "--show-URL.candidates",
        dest="candidates",
        action="store_true",
        help=(
            "Show discovered URL candidates from redirects, "
            "known files, sitemap, security.txt, and wordlist "
            "input."
        ),
    )

    recon_group.add_argument(
        "--discover-content",
        dest="content",
        nargs="?",
        const=50,
        default=None,
        type=positive_int,
        metavar="N",
        help=(
            "Run passive content discovery from known "
            "resources and discovered URL candidates. "
            "Optionally probe at most N candidates "
            "(default: 50)."
        ),
    )

    recon_group.add_argument(
        "--discover-paths",
        dest="wordlist",
        type=Path,
        default=None,
        metavar="FILE",
        help=(
            "Run active subdirectory/path discovery using "
            "a wordlist file. Only existing paths are shown."
        ),
    )

    recon_group.add_argument(
        "-x",
        "--extensions",
        type=extension_list,
        default=(),
        metavar="EXTS",
        help=(
            "Expand extensionless wordlist paths with "
            "comma-separated extensions, for example "
            "php,html,json,txt. Requires --discover-paths."
        ),
    )

    recon_group.add_argument(
        "--depth",
        type=depth_int,
        default=0,
        metavar="N",
        help=(
            "Recursively scan discovered directories "
            "up to N levels. 0 disables recursion. "
            "Requires --discover-paths."
        ),
    )

    recon_group.add_argument(
        "--wordlist-limit",
        dest="wordlist_limit",
        type=wordlist_limit_int,
        default=50_000,
        metavar="N",
        help=(
            "Maximum wordlist paths to probe "
            "(default: 50000, maximum: 50000)."
        ),
    )

    recon_group.add_argument(
        "--correlate",
        action="store_true",
        help=(
            "Correlate evidence across HTTP, TLS, DNS, "
            "hostname, service, and redirect modules."
        ),
    )

    recon_group.add_argument(
        "--cve",
        action="store_true",
        help=(
            "Map observed technology versions to potential CVEs through "
            "the OSV API. This is passive and sends no exploit payloads."
        ),
    )
    recon_group.add_argument(
        "--cve-offline",
        action="store_true",
        help=(
            "Use only the local OSV SQLite cache for CVE mapping; implies --cve."
        ),
    )
    recon_group.add_argument(
        "--cve-nvd",
        action="store_true",
        help=(
            "Enrich passive CVE results with the online NVD 2.0 API. "
            "Network failures are recorded and do not fail the scan."
        ),
    )
    recon_group.add_argument(
        "--cve-cache",
        type=Path,
        default=None,
        metavar="FILE",
        help="OSV SQLite cache path (default: ~/.cache/recoongan/cve.sqlite3).",
    )
    recon_group.add_argument(
        "--cve-timeout",
        type=positive_float,
        default=5.0,
        metavar="SECONDS",
        help="Timeout for each OSV lookup (default: 5).",
    )

    recon_group.add_argument(
        "--all",
        dest="all_modules",
        action="store_true",
        help=(
            "Enable all safe reconnaissance modules. "
            "Active wordlist path discovery still requires "
            "--discover-paths FILE."
        ),
    )


    # =========================================================
    # OUTPUT / POLICY
    # =========================================================

    output_group = parser.add_argument_group(
        "Output and policy"
    )

    output_group.add_argument(
        "--save-report",
        "--json",
        dest="json",
        metavar="FILE",
        help=(
            "Save the full scan report to a JSON file."
        ),
    )


    output_group.add_argument(
        "--minimum-grade",
        dest="fail_under",
        type=str.upper,
        choices=[
            "A",
            "B",
            "C",
            "D",
            "F",
        ],
        metavar="GRADE",
        help=(
            "Exit with code 1 if the scan grade "
            "is below this grade"
        ),
    )

    args = parser.parse_args(requested)

    if args.interactive:
        parser.error("Interactive input is disabled.")
    elif args.target is None:
        parser.error("A target is required.")

    if args.extensions and args.wordlist is None:
        parser.error(
            "--extensions requires --discover-paths FILE"
        )

    if args.depth > 0 and args.wordlist is None:
        parser.error(
            "--depth requires --discover-paths FILE"
        )

    size_filter_requested = (
        args.min_response_size is not None
        or args.max_response_size is not None
    )

    if size_filter_requested and args.wordlist is None:
        parser.error(
            "--min-response-size/--max-response-size "
            "require --discover-paths FILE"
        )

    if (
        args.min_response_size is not None
        and args.max_response_size is not None
        and args.min_response_size > args.max_response_size
    ):
        parser.error(
            "--min-response-size must be less than "
            "or equal to --max-response-size"
        )

    return args
