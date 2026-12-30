"""Automatic start and the internal, step-by-step session interface."""

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
import sys
import tempfile
from urllib.parse import urlsplit

import httpx
from rich.markup import escape
from rich.table import Table

from .branding import print_recoongan_banner
from .cli import (
    START_HELP, MinimalArgumentParser, ask, depth_int, extension_list,
    path_value, positive_float, read_targets, validate_target,
)
from .network import is_certificate_error, normalize_url
from .edge_waf_fingerprint import fingerprint_edge_waf
from .scan_context import ScanContext, TargetContext, StepResult, timestamp
from .step_runner import StepRunner
from .wordlist_picker import pick_wordlist, resolve_local_file, auto_wordlist
from .reporting import print_edge_waf_fingerprint, write_json_report


@dataclass(frozen=True)
class AutoOptions:
    timeout: float = 10.0
    insecure: bool = False
    wordlist: str | None = None
    extensions: tuple[str, ...] = ()
    depth: int = 0
    rate: float | None = None
    cve: bool = False
    cve_offline: bool = False
    cve_cache: str | None = None
    cve_timeout: float = 5.0
    cve_nvd: bool = False
    report_format: str = "pdf"


STEPS = (
    ("redirects", "HTTP Redirect Chain", "--show-redirects", "Inspect the redirects from the initial request."),
    ("cookies", "Cookie Security Analysis", "--check-cookies", "Check Secure, HttpOnly and SameSite attributes."),
    ("http", "HTTP Intelligence", "--http-intel", "Identify technology hints, APIs and authentication indicators."),
    ("tls", "TLS & Certificate Inspection", "--check-tls", "Inspect certificates and validate trust, even with --insecure."),
    ("dns", "DNS Resolution & DNS Records", "--dns --dns-records", "Resolve up to 50 collected hostnames and query DNS records."),
    ("services", "HTTP/HTTPS Service Check", "--check-services", "Probe HTTP/80 and HTTPS/443 on up to 25 DNS-resolved hosts; this is not a general port scan."),
    ("resources", "Well-known Files & Metadata", "--known-files --show-sitemap --show-security-txt", "Request robots.txt, sitemap.xml and security.txt."),
    ("content", "Passive Content & URL Candidates Discovery", "--show-URL.candidates --discover-content", "Probe up to 50 collected same-host URLs; this sends HTTP requests."),
    ("correlation", "Cross-Module Evidence Correlation", "--correlate", "Correlate existing evidence only; skipped modules stay skipped."),
)

CVE_STEP = ("cve", "Passive CVE Intelligence", "--cve", "Map observed technology versions to potential CVEs without active exploitation.")


def new_target(target, *, include_cve=False):
    definitions = list(STEPS)
    if include_cve:
        insert_at = next((index + 1 for index, item in enumerate(definitions) if item[0] == "http"), len(definitions))
        definitions.insert(insert_at, CVE_STEP)
    return TargetContext(target, steps=[
        *[StepResult(key, title, flags) for key, title, flags, _ in definitions],
        StepResult("wordlist", "Active Path Discovery (Wordlist Scan)", "--discover-paths", phase=2),
    ])


def _prompt_targets_non_tty(*, force_file: bool = False) -> list[str]:
    """Read a target or targets-file path from non-TTY stdin (pipes/scripts)."""
    if not sys.stdin or sys.stdin.closed:
        raise ValueError("start requires a target or --targets-file.")
    raw = sys.stdin.readline()
    if not raw:
        raise ValueError("start requires a target or --targets-file.")
    value = raw.strip()
    if not value:
        raise ValueError("start requires a target or --targets-file.")
    if force_file:
        return read_targets(resolve_local_file(value))
    try:
        candidate = resolve_local_file(value)
    except (OSError, ValueError):
        candidate = None
    if candidate is not None:
        return read_targets(candidate)
    valid = validate_target(value)
    if valid is not True:
        raise ValueError(valid)
    return [value]


def collect_targets(target=None, *, force_file: bool = False):
    if target is not None:
        valid = validate_target(target)
        if valid is not True:
            raise ValueError(valid)
        return [target.strip()]
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return _prompt_targets_non_tty(force_file=force_file)

    import questionary

    if force_file:
        source = "file"
    else:
        source = ask(questionary.select("How would you like to enter targets?", choices=[
            questionary.Choice("A single URL / domain / IP address", "single"),
            questionary.Choice("A targets.txt file with one target per line", "file"),
        ]))
    if source == "single":
        return [ask(questionary.text("Target:", validate=validate_target)).strip()]

    def validate(value):
        try:
            read_targets(resolve_local_file(value))
        except (OSError, ValueError) as exc:
            return str(exc)
        return True

    filename = ask(questionary.path("Path to targets file:", validate=validate))
    return read_targets(resolve_local_file(filename))


def run_step(runner, step, console, **options):
    step.status, step.started_at = "running", timestamp()
    try:
        with console.status(step.title, spinner="dots") as status:
            def progress(completed, total, current):
                status.update(f"{escape(step.title)}: {completed}/{total} {escape(current)}")
            runner.execute(step, progress=progress, **options)
        if step.status == "running":
            step.status = "completed"
    except (KeyboardInterrupt, EOFError):
        step.status = "interrupted"
        raise
    except (httpx.HTTPError, OSError, ValueError) as exc:
        step.status, step.note = "failed", str(exc)
    except Exception as exc:
        # Optional scanner failures must not discard completed session evidence.
        step.status, step.note = "failed", f"{type(exc).__name__}: {exc}"
    finally:
        step.finished_at = timestamp()
    console.print(f"{step.title}: {step.status}. {step.note}", markup=False)


def run_target(context, console, *, timeout, insecure, runner_factory=StepRunner,
               auto=None, wordlist_path=None, cve_offline=False,
               cve_cache=None, cve_timeout=5.0, cve_nvd=False):
    context.started_at, context.status = timestamp(), "running"
    runner = runner_factory(context, timeout=timeout, insecure=insecure)
    try:
        with console.status("Fetching HTTP response and checking security headers..."):
            runner.initialize()
    except (httpx.HTTPError, OSError, ValueError) as exc:
        context.status, context.error, context.finished_at = "failed", str(exc), timestamp()
        console.print(f"Target request failed: {exc}", markup=False)
        if is_certificate_error(exc):
            console.print("Run start again and enable --insecure to inspect a self-signed or expired certificate.")
        return
    console.rule("Phase 1: Step-by-step reconnaissance")
    console.print("HTTP metadata and security headers are collected once. DNS/services may include certificate-derived hosts.")
    if auto is None:
        import questionary
        from .menu import numeric_validator

    descriptions = {key: description for key, _, _, description in [*STEPS, CVE_STEP]}
    for step in context.steps:
        if step.key == "wordlist":
            break
        console.rule(escape(step.title))
        console.print(f"{descriptions[step.key]}\nFlags: {step.flags}", markup=False)
        if auto is None and not ask(questionary.select("Run this module?", choices=[
            questionary.Choice("Run this module", True), questionary.Choice("Skip", False),
        ])):
            step.status, step.note = "skipped", "Skipped by the user."
            step.finished_at = timestamp()
        elif step.key == "cve":
            run_step(runner, step, console, offline=cve_offline,
                     cache_path=cve_cache, timeout=cve_timeout, use_nvd=cve_nvd)
        else:
            run_step(runner, step, console)

        if step.key == "http":
            edge_waf_info = fingerprint_edge_waf(
                context,
                response=getattr(runner, "response", None),
            )
            context.baseline["edge_waf_fingerprint"] = edge_waf_info
            if step.status == "completed":
                step.data["edge_waf_fingerprint"] = edge_waf_info
            print_edge_waf_fingerprint(edge_waf_info, target_console=console)

    console.rule("Phase 2: Active Path Discovery (Wordlist Scan)")
    console.print("This step sends active requests using a wordlist (up to 50,000 base entries).")
    step = context.steps[-1]
    if auto is not None:
        console.print(f"Automatic wordlist: {wordlist_path or 'embedded default list'}", markup=False)
        run_step(runner, step, console, path=wordlist_path, extensions=auto.extensions,
                 depth=auto.depth, rate=auto.rate)
        context.status = "completed_with_errors" if any(s.status == "failed" for s in context.steps) else "completed"
        context.finished_at = timestamp()
        return
    if ask(questionary.confirm("Run active wordlist scan?", default=False)):
        path = pick_wordlist(console)
    else:
        path = None
    if path is None:
        step.status, step.note = "skipped", "Skipped by the user."
        step.finished_at = timestamp()
    else:
        extensions = ask(questionary.text("Extensions (-x, comma-separated; empty for none):", default="",
                         validate=lambda value: True if not value.strip() else numeric_validator(extension_list)(value)))
        depth = ask(questionary.text("Recursion depth (--depth, 0 to 3):", default="0", validate=numeric_validator(depth_int)))
        rate = ask(questionary.text("Rate limit (--rate, RPS; empty for unlimited):", default="",
                   validate=lambda value: True if not value.strip() else numeric_validator(positive_float)(value)))
        run_step(runner, step, console, path=path,
                 extensions=extension_list(extensions) if extensions.strip() else (),
                 depth=depth_int(depth), rate=positive_float(rate) if rate.strip() else None)
    context.status = "completed_with_errors" if any(s.status == "failed" for s in context.steps) else "completed"
    context.finished_at = timestamp()


def default_report_path(context, *, suffix=".pdf"):
    host = "batch" if len(context.targets) != 1 else urlsplit(normalize_url(context.targets[0].target)).hostname
    slug = re.sub(r"[^a-zA-Z0-9._-]", "_", host or "target")[:60]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = Path("reports") / f"recoongan_{slug}_{stamp}{suffix}"
    if path.exists() or (suffix == ".pdf" and path.with_suffix(".html").exists()):
        path = path.with_stem(path.stem + "_" + context.report_id[-8:])
    return path


def validate_pdf_path(value):
    if not value.strip():
        return "Enter a PDF output path."
    path = path_value(value)
    if path.suffix.lower() != ".pdf":
        return "Use a .pdf filename."
    if path.exists() or path.with_suffix(".html").exists():
        return "A report already exists at this path. Choose a new name."
    return True


def validate_json_path(value):
    if not value.strip():
        return "Enter a JSON output path."
    path = path_value(value)
    if path.suffix.lower() != ".json":
        return "Use a .json filename."
    if path.exists():
        return "A report already exists at this path. Choose a new name."
    return True


def default_json_path(context):
    return default_report_path(context, suffix=".json")


def choose_report_format(*, prompt, confirm_export):
    """Return pdf/json/None while accepting the previous boolean prompt values."""
    if confirm_export and (prompt or (sys.stdin.isatty() and sys.stdout.isatty())):
        import questionary

        answer = ask(questionary.select("Export report format:", choices=[
            questionary.Choice("1. PDF", "pdf"),
            questionary.Choice("2. JSON", "json"),
            questionary.Choice("3. Skip report export", "skip"),
        ]))
        if isinstance(answer, bool):
            return "pdf" if answer else None
        return None if answer == "skip" else answer
    return "pdf"


def export_session(context, console, *, prompt=True, confirm_export=True, report_format=None):
    report_format = report_format or context.settings.get("output_format")
    if report_format not in {"pdf", "json", None}:
        raise ValueError(f"Unsupported report format: {report_format}")
    report_format = report_format or choose_report_format(prompt=prompt, confirm_export=confirm_export)
    if report_format is None:
        console.print("Report export skipped.")
        return 0
    if prompt:
        import questionary

    if report_format == "json":
        path = default_json_path(context)
        if prompt:
            path = path_value(ask(questionary.path(
                "JSON output file:", default=str(path), validate=validate_json_path)))
        data = context.to_dict()
        try:
            write_json_report(data, str(path), overwrite=False)
        except OSError as exc:
            console.print(f"Cannot write the requested JSON report: {exc}", markup=False)
            path = Path(tempfile.mkdtemp(prefix="recoongan-recovery-")) / "report.json"
            write_json_report(data, str(path), overwrite=False)
            console.print(f"Recovered JSON report: {path}", markup=False)
            return 2
        console.print(f"JSON report: {path.resolve()}", markup=False)
        return 0
    from .pdf_report import generate_pdf_report, discover_templates
    path = default_report_path(context)
    template = None
    if prompt:
        templates = discover_templates()
        if len(templates) > 1:
            template = ask(questionary.select("Report template:", choices=[
                questionary.Choice(item.stem, item) for item in templates]))
        path = path_value(ask(questionary.path("PDF output file:", default=str(path), validate=validate_pdf_path)))
    try:
        result = generate_pdf_report(context, path, template=template)
    except OSError as exc:
        # An unwritable destination must not lose the in-memory evidence.
        console.print(f"Cannot write the requested destination: {exc}", markup=False)
        recovery = Path(tempfile.mkdtemp(prefix="recoongan-recovery-")) / "report.pdf"
        result = generate_pdf_report(context, recovery, template=template)
    console.print(f"HTML report: {result.html_path.resolve()}", markup=False)
    if result.pdf_path:
        console.print(f"PDF report: {result.pdf_path.resolve()}", markup=False)
        return 0
    console.print(f"PDF export unavailable: {result.error}", markup=False)
    console.print("Your scan data is preserved in the HTML report. Open it in a browser to print or save as PDF.")
    console.print("Install PDF support in the same Python environment:")
    console.print(f'"{sys.executable}" -m pip install "playwright>=1.50,<2"', markup=False)
    console.print(f'"{sys.executable}" -m playwright install chromium', markup=False)
    console.print("After activating that environment: playwright install chromium")
    return 2


def print_summary(context, console):
    table = Table(title="Session summary")
    for label in ("Target", "Step", "Status"):
        table.add_column(label, overflow="fold")
    for target in context.targets:
        table.add_row(escape(target.target), "Target status", target.status)
        for step in target.steps:
            table.add_row("", step.title, step.status)
    console.print(table)


def run_start(console, target=None, *, runner_factory=StepRunner, auto=None, targets_file=None,
              cve=False, cve_offline=False, cve_cache=None, cve_timeout=5.0,
              cve_nvd=False):
    context = ScanContext()
    print_recoongan_banner(console)
    if auto is not None:
        console.print("Automated mode: recon modules, passive CVE mapping, wordlist discovery and report export. Ctrl+C saves partial results.")
    try:
        if targets_file is not None:
            targets = (
                read_targets(resolve_local_file(targets_file))
                if str(targets_file).strip()
                else collect_targets(force_file=True)
            )
        else:
            targets = collect_targets(target)
        wordlist_path = None
        if auto is None:
            import questionary
            from .menu import numeric_validator

            insecure = ask(questionary.confirm("Skip HTTPS certificate verification (--insecure)?", default=False))
            timeout = positive_float(ask(questionary.text("Request timeout (seconds):", default="10",
                                                         validate=numeric_validator(positive_float))))
        else:
            insecure, timeout = auto.insecure, auto.timeout
            # Resolve inputs before any target requests; do not silently replace
            # an invalid explicitly supplied wordlist with a different one.
            wordlist_path = resolve_local_file(auto.wordlist) if auto.wordlist else auto_wordlist()
        if auto is None:
            cve_enabled = cve or cve_offline or cve_nvd
        else:
            cve_enabled = auto.cve or auto.cve_offline or auto.cve_nvd
            cve_offline = auto.cve_offline
            cve_cache = auto.cve_cache
            cve_timeout = auto.cve_timeout
            cve_nvd = auto.cve_nvd
        context.targets = [new_target(item, include_cve=cve_enabled) for item in targets]
        context.settings = dict(timeout=timeout, insecure=insecure, cve=cve_enabled,
                                cve_offline=cve_offline, cve_nvd=cve_nvd,
                                output_format=auto.report_format if auto is not None else None)
        if auto is not None:
            context.settings.update(auto=True, wordlist=str(wordlist_path) if wordlist_path else "embedded default list",
                                    extensions=auto.extensions, depth=auto.depth, rate=auto.rate,
                                    cve_cache=cve_cache, cve_timeout=cve_timeout)
        for item in context.targets:
            console.rule(f"Target: {escape(item.target)}")
            run_target(item, console, timeout=timeout, insecure=insecure, runner_factory=runner_factory,
                       auto=auto, wordlist_path=wordlist_path,
                       cve_offline=cve_offline, cve_cache=cve_cache,
                       cve_timeout=cve_timeout, cve_nvd=cve_nvd)
        context.finished_at = timestamp()
        print_summary(context, console)
        code = export_session(context, console, prompt=auto is None,
                              confirm_export=auto is None)
        return code or (3 if any(t.status in {"failed", "completed_with_errors"} for t in context.targets) else 0)
    except (KeyboardInterrupt, EOFError):
        context.interrupted, context.finished_at = True, timestamp()
        for item in context.targets:
            if item.status == "running":
                item.status, item.finished_at = "interrupted", timestamp()
        console.print("\nSession cancelled.")
        if any(item.started_at for item in context.targets):
            try:
                if auto is not None or ask(questionary.confirm("Export a report with the results collected so far?", default=True)):
                    export_session(context, console, prompt=False, confirm_export=False)
            except (KeyboardInterrupt, EOFError):
                console.print("Report export cancelled.")
            except (OSError, ValueError) as exc:
                console.print(f"Unable to save the partial report: {exc}", markup=False)
        return 130
    except (OSError, ValueError) as exc:
        console.print(f"Unable to complete the session: {exc}", markup=False)
        return 2


def review_edge_config(filename, report_format, console):
    """A local report takes no target and never enters the scan runner."""
    from .edge_config import read_edge_config

    context = ScanContext(settings={"mode": "edge_config", "output_format": report_format})
    try:
        edge = read_edge_config(path_value(filename))
        context.finished_at = timestamp()
        context.targets.append(TargetContext(
            target="CloudFront", status="completed", started_at=context.started_at,
            finished_at=context.finished_at, baseline={"edge_config": edge},
        ))
        table = Table(title="Offline configuration review", show_header=False)
        table.add_column("Component")
        table.add_column("Configuration")
        table.add_row("CDN", edge.provider)
        table.add_row("Distribution", "Enabled" if edge.distribution_enabled else "Disabled")
        table.add_row("AWS WAF WebACLId", edge.web_acl)
        table.add_row("Cache behaviors", str(edge.cache_behaviors))
        for title, count in (("CloudFront Functions", edge.function_associations),
                             ("Lambda@Edge", edge.lambda_associations)):
            table.add_row(title, "Unknown" if count is None else f"{count} association{'s' if count != 1 else ''}")
        console.print(table)
        console.print("Local export only. Live WAF enforcement has not been verified.")
        return export_session(context, console, prompt=False, confirm_export=False)
    except (OSError, ValueError) as exc:
        console.print(f"Cannot complete configuration review: {exc}", markup=False)
        return 2


def start_main(argv, console):
    parser = MinimalArgumentParser(
        prog="recoongan start",
        description=START_HELP,
    )
    parser.add_argument("target", nargs="?")
    parser.add_argument("--auto", action="store_true")
    parser.add_argument("--targets-file", nargs="?", const="", default=None)
    parser.add_argument("--edge-config", metavar="FILE")
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--timeout", type=positive_float)
    parser.add_argument("--wordlist", "--discover-paths")
    parser.add_argument("-x", "--extensions", type=extension_list)
    parser.add_argument("--depth", type=depth_int)
    parser.add_argument("--rate", type=positive_float)
    parser.add_argument("--detect-edge", "--waf-intel", dest="edge_waf", action="store_true")
    parser.add_argument("--cve", action="store_true")
    parser.add_argument("--cve-offline", action="store_true")
    parser.add_argument("--cve-nvd", action="store_true")
    parser.add_argument("--cve-cache")
    parser.add_argument("--cve-timeout", type=positive_float)
    parser.add_argument("--format", "--output-format", dest="report_format",
                        choices=("pdf", "json"), default="pdf")
    args = parser.parse_args(argv)
    if args.edge_config is not None:
        if (args.target is not None or args.targets_file is not None or args.insecure
                or args.timeout is not None or args.wordlist is not None or args.extensions is not None
                or args.depth is not None or args.rate is not None or args.edge_waf
                or args.cve or args.cve_offline
                or args.cve_nvd or args.cve_cache is not None or args.cve_timeout is not None):
            parser.error("Use --edge-config on its own or with --format pdf or json.")
        return review_edge_config(args.edge_config, args.report_format, console)
    if args.target is not None and args.targets_file is not None:
        parser.error("Use either target or --targets-file, not both.")
    return run_start(console, args.target, targets_file=args.targets_file,
                     auto=AutoOptions(timeout=args.timeout or 10.0, insecure=args.insecure,
                                      wordlist=args.wordlist, extensions=args.extensions or (),
                                      depth=args.depth or 0, rate=args.rate,
                                      cve=True, cve_offline=args.cve_offline,
                                      cve_cache=args.cve_cache, cve_timeout=args.cve_timeout or 5.0,
                                      cve_nvd=args.cve_nvd, report_format=args.report_format))
