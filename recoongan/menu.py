"""Guided terminal UI that translates selections into the existing CLI parser."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
import re
import os
import shlex
from uuid import uuid4
from typing import Callable
from urllib.parse import urlsplit

import questionary
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .branding import print_recoongan_banner
from .ui import (
    C_HIGH,
    C_LOW,
    C_MEDIUM,
    C_MUTED,
    C_PRIMARY,
    C_SUCCESS,
    C_TEXT,
    format_exec_status,
    format_http_status,
    grade_color,
    make_kv_table,
    make_table,
    render_muted_note,
    render_phase_header,
    safe,
)
from .cli import (
    ask, parse_args, path_value, positive_float, positive_int, read_targets,
    validate_target, wordlist_limit_int,
)
from .network import normalize_url
from .reporting import write_json_report
from .scan_context import ScanContext, TargetContext, StepResult, timestamp


PROFILES = {
    "quick": ("Quick Scan", ["--check-tls", "--http-intel"]),
    "standard": ("Standard Recon", ["--http-intel", "--check-tls", "--dns", "--dns-records",
                                    "--check-services", "--correlate"]),
    "full": ("Full Recon", ["--all", "--cve"]),
    "custom": ("Custom Modules", []),
}
MODULES = (
    ("TLS: certificates, expiration and protocols", "--check-tls"),
    ("HTTP: technology hints and metadata", "--http-intel"),
    ("Edge/WAF: passive CDN, Edge and WAF identification", "--detect-edge"),
    ("Cookies: security attributes", "--check-cookies"),
    ("Redirects: redirect chain", "--show-redirects"),
    ("Web: robots.txt, sitemap.xml, security.txt", "--known-files"),
    ("Web: display sitemap contents", "--show-sitemap"),
    ("Web: display security.txt", "--show-security-txt"),
    ("Web: URLs discovered in public resources", "--show-URL.candidates"),
    ("Web: probe discovered URLs (up to 50)", "--discover-content"),
    ("DNS: resolve the target and discovered hostnames (up to 50)", "--dns"),
    ("DNS: query record types", "--dns-records"),
    ("Services: probe HTTP/80 and HTTPS/443 on hosts (up to 25)", "--check-services"),
    ("Correlation: connect evidence; also runs TLS, DNS and service checks", "--correlate"),
    ("CVE: map observed versions to potential CVEs (passive OSV lookup)", "--cve"),
    ("CVE: enrich potential matches with online NVD 2.0 (Internet required)", "--cve-nvd"),
    ("Paths: discover paths using a wordlist file", "--discover-paths"),
)


@dataclass
class ScanPlan:
    targets: list[str]
    profile: str
    options: list[str]
    report_paths: list[Path] = field(default_factory=list)
    report_format: str | None = None


@dataclass
class ScanOutcome:
    target: str
    exit_code: int
    report: dict | None


def validate_targets_file(value: str) -> bool | str:
    try:
        read_targets(path_value(value))
    except (OSError, ValueError) as exc:
        return str(exc)
    return True


def validate_wordlist(value: str) -> bool | str:
    try:
        path = path_value(value)
        if not path.is_file():
            return "The wordlist file does not exist."
        with path.open("rb") as source:
            source.read(1)
    except OSError as exc:
        return str(exc)
    return True


def numeric_validator(parser: Callable) -> Callable:
    def validate(value: str) -> bool | str:
        try:
            parser(value)
        except argparse.ArgumentTypeError as exc:
            return str(exc)
        return True
    return validate


def validate_report_path(value: str) -> bool | str:
    if not value.strip():
        return "Enter a JSON output file path."
    path = path_value(value)
    if path.exists():
        return "This path already exists; choose a new name to preserve the previous report."
    for parent in path.parents:
        if parent.exists() and not parent.is_dir():
            return "A parent directory path points to an existing file."
    return True


def validate_pdf_path(value: str) -> bool | str:
    if not value.strip():
        return "Enter a PDF output file path."
    path = path_value(value)
    if path.suffix.lower() != ".pdf":
        return "Use a .pdf filename."
    if path.exists() or path.with_suffix(".html").exists():
        return "A report already exists at this path; choose a new name."
    return True


def target_arguments(plan: ScanPlan, index: int) -> list[str]:
    """The preview and execution both use this exact argument list."""
    arguments = [plan.targets[index], *plan.options]
    report_format = plan.report_format or ("json" if plan.report_paths else None)
    if plan.report_paths and report_format == "json":
        arguments.extend(["--save-report", str(plan.report_paths[index])])
    return arguments


def equivalent_command(plan: ScanPlan, index: int, *, shell: str | None = None) -> str:
    shell = shell or ("powershell" if os.name == "nt" else "posix")
    arguments = target_arguments(plan, index)
    if shell == "powershell":
        return ".\\recoongan.cmd " + " ".join("'" + value.replace("'", "''") + "'" for value in arguments)
    return shlex.join(["recoongan", *arguments])


def collect_plan(console: Console) -> ScanPlan:
    console.print("Use arrow keys to navigate, Space to select, Enter to continue, and Ctrl+C to exit.")
    source = ask(questionary.select("How would you like to enter targets?", choices=[
        questionary.Choice("A single URL / domain / IP address", value="single"),
        questionary.Choice("A targets.txt file with one target per line", value="file"),
    ]))
    if source == "single":
        targets = [ask(questionary.text("Target:", validate=validate_target)).strip()]
    else:
        filename = ask(questionary.path("Target file:", validate=validate_targets_file))
        targets = read_targets(path_value(filename))

    profile = ask(questionary.select("Select a scan profile:", choices=[
        questionary.Choice("Quick Scan: HTTP, TLS and security headers", value="quick"),
        questionary.Choice("Standard Recon: HTTP, TLS, DNS, services and correlation", value="standard"),
        questionary.Choice("Full Recon: all safe modules plus passive CVE mapping, excluding wordlist discovery", value="full"),
        questionary.Choice("Custom Modules: select individual modules", value="custom"),
    ]))
    options = list(PROFILES[profile][1])
    if profile == "custom":
        console.print("[dim]HTTP information and security headers are always analyzed.[/dim]")
        options = ask(questionary.checkbox("Select modules:", choices=[
            questionary.Choice(label, value=flag) for label, flag in MODULES
        ]))
    if "--discover-paths" in options:
        filename = ask(questionary.path("Wordlist file:", validate=validate_wordlist))
        options.insert(options.index("--discover-paths") + 1, str(path_value(filename)))
        for label, flag, default, parser in (
            ("Maximum number of paths:", "--wordlist-limit", "500", wordlist_limit_int),
            ("Concurrent requests:", "--concurrency", "10", positive_int),
            ("Maximum rate (requests/second):", "--rate", "5", positive_float),
        ):
            options.extend([flag, ask(questionary.text(label, default=default,
                                                       validate=numeric_validator(parser)))])
    if profile == "full" or "--correlate" in options or "--check-services" in options:
        console.print(
            "[yellow]This profile may query DNS and probe services on discovered hostnames. "
            "Choose Custom Modules if you only need to inspect the target website.[/yellow]"
        )
    timeout = ask(questionary.text("Request timeout (seconds):", default="10",
                                    validate=numeric_validator(positive_float)))
    options.extend(["--timeout", timeout])
    if not ask(questionary.confirm("Follow website redirects?", default=True)):
        options.append("--no-redirect")
    certificate = ask(questionary.select("HTTPS certificate verification:", choices=[
        questionary.Choice("Enable verification (default)", value="verify"),
        questionary.Choice("Skip verification for self-signed / expired certificates (--insecure)", value="insecure"),
    ]))
    if certificate == "insecure":
        options.append("--insecure")
        console.print("[yellow]HTTPS requests remain encrypted, but the server identity is not verified. "
                      "The TLS module still checks and reports certificate issues when enabled.[/yellow]")
    reports = []
    report_format = ask(questionary.select("Export report format:", choices=[
        questionary.Choice("1. PDF", "pdf"),
        questionary.Choice("2. JSON", "json"),
        questionary.Choice("3. Skip report export", "skip"),
    ]))
    # Accept the former yes/no answer while existing callers migrate to the
    # explicit format selector.
    if report_format == "skip":
        report_format = None
    elif isinstance(report_format, bool):
        report_format = "json" if report_format else None
    if report_format in {"json", "pdf"}:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:8]
        suffix = ".pdf" if report_format == "pdf" else ".json"
        if len(targets) == 1:
            filename = ask(questionary.path(
                f"{report_format.upper()} output file:",
                default=str(Path("reports") / f"scan-{stamp}{suffix}"),
                validate=validate_pdf_path if report_format == "pdf" else validate_report_path,
            ))
            reports = [path_value(filename)]
        else:
            directory = path_value(ask(questionary.path("Report directory:", default="reports")))
            folder = directory / f"scan-{stamp}"
            for index, target in enumerate(targets, 1):
                host = urlsplit(normalize_url(target)).hostname or "target"
                slug = re.sub(r"[^a-zA-Z0-9._-]", "_", host)[:60]
                reports.append(folder / f"{index:03d}-{slug}{suffix}")
    return ScanPlan(targets, profile, options, reports, report_format)


def preview_plan(plan: ScanPlan, console: Console) -> None:
    render_phase_header(console, None, "SCAN CONFIGURATION")
    rows: list[tuple[str, str]] = [("Profile", f"[bold {C_TEXT}]{escape(PROFILES[plan.profile][0])}[/bold {C_TEXT}]")]
    for index, target in enumerate(plan.targets, 1):
        rows.append((f"Target {index}", f"[{C_TEXT}]{safe(target, single_line=True)}[/{C_TEXT}]"))
    args = parse_args([plan.targets[0], *plan.options])
    selected = [label for label, flag in MODULES if flag in plan.options]
    rows.append((
        "Modules",
        "All available modules (excluding wordlist discovery)"
        if args.all_modules
        else (escape(", ".join(selected)) or "HTTP and security headers"),
    ))
    rows.append(("Timeout", f"{args.timeout:g}s per request"))
    rows.append(("Redirects", "Do not follow" if args.no_redirect else "Follow"))
    rows.append(("Certificates", "Skip verification (--insecure)" if args.insecure else "Verify"))
    rows.append(("Passive CVE", "NVD + OSV lookup" if args.cve_nvd else ("OSV lookup" if args.cve else "Disabled")))
    rows.append(("Report Format", plan.report_format or "None"))
    if args.wordlist is not None:
        rows.append(("Wordlist", safe(args.wordlist, single_line=True)))
        rows.append((
            "Discovery Limits",
            f"{args.wordlist_limit} paths · {args.concurrency} workers · {args.rate:g} req/s",
        ))
    console.print(make_kv_table(rows))
    for index in range(len(plan.targets)):
        console.print(
            "Equivalent command: " + equivalent_command(plan, index),
            markup=False,
            highlight=False,
            soft_wrap=True,
        )


def execute_plan(plan: ScanPlan, console: Console, runner: Callable) -> list[ScanOutcome]:
    # Reuse argparse validation and defaults; never manufacture a partial Namespace.
    configurations = [parse_args(target_arguments(plan, index)) for index in range(len(plan.targets))]
    outcomes: list[ScanOutcome] = []
    for index, args in enumerate(configurations, 1):
        console.rule(f"Target {index}/{len(configurations)}: {escape(args.target)}")
        captured: list[dict] = []
        try:
            with console.status("Preparing scan...", spinner="dots") as status:
                def update_stage(message: str) -> None:
                    status.update(escape(message))
                    console.print(f"[cyan]{escape(message)}[/cyan]")

                code = runner(args, report_callback=captured.append, stage_callback=update_stage)
        except (KeyboardInterrupt, EOFError):
            outcomes.append(ScanOutcome(args.target, 130, captured[-1] if captured else None))
            break
        outcomes.append(ScanOutcome(args.target, code, captured[-1] if captured else None))
        if code == 130:
            break
    return outcomes


def print_summary(outcomes: list[ScanOutcome], console: Console) -> None:
    render_phase_header(console, None, "SESSION SUMMARY")
    table = make_table(
        ("Target", {"overflow": "fold"}),
        ("Status", {"no_wrap": True}),
        ("HTTP", {"justify": "right", "no_wrap": True}),
        ("Transport", {"no_wrap": True}),
        ("Header Score", {"justify": "right", "no_wrap": True}),
        ("Grade", {"no_wrap": True}),
    )
    state_map = {
        0: "completed",
        1: "warning",
        2: "failed",
        3: "failed",
        130: "interrupted",
    }
    for outcome in outcomes:
        report = outcome.report or {}
        transport = report.get("transport") or {}
        grade_val = str(report.get("grade", "–"))
        g_col = grade_color(grade_val) if grade_val != "–" else C_MUTED
        table.add_row(
            f"[bold {C_TEXT}]{safe(outcome.target, single_line=True)}[/bold {C_TEXT}]",
            format_exec_status(state_map.get(outcome.exit_code, "failed")),
            format_http_status(report.get("status_code")) if report.get("status_code") is not None else f"[{C_MUTED}]–[/{C_MUTED}]",
            safe(str(transport.get("scheme", "–")).upper(), single_line=True),
            str(report.get("score", "–")),
            f"[bold {g_col}]{escape(grade_val)}[/bold {g_col}]",
        )
    console.print(table)
    render_muted_note(console, "Scores and grades evaluate HTTP security headers; they do not establish overall application security.")


def save_batch_manifest(plan: ScanPlan, outcomes: list[ScanOutcome]) -> None:
    """Only describe batch results; the scan engine itself writes target JSON."""
    if plan.report_format not in {None, "json"} or len(plan.targets) < 2 or not plan.report_paths:
        return
    folder = plan.report_paths[0].parent
    entries = []
    for index, outcome in enumerate(outcomes):
        path = plan.report_paths[index]
        filename = path.name if path.is_file() else None
        entries.append({"target": outcome.target, "exit_code": outcome.exit_code, "report": filename})
    write_json_report({
        "created_at": datetime.now().astimezone().isoformat(),
        "profile": plan.profile, "options": plan.options,
        "requested_targets": plan.targets,
        "results": entries, "unprocessed_targets": plan.targets[len(outcomes):],
    }, str(folder / "session.json"))


def _legacy_context(target: str, report: dict, plan: ScanPlan, exit_code: int) -> ScanContext:
    status = "completed" if exit_code == 0 else "failed"
    target_context = TargetContext(
        target=target,
        status=status,
        started_at=timestamp(),
        finished_at=timestamp(),
        baseline=report,
        steps=[StepResult("legacy", "Legacy CLI reconnaissance", "", status=status)],
    )
    return ScanContext(
        targets=[target_context],
        settings={"profile": plan.profile, "options": plan.options, "legacy_menu": True},
    )


def export_pdf_reports(plan: ScanPlan, outcomes: list[ScanOutcome], console: Console) -> int:
    """Render captured legacy scan evidence through the existing PDF pipeline."""
    from .pdf_report import generate_pdf_report

    export_code = 0
    for index, outcome in enumerate(outcomes):
        if index >= len(plan.report_paths) or not outcome.report:
            continue
        path = plan.report_paths[index]
        result = generate_pdf_report(
            _legacy_context(outcome.target, outcome.report, plan, outcome.exit_code), path)
        console.print(f"HTML report: {result.html_path.resolve()}", markup=False)
        if result.pdf_path:
            console.print(f"PDF report: {result.pdf_path.resolve()}", markup=False)
        else:
            export_code = max(export_code, 2)
            console.print(f"PDF export unavailable: {result.error}", markup=False)
            console.print("Your scan data is preserved in the HTML report. Open it in a browser to print or save as PDF.")
            console.print("Install PDF support: python -m pip install 'playwright>=1.50,<2' && python -m playwright install chromium")
    return export_code


def run_interactive(console: Console, runner: Callable) -> int:
    print_recoongan_banner(console)
    try:
        plan = collect_plan(console)
        preview_plan(plan, console)
        if not ask(questionary.confirm("Start the scan with this configuration?", default=True)):
            console.print("Cancelled before sending any requests.")
            return 0
        outcomes = execute_plan(plan, console, runner)
        print_summary(outcomes, console)
        export_code = 0
        if plan.report_format == "pdf":
            export_code = export_pdf_reports(plan, outcomes, console)
        save_batch_manifest(plan, outcomes)
        for path in plan.report_paths:
            if path.is_file():
                console.print(f"[green]Report: {escape(str(path.resolve()))}[/green]")
        if any(outcome.exit_code == 130 for outcome in outcomes):
            return 130
        return max([export_code, *(outcome.exit_code for outcome in outcomes)], default=0)
    except (KeyboardInterrupt, EOFError):
        console.print("\n[yellow]Menu cancelled.[/yellow]")
        return 130
    except (OSError, ValueError) as exc:
        console.print(f"[red]Unable to complete the session: {escape(str(exc))}[/red]")
        return 2
