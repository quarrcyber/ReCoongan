"""Automatic start and the internal, step-by-step session interface."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import inspect
import re
import sys
import tempfile
import time
from urllib.parse import urlsplit

import httpx
from rich.markup import escape

from .branding import print_recoongan_banner
from .cli import (
    START_HELP,
    MinimalArgumentParser,
    ask,
    depth_int,
    extension_list,
    path_value,
    positive_float,
    read_targets,
    validate_target,
)
from .edge_waf_fingerprint import fingerprint_edge_waf
from .network import is_certificate_error, normalize_url
from .reporting import (
    print_edge_waf_fingerprint,
    render_session_summary,
    write_json_report,
)
from .scan_context import ScanContext, StepResult, TargetContext, normalize, timestamp
from .step_runner import StepRunner
from .ui import (
    C_HIGH,
    C_LOW,
    C_MEDIUM,
    C_MUTED,
    C_PRIMARY,
    C_SUCCESS,
    C_TEXT,
    create_progress,
    make_kv_table,
    make_table,
    render_module_header,
    render_muted_note,
    render_phase_header,
    safe,
)
from .wordlist_picker import auto_wordlist, pick_wordlist, resolve_local_file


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
    report_format: str | None = None


STEPS = (
    ("redirects", "HTTP Redirect Chain", "--show-redirects", "Inspect the redirects from the initial request."),
    ("cookies", "Cookie Security Analysis", "--check-cookies", "Check Secure, HttpOnly and SameSite attributes."),
    ("http", "HTTP Intelligence", "--http-intel", "Identify technology hints, APIs and authentication indicators."),
    ("tls", "TLS & Certificate Inspection", "--check-tls", "Inspect certificates and validate trust, even with --insecure."),
    ("dns", "DNS & Infrastructure Discovery", "--dns --dns-records", "Enumerate subdomains, resolve hostnames and query DNS/RDAP records."),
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
    return TargetContext(
        target,
        steps=[
            *[StepResult(key, title, flags) for key, title, flags, _ in definitions],
            StepResult("wordlist", "Active Path Discovery (Wordlist Scan)", "--discover-paths", phase=2),
        ],
    )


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
        source = ask(
            questionary.select(
                "How would you like to enter targets?",
                choices=[
                    questionary.Choice("A single URL / domain / IP address", "single"),
                    questionary.Choice("A targets.txt file with one target per line", "file"),
                ],
            )
        )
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


def _instantiate_runner(runner_factory, context, *, timeout, insecure, console, mode):
    """Pass console and mode when supported while preserving custom test runner factories."""
    try:
        sig = inspect.signature(runner_factory)
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        kwargs = dict(timeout=timeout, insecure=insecure)
        if accepts_var_kw or "console" in sig.parameters:
            kwargs["console"] = console
        if accepts_var_kw or "mode" in sig.parameters:
            kwargs["mode"] = mode
        return runner_factory(context, **kwargs)
    except (TypeError, ValueError):
        return runner_factory(context, timeout=timeout, insecure=insecure)


def _supports_deferred_render(runner) -> bool:
    if not hasattr(runner, "render_step"):
        return False
    try:
        sig = inspect.signature(runner.execute)
        return "defer_output" in sig.parameters
    except (TypeError, ValueError):
        return False


def run_step(runner, step, console, *, module_number: int | None = None, **options):
    step.status, step.started_at = "running", timestamp()
    step_t0 = time.perf_counter()
    deferred = _supports_deferred_render(runner)

    try:
        with create_progress(console, know_total=True) as prog:
            label = f"{module_number:02d} / {step.title}" if module_number is not None else step.title
            task_id = prog.add_task(label, total=None)

            def progress(completed, total, current):
                prog.update(
                    task_id,
                    completed=completed,
                    total=total if total and total > 0 else None,
                    description=f"{label}",
                )

            exec_kwargs = dict(options)
            try:
                sig = inspect.signature(runner.execute)
                has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                if "progress" in sig.parameters or has_kw:
                    exec_kwargs["progress"] = progress
                if deferred:
                    exec_kwargs["defer_output"] = True
            except (TypeError, ValueError):
                exec_kwargs["progress"] = progress

            runner.execute(step, **exec_kwargs)

        if step.status == "running":
            step.status = "completed"
    except (KeyboardInterrupt, EOFError):
        step.status = "interrupted"
        step.finished_at = timestamp()
        elapsed = time.perf_counter() - step_t0
        render_module_header(console, module_number, step.title, status=step.status, meta=f"{elapsed:.2f}s")
        if deferred:
            runner.render_step(step)
        raise
    except (httpx.HTTPError, OSError, ValueError) as exc:
        step.status, step.note = "failed", str(exc)
    except Exception as exc:
        step.status, step.note = "failed", f"{type(exc).__name__}: {exc}"
    finally:
        if step.finished_at is None:
            step.finished_at = timestamp()

    elapsed = time.perf_counter() - step_t0
    meta_parts = [f"{elapsed:.2f}s"]
    if step.note and step.status != "completed":
        meta_parts.append(step.note)
    render_module_header(
        console,
        module_number,
        step.title,
        status=step.status,
        meta=" · ".join(meta_parts),
    )
    if deferred:
        runner.render_step(step)


def run_target(
    context,
    console,
    *,
    timeout,
    insecure,
    runner_factory=StepRunner,
    auto=None,
    wordlist_path=None,
    cve_offline=False,
    cve_cache=None,
    cve_timeout=5.0,
    cve_nvd=False,
):
    context.started_at, context.status = timestamp(), "running"
    mode_label = "Automated Reconnaissance" if auto is not None else "Guided Step-by-Step"
    runner = _instantiate_runner(
        runner_factory,
        context,
        timeout=timeout,
        insecure=insecure,
        console=console,
        mode=mode_label,
    )
    try:
        with create_progress(console, know_total=False) as prog:
            prog.add_task(f"Connecting to {context.target}", total=None)
            runner.initialize()
    except (httpx.HTTPError, OSError, ValueError) as exc:
        context.status, context.error, context.finished_at = "failed", str(exc), timestamp()
        console.print(f"\n  [{C_HIGH}]× Target connection failed:[/{C_HIGH}] [{C_TEXT}]{safe(exc, single_line=True)}[/{C_TEXT}]")
        if is_certificate_error(exc):
            console.print(
                f"  [{C_MEDIUM}]![/{C_MEDIUM}] [{C_LOW}]Certificate verification failed. "
                f"Rerun with --insecure to inspect a self-signed or expired certificate.[/{C_LOW}]"
            )
        return

    if auto is None:
        import questionary
        from .menu import numeric_validator

    descriptions = {key: description for key, _, _, description in [*STEPS, CVE_STEP]}
    # Module 01 is HTTP Security Headers (rendered during initialize); Phase 1 modules continue from 02.
    mod_num = 1
    for step in context.steps:
        if step.key == "wordlist":
            break
        mod_num += 1
        if auto is None:
            render_module_header(console, mod_num, step.title, meta=step.flags)
            render_muted_note(console, descriptions[step.key])
            if not ask(
                questionary.select(
                    "Run this module?",
                    choices=[
                        questionary.Choice("Run this module", True),
                        questionary.Choice("Skip", False),
                    ],
                )
            ):
                step.status, step.note = "skipped", "Skipped by user."
                step.finished_at = timestamp()
                render_module_header(console, mod_num, step.title, status="skipped")
            elif step.key == "cve":
                run_step(
                    runner,
                    step,
                    console,
                    module_number=mod_num,
                    offline=cve_offline,
                    cache_path=cve_cache,
                    timeout=cve_timeout,
                    use_nvd=cve_nvd,
                )
            else:
                run_step(runner, step, console, module_number=mod_num)
        elif step.key == "cve":
            run_step(
                runner,
                step,
                console,
                module_number=mod_num,
                offline=cve_offline,
                cache_path=cve_cache,
                timeout=cve_timeout,
                use_nvd=cve_nvd,
            )
        else:
            run_step(runner, step, console, module_number=mod_num)

        if step.key == "http":
            edge_waf_info = fingerprint_edge_waf(
                context,
                response=getattr(runner, "response", None),
            )
            context.baseline["edge_waf_fingerprint"] = edge_waf_info
            if step.status == "completed":
                step.data["edge_waf_fingerprint"] = edge_waf_info
            print_edge_waf_fingerprint(edge_waf_info, target_console=console)

    render_phase_header(console, 2, "ACTIVE DISCOVERY")
    mod_num += 1
    step = context.steps[-1]
    if auto is not None:
        wl_label = Path(wordlist_path).name if wordlist_path else "embedded default list"
        run_step(
            runner,
            step,
            console,
            module_number=mod_num,
            path=wordlist_path,
            extensions=auto.extensions,
            depth=auto.depth,
            rate=auto.rate,
        )
        found_cnt = len(step.data.get("wordlist_results", []))
        tested_cnt = step.data.get("candidate_count", 0)
        render_muted_note(console, f"Wordlist: {wl_label} · {tested_cnt:,} candidates probed · {found_cnt} active path(s) discovered")
        context.status = "completed_with_errors" if any(s.status == "failed" for s in context.steps) else "completed"
        context.finished_at = timestamp()
        return

    render_muted_note(console, "Active path discovery probes up to 50,000 wordlist entries against the target.")
    if ask(questionary.confirm("Run active wordlist scan?", default=False)):
        path = pick_wordlist(console)
    else:
        path = None
    if path is None:
        step.status, step.note = "skipped", "Skipped by user."
        step.finished_at = timestamp()
        render_module_header(console, mod_num, step.title, status="skipped")
    else:
        extensions = ask(
            questionary.text(
                "Extensions (-x, comma-separated; empty for none):",
                default="",
                validate=lambda value: True if not value.strip() else numeric_validator(extension_list)(value),
            )
        )
        depth = ask(
            questionary.text("Recursion depth (--depth, 0 to 3):", default="0", validate=numeric_validator(depth_int))
        )
        rate = ask(
            questionary.text(
                "Rate limit (--rate, RPS; empty for unlimited):",
                default="",
                validate=lambda value: True if not value.strip() else numeric_validator(positive_float)(value),
            )
        )
        run_step(
            runner,
            step,
            console,
            module_number=mod_num,
            path=path,
            extensions=extension_list(extensions) if extensions.strip() else (),
            depth=depth_int(depth),
            rate=positive_float(rate) if rate.strip() else None,
        )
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
    """Ask whether to export a report, then choose PDF or JSON."""
    if confirm_export and (prompt or (sys.stdin.isatty() and sys.stdout.isatty())):
        import questionary

        should_export = ask(questionary.confirm("Do you want to export a report?", default=True))
        if not should_export:
            return None
        if isinstance(should_export, str) and should_export in {"pdf", "json", "skip"}:
            return None if should_export == "skip" else should_export
        return ask(
            questionary.select(
                "Select report format:",
                choices=[
                    questionary.Choice("1. PDF", "pdf"),
                    questionary.Choice("2. JSON", "json"),
                ],
            )
        )
    return "pdf"


def export_session(context, console, *, prompt=True, confirm_export=True, report_format=None):
    report_format = report_format or context.settings.get("output_format")
    if report_format not in {"pdf", "json", None}:
        raise ValueError(f"Unsupported report format: {report_format}")
    report_format = report_format or choose_report_format(prompt=prompt, confirm_export=confirm_export)
    if report_format is None:
        console.print(f"  [{C_LOW}]– Report export skipped.[/{C_LOW}]")
        return 0
    if prompt:
        import questionary

    if report_format == "json":
        path = default_json_path(context)
        if prompt:
            path = path_value(
                ask(questionary.path("JSON output file:", default=str(path), validate=validate_json_path))
            )
        data = context.to_dict()
        try:
            write_json_report(data, str(path), overwrite=False)
        except OSError as exc:
            console.print(f"  [{C_MEDIUM}]! Cannot write requested JSON report:[/{C_MEDIUM}] {safe(exc, single_line=True)}")
            path = Path(tempfile.mkdtemp(prefix="recoongan-recovery-")) / "report.json"
            write_json_report(data, str(path), overwrite=False)
            console.print(f"  [{C_SUCCESS}]✓ Recovered JSON report:[/{C_SUCCESS}] [{C_TEXT}]{escape(str(path))}[/{C_TEXT}]")
            return 2
        console.print(f"  [{C_SUCCESS}]✓ JSON report:[/{C_SUCCESS}] [{C_TEXT}]{escape(str(path.resolve()))}[/{C_TEXT}]")
        return 0

    from .pdf_report import discover_templates, generate_pdf_report

    path = default_report_path(context)
    template = None
    if prompt:
        templates = discover_templates()
        if len(templates) > 1:
            template = ask(
                questionary.select(
                    "Report template:",
                    choices=[questionary.Choice(item.stem, item) for item in templates],
                )
            )
        path = path_value(ask(questionary.path("PDF output file:", default=str(path), validate=validate_pdf_path)))
    try:
        result = generate_pdf_report(context, path, template=template)
    except OSError as exc:
        console.print(f"  [{C_MEDIUM}]! Cannot write requested destination:[/{C_MEDIUM}] {safe(exc, single_line=True)}")
        recovery = Path(tempfile.mkdtemp(prefix="recoongan-recovery-")) / "report.pdf"
        result = generate_pdf_report(context, recovery, template=template)

    console.print(f"  [{C_SUCCESS}]✓ HTML report:[/{C_SUCCESS}] [{C_TEXT}]{escape(str(result.html_path.resolve()))}[/{C_TEXT}]")
    if result.pdf_path:
        console.print(f"  [{C_SUCCESS}]✓ PDF report:[/{C_SUCCESS}]  [{C_TEXT}]{escape(str(result.pdf_path.resolve()))}[/{C_TEXT}]")
        return 0

    console.print(f"  [{C_MEDIUM}]! PDF export unavailable:[/{C_MEDIUM}] [{C_LOW}]{safe(result.error, single_line=True)}[/{C_LOW}]")
    render_muted_note(console, "Your scan data is preserved in the HTML report. Open it in a browser to print or save as PDF.")
    render_muted_note(console, f'Install PDF support: "{sys.executable}" -m pip install "playwright>=1.50,<2" && "{sys.executable}" -m playwright install chromium')
    return 2


def _summarize_target_metrics(item_dict: dict) -> dict:
    data = dict(item_dict.get("baseline", {}))
    for step in item_dict.get("steps", []):
        if isinstance(step.get("data"), dict):
            data.update(step["data"])

    steps = item_dict.get("steps", [])
    baseline_done = 1 if item_dict.get("baseline") else 0
    completed = baseline_done + sum(1 for s in steps if s.get("status") == "completed")
    failed = sum(1 for s in steps if s.get("status") == "failed")
    skipped = sum(1 for s in steps if s.get("status") in {"skipped", "not_applicable", "blocked", "pending"})

    ips = {
        ip
        for res in data.get("dns_resolutions", [])
        for ip in (res.get("ipv4_addresses", []) + res.get("ipv6_addresses", []))
    }
    hostnames = {c.get("hostname") for c in data.get("hostname_candidates", []) if isinstance(c, dict) and c.get("hostname")}
    if not hostnames and item_dict.get("target"):
        parsed_h = urlsplit(normalize_url(item_dict["target"])).hostname
        if parsed_h:
            hostnames.add(parsed_h)

    services = sum(1 for p in data.get("service_probes", []) if isinstance(p, dict) and p.get("reachable"))
    all_paths = (data.get("content_results") or []) + (data.get("wordlist_results") or [])
    discovered_paths = {
        p.get("url")
        for p in all_paths
        if isinstance(p, dict)
        and p.get("classification") in {"FOUND", "REDIRECT", "PROTECTED"}
        and not p.get("soft_404")
    }

    http_intel = data.get("http_intelligence") or {}
    web_surf = data.get("web_surface") or {}
    dns_intel = data.get("dns_intelligence") or {}
    tls_data = data.get("tls") or {}
    cve_data = data.get("cve_intelligence") or {}
    corr_data = data.get("correlation") or {}

    raw_findings = (
        list(data.get("findings") or [])
        + list(data.get("cookie_findings") or [])
        + list(http_intel.get("findings") or [])
        + list(web_surf.get("findings") or [])
        + list(dns_intel.get("findings") or [])
        + list(tls_data.get("security_findings") or [])
    )

    severities: Counter[str] = Counter()
    actionable_count = 0
    for f in raw_findings:
        if not isinstance(f, dict):
            continue
        st = str(f.get("status") or "").upper()
        if st == "OK":
            continue
        if st in {"INFO", "IGNORED"}:
            severities["INFO"] += 1
            continue
        sev = str(f.get("severity") or "LOW").upper()
        severities[sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "LOW"] += 1
        actionable_count += 1

    # Include passive CVE candidates in severity awareness while counting them honestly.
    for cand in cve_data.get("candidates") or []:
        if not isinstance(cand, dict):
            continue
        c_sev = str(cand.get("severity") or "INFO").upper()
        severities[c_sev if c_sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "INFO"] += 1
        actionable_count += 1

    correlations = len(corr_data.get("relationships") or [])
    return {
        "target": item_dict.get("target", ""),
        "status": item_dict.get("status", "completed"),
        "completed_modules": completed,
        "failed_modules": failed,
        "skipped_modules": skipped,
        "hostnames": len(hostnames),
        "unique_ips": len(ips),
        "reachable_services": services,
        "discovered_paths": len(discovered_paths),
        "findings_count": actionable_count,
        "correlations": correlations,
        "severities": severities,
    }


def print_summary(
    context,
    console,
    *,
    elapsed_seconds: float | None = None,
    report_status: str | None = None,
):
    session = normalize(context)
    summaries = [_summarize_target_metrics(item) for item in session.get("targets", [])]
    if not summaries:
        return
    render_session_summary(
        console,
        targets_summary=summaries,
        elapsed_seconds=elapsed_seconds,
        report_status=report_status,
    )


def run_start(
    console,
    target=None,
    *,
    runner_factory=StepRunner,
    auto=None,
    targets_file=None,
    cve=False,
    cve_offline=False,
    cve_cache=None,
    cve_timeout=5.0,
    cve_nvd=False,
):
    context = ScanContext()
    session_t0 = time.perf_counter()
    print_recoongan_banner(console)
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
            timeout = positive_float(
                ask(questionary.text("Request timeout (seconds):", default="10", validate=numeric_validator(positive_float)))
            )
        else:
            insecure, timeout = auto.insecure, auto.timeout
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
        context.settings = dict(
            timeout=timeout,
            insecure=insecure,
            cve=cve_enabled,
            cve_offline=cve_offline,
            cve_nvd=cve_nvd,
            output_format=auto.report_format if auto is not None else None,
        )
        if auto is not None:
            context.settings.update(
                auto=True,
                wordlist=str(wordlist_path) if wordlist_path else "embedded default list",
                extensions=auto.extensions,
                depth=auto.depth,
                rate=auto.rate,
                cve_cache=cve_cache,
                cve_timeout=cve_timeout,
            )

        for idx, item in enumerate(context.targets, start=1):
            if len(context.targets) > 1:
                render_phase_header(console, idx, f"TARGET {idx}/{len(context.targets)} · {item.target}")
            run_target(
                item,
                console,
                timeout=timeout,
                insecure=insecure,
                runner_factory=runner_factory,
                auto=auto,
                wordlist_path=wordlist_path,
                cve_offline=cve_offline,
                cve_cache=cve_cache,
                cve_timeout=cve_timeout,
                cve_nvd=cve_nvd,
            )

        context.finished_at = timestamp()
        elapsed = time.perf_counter() - session_t0
        fmt_hint = context.settings.get("output_format")
        pending_export = f"[{C_PRIMARY}]Configured ({fmt_hint.upper()})[/{C_PRIMARY}]" if fmt_hint else f"[{C_MUTED}]Interactive prompt below[/{C_MUTED}]"
        print_summary(context, console, elapsed_seconds=elapsed, report_status=pending_export)
        code = export_session(context, console, prompt=auto is None, confirm_export=True)
        return code or (3 if any(t.status in {"failed", "completed_with_errors"} for t in context.targets) else 0)
    except (KeyboardInterrupt, EOFError):
        context.interrupted, context.finished_at = True, timestamp()
        for item in context.targets:
            if item.status == "running":
                item.status, item.finished_at = "interrupted", timestamp()
        console.print(f"\n  [{C_MEDIUM}]! Session interrupted by user.[/{C_MEDIUM}]")
        if any(item.started_at for item in context.targets):
            elapsed = time.perf_counter() - session_t0
            print_summary(context, console, elapsed_seconds=elapsed, report_status=f"[{C_MEDIUM}]Partial session recovery[/{C_MEDIUM}]")
            try:
                if auto is not None or ask(
                    questionary.confirm("Export a report with the results collected so far?", default=True)
                ):
                    export_session(
                        context,
                        console,
                        prompt=False,
                        confirm_export=False,
                        report_format=context.settings.get("output_format") or "pdf",
                    )
            except (KeyboardInterrupt, EOFError):
                console.print(f"  [{C_LOW}]– Report export cancelled.[/{C_LOW}]")
            except (OSError, ValueError) as exc:
                console.print(f"  [{C_HIGH}]× Unable to save partial report:[/{C_HIGH}] {safe(exc, single_line=True)}")
        return 130
    except (OSError, ValueError) as exc:
        console.print(f"  [{C_HIGH}]× Unable to complete session:[/{C_HIGH}] {safe(exc, single_line=True)}")
        return 2


def review_edge_config(filename, report_format, console):
    """A local report takes no target and never enters the scan runner."""
    from .edge_config import read_edge_config

    print_recoongan_banner(console, subtitle="Offline Edge & WAF Configuration Review")
    context = ScanContext(settings={"mode": "edge_config", "output_format": report_format})
    try:
        edge = read_edge_config(path_value(filename))
        context.finished_at = timestamp()
        context.targets.append(
            TargetContext(
                target="CloudFront",
                status="completed",
                started_at=context.started_at,
                finished_at=context.finished_at,
                baseline={"edge_config": edge},
            )
        )
        render_module_header(console, 1, "OFFLINE CONFIGURATION REVIEW", status="completed")
        rows = [
            ("CDN Provider", f"[bold {C_TEXT}]{safe(edge.provider, single_line=True)}[/bold {C_TEXT}]"),
            (
                "Distribution",
                f"[{C_SUCCESS}]✓ Enabled[/{C_SUCCESS}]" if edge.distribution_enabled else f"[{C_LOW}]– Disabled[/{C_LOW}]",
            ),
            (
                "AWS WAF WebACLId",
                f"[{C_SUCCESS}]✓ Declared[/{C_SUCCESS}]"
                if edge.web_acl == "declared"
                else (f"[{C_MEDIUM}]! Empty[/{C_MEDIUM}]" if edge.web_acl == "empty" else f"[{C_LOW}]– Unknown[/{C_LOW}]"),
            ),
            ("Cache Behaviors", str(edge.cache_behaviors)),
        ]
        for title, count in (
            ("CloudFront Functions", edge.function_associations),
            ("Lambda@Edge", edge.lambda_associations),
        ):
            rows.append((title, "Unknown" if count is None else f"{count} association{'s' if count != 1 else ''}"))
        console.print(make_kv_table(rows))
        render_muted_note(console, "Local configuration export only. Live WAF traffic enforcement has not been verified.")
        return export_session(context, console, prompt=False, confirm_export=report_format is None)
    except (OSError, ValueError) as exc:
        console.print(f"  [{C_HIGH}]× Cannot complete configuration review:[/{C_HIGH}] {safe(exc, single_line=True)}")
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
    parser.add_argument("--format", "--output-format", dest="report_format", choices=("pdf", "json"), default=None)
    args = parser.parse_args(argv)
    if args.edge_config is not None:
        if (
            args.target is not None
            or args.targets_file is not None
            or args.insecure
            or args.timeout is not None
            or args.wordlist is not None
            or args.extensions is not None
            or args.depth is not None
            or args.rate is not None
            or args.edge_waf
            or args.cve
            or args.cve_offline
            or args.cve_nvd
            or args.cve_cache is not None
            or args.cve_timeout is not None
        ):
            parser.error("Use --edge-config on its own or with --format pdf or json.")
        return review_edge_config(args.edge_config, args.report_format, console)
    if args.target is not None and args.targets_file is not None:
        parser.error("Use either target or --targets-file, not both.")
    return run_start(
        console,
        args.target,
        targets_file=args.targets_file,
        auto=AutoOptions(
            timeout=args.timeout or 10.0,
            insecure=args.insecure,
            wordlist=args.wordlist,
            extensions=args.extensions or (),
            depth=args.depth or 0,
            rate=args.rate,
            cve=True,
            cve_offline=args.cve_offline,
            cve_cache=args.cve_cache,
            cve_timeout=args.cve_timeout or 5.0,
            cve_nvd=args.cve_nvd,
            report_format=args.report_format,
        ),
    )
