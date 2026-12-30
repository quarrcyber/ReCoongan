"""Centralized Rich theme and reusable CLI presentation components for ReCoongan."""

from __future__ import annotations

import re
from typing import Any, Iterable

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    ProgressColumn,
    SpinnerColumn,
    Task,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.theme import Theme


# =====================================================================
# CENTRALIZED COLOR PALETTE (Respects user's terminal background)
# =====================================================================
C_PRIMARY = "#22D3EE"     # Cyan — Primary accent, module headers, running
C_SECONDARY = "#A78BFA"   # Purple — Secondary accent, phases
C_INFO = "#38BDF8"        # Blue — Informational, high confidence
C_SUCCESS = "#4ADE80"     # Green — Completed, valid checks, HTTP 2xx
C_CRITICAL = "#DC2626"    # Dark Red — Critical severity
C_HIGH = "#F87171"        # Red — High severity, failed status, HTTP 5xx
C_MEDIUM = "#EAB308"      # Yellow — Medium severity, warnings, HTTP 401/403
C_LOW = "#94A3B8"         # Gray — Low severity, skipped, HTTP 404
C_TEXT = "#E2E8F0"        # Light Gray — Primary text
C_MUTED = "#64748B"       # Slate — Secondary text, labels, muted headings
C_SEP = "#334155"         # Dark Slate — Subtle separators & rules

RECOONGAN_THEME = Theme(
    {
        "accent": f"bold {C_PRIMARY}",
        "accent.dim": C_PRIMARY,
        "secondary": f"bold {C_SECONDARY}",
        "info": C_INFO,
        "success": C_SUCCESS,
        "sev.critical": f"bold {C_CRITICAL}",
        "sev.high": f"bold {C_HIGH}",
        "sev.medium": C_MEDIUM,
        "sev.low": C_LOW,
        "sev.info": C_INFO,
        "text.primary": C_TEXT,
        "text.muted": C_MUTED,
        "separator": C_SEP,
    }
)

# Strip non-printable terminal control chars & C1 escapes (keep \t and \n).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def create_console(**kwargs: Any) -> Console:
    """Create a themed Console that respects terminal width and background."""
    kwargs.setdefault("theme", RECOONGAN_THEME)
    kwargs.setdefault("highlight", False)
    return Console(**kwargs)


def sanitize_text(value: Any, *, single_line: bool = False) -> str:
    """Strip unsafe terminal control/escape sequences from untrusted remote strings."""
    if value is None:
        return ""
    text = str(value)
    text = _ANSI_CSI_RE.sub("", text)
    text = _CONTROL_CHARS_RE.sub("", text)
    if single_line:
        text = text.replace("\r", " ").replace("\n", " ").strip()
    return text


def safe(value: Any, *, single_line: bool = False) -> str:
    """Sanitize and escape untrusted text for safe Rich markup rendering."""
    return escape(sanitize_text(value, single_line=single_line))


def format_bytes(num_bytes: int | str | None) -> str:
    """Format byte counts compactly while preserving exactness for small payloads."""
    if num_bytes is None:
        return "–"
    if isinstance(num_bytes, str):
        stripped = num_bytes.strip()
        if not stripped or stripped.lower() == "not provided":
            return "–"
        if not stripped.isdigit():
            return sanitize_text(stripped, single_line=True)
        num_bytes = int(stripped)
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


# =====================================================================
# SEMANTIC INDICATORS (Distinct: Execution vs Severity vs Confidence vs HTTP)
# =====================================================================
EXEC_STATUS_MAP: dict[str, tuple[str, str, str]] = {
    "completed": ("✓", "Completed", C_SUCCESS),
    "running": ("●", "Running", C_PRIMARY),
    "completed_with_errors": ("!", "Warning", C_MEDIUM),
    "warning": ("!", "Warning", C_MEDIUM),
    "partial": ("!", "Warning", C_MEDIUM),
    "blocked": ("!", "Warning", C_MEDIUM),
    "interrupted": ("!", "Interrupted", C_MEDIUM),
    "failed": ("×", "Failed", C_HIGH),
    "skipped": ("–", "Skipped", C_LOW),
    "not_applicable": ("–", "Skipped", C_LOW),
    "pending": ("–", "Skipped", C_LOW),
}


def format_exec_status(status: str) -> str:
    """Standardized execution status badge (✓ Completed, ● Running, ! Warning, × Failed, – Skipped)."""
    key = sanitize_text(status, single_line=True).lower()
    symbol, label, color = EXEC_STATUS_MAP.get(key, ("–", status.capitalize() or "Skipped", C_LOW))
    return f"[{color}]{symbol} {escape(label)}[/{color}]"


def severity_color(severity: str | None) -> str:
    sev = (severity or "").strip().upper()
    if sev == "CRITICAL":
        return f"bold {C_CRITICAL}"
    if sev == "HIGH":
        return f"bold {C_HIGH}"
    if sev == "MEDIUM":
        return C_MEDIUM
    if sev == "LOW":
        return C_LOW
    if sev == "INFO":
        return C_INFO
    return C_MUTED


def severity_rank(severity: str | None) -> int:
    sev = (severity or "").strip().upper()
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(sev, 5)


def format_severity(severity: str | None) -> str:
    sev = sanitize_text(severity or "INFO", single_line=True).upper()
    col = severity_color(sev)
    return f"[{col}]{escape(sev)}[/{col}]"


def format_confidence(confidence: str | int | float | None, level: str | None = None) -> str:
    """Distinct confidence styling (Blue/Purple/Slate — never red like HIGH severity)."""
    if isinstance(confidence, (int, float)):
        lvl = (level or ("High" if confidence >= 70 else "Medium" if confidence >= 40 else "Low")).upper()
        col = C_INFO if lvl == "HIGH" else (C_SECONDARY if lvl == "MEDIUM" else C_MUTED)
        return f"[{col}]{int(confidence)}% {escape(lvl.capitalize())}[/{col}]"

    raw = sanitize_text(confidence or "low", single_line=True).upper()
    if raw == "HIGH":
        return f"[{C_INFO}]High[/{C_INFO}]"
    if raw == "MEDIUM":
        return f"[{C_SECONDARY}]Medium[/{C_SECONDARY}]"
    return f"[{C_MUTED}]{escape(raw.capitalize() if raw else 'Low')}[/{C_MUTED}]"


def format_check_status(status: str | None) -> str:
    st = sanitize_text(status or "", single_line=True).upper()
    if st in {"OK", "PASS", "VALID", "VERIFIED", "RESOLVED", "YES"}:
        return f"[{C_SUCCESS}]✓ {escape(st)}[/{C_SUCCESS}]"
    if st in {"WEAK", "WARNING", "POTENTIAL", "PROTECTED"}:
        return f"[{C_MEDIUM}]! {escape(st)}[/{C_MEDIUM}]"
    if st in {"MISSING", "FAIL", "INVALID", "EXPIRED"}:
        return f"[{C_HIGH}]× {escape(st)}[/{C_HIGH}]"
    if st in {"IGNORED", "INFO", "NOT_CHECKED", "UNRESOLVED", "NO"}:
        return f"[{C_LOW}]– {escape(st)}[/{C_LOW}]"
    return f"[{C_TEXT}]{escape(st or '–')}[/{C_TEXT}]"


def http_status_color(status_code: int | None) -> str:
    if status_code is None:
        return C_MUTED
    if 200 <= status_code < 300:
        return C_SUCCESS
    if 300 <= status_code < 400:
        return C_PRIMARY
    if status_code in {401, 403}:
        return C_MEDIUM
    if status_code == 404:
        return C_MUTED
    if 400 <= status_code < 500:
        return C_MEDIUM
    if status_code >= 500:
        return C_HIGH
    return C_TEXT


def format_http_status(status_code: int | None) -> str:
    if status_code is None:
        return f"[{C_MUTED}]ERR[/{C_MUTED}]"
    col = http_status_color(status_code)
    return f"[bold {col}]{status_code}[/bold {col}]"


def grade_color(grade: str) -> str:
    g = (grade or "F").strip().upper()
    if g in {"A", "B"}:
        return C_SUCCESS
    if g == "C":
        return C_MEDIUM
    if g == "D":
        return C_MEDIUM
    return C_HIGH


# =====================================================================
# HEADINGS, PHASES, TABLES & KEY-VALUE GRIDS
# =====================================================================
def render_brand_header(
    console: Console,
    *,
    version: str | None = None,
    subtitle: str = "Automated Web Reconnaissance",
) -> None:
    """Render a compact, modern brand heading without bulky ASCII art."""
    ver_text = f" v{sanitize_text(version, single_line=True)}" if version else ""
    line = Text()
    line.append("RECOONGAN", style=f"bold {C_PRIMARY}")
    if ver_text:
        line.append(ver_text, style=C_MUTED)
    line.append("  ·  ", style=C_SEP)
    line.append(subtitle, style=C_TEXT)
    console.print()
    console.print(line)
    console.print(Rule(style=C_SEP))


def render_startup_context(
    console: Console,
    *,
    target: str,
    mode: str | None = None,
    status_code: int | None = None,
    final_url: str | None = None,
    protocol: str | None = None,
    cert_status: str | None = None,
    notes: Iterable[str] = (),
) -> None:
    """Render compact startup target & transport context."""
    rows: list[tuple[str, str]] = [
        ("Target", f"[bold {C_TEXT}]{safe(target, single_line=True)}[/bold {C_TEXT}]"),
    ]
    if mode:
        rows.append(("Mode", f"[{C_SECONDARY}]{safe(mode, single_line=True)}[/{C_SECONDARY}]"))
    if status_code is not None:
        status_part = format_http_status(status_code)
        if final_url and sanitize_text(final_url) != sanitize_text(target):
            status_part += f"  [{C_MUTED}]→[/{C_MUTED}]  [{C_TEXT}]{safe(final_url, single_line=True)}[/{C_TEXT}]"
        rows.append(("HTTP Status", status_part))
    elif final_url and sanitize_text(final_url) != sanitize_text(target):
        rows.append(("Final URL", f"[{C_TEXT}]{safe(final_url, single_line=True)}[/{C_TEXT}]"))
    if protocol:
        rows.append(("Protocol", protocol))
    if cert_status:
        rows.append(("Certificate", cert_status))

    console.print(make_kv_table(rows))
    for note in notes:
        if note:
            console.print(f"  [{C_MEDIUM}]![/{C_MEDIUM}] [{C_LOW}]{safe(note, single_line=True)}[/{C_LOW}]")


def render_phase_header(console: Console, number: int | None, name: str) -> None:
    """Render a clean phase boundary (e.g., PHASE 01 / RECONNAISSANCE)."""
    label = f"PHASE {number:02d} / {name.upper()}" if number is not None else name.upper()
    console.print()
    console.print(
        Rule(
            title=f"[bold {C_SECONDARY}]{escape(label)}[/bold {C_SECONDARY}]",
            style=C_SEP,
            align="left",
        )
    )


def render_module_header(
    console: Console,
    index: int | None,
    title: str,
    *,
    status: str | None = None,
    meta: str | None = None,
) -> None:
    """Render a compact numbered module header: `01 / HTTP SECURITY HEADERS`."""
    prefix = f"{index:02d} / " if index is not None else ""
    heading = f"[bold {C_PRIMARY}]{escape(prefix + title.upper())}[/bold {C_PRIMARY}]"
    parts = [heading]
    if status:
        parts.append(format_exec_status(status))
    if meta:
        parts.append(f"[{C_MUTED}]{safe(meta, single_line=True)}[/{C_MUTED}]")
    console.print()
    console.print("  ".join(parts))


def make_table(
    *columns: tuple[str, dict[str, Any]] | str,
    show_header: bool = True,
    expand: bool = False,
) -> Table:
    """Build a minimal, borderless-vertical professional table."""
    table = Table(
        box=box.SIMPLE_HEAD if show_header else None,
        border_style=C_SEP,
        header_style=f"bold {C_MUTED}",
        show_header=show_header,
        show_edge=False,
        pad_edge=False,
        padding=(0, 1),
        collapse_padding=False,
        expand=expand,
    )
    for col in columns:
        if isinstance(col, str):
            table.add_column(col, overflow="fold", style=C_TEXT)
        else:
            name, opts = col
            col_opts = dict(opts)
            col_opts.setdefault("overflow", "fold")
            col_opts.setdefault("style", C_TEXT)
            table.add_column(name, **col_opts)
    return table


def make_kv_table(rows: Iterable[tuple[str, str]], *, key_width: int | None = 18) -> Table:
    """Build a clean, compact two-column key-value grid with no borders."""
    grid = Table.grid(padding=(0, 2))
    grid.add_column("Key", style=C_MUTED, no_wrap=True, width=key_width)
    grid.add_column("Value", style=C_TEXT, overflow="fold")
    for key, val in rows:
        grid.add_row(escape(str(key)), val)
    return grid


def render_bar(value: float, maximum: float, *, width: int = 18, fill_color: str = C_PRIMARY) -> str:
    """Render a compact horizontal bar using clean terminal block characters."""
    if maximum <= 0:
        filled = 0
    else:
        ratio = max(0.0, min(1.0, value / maximum))
        filled = int(round(ratio * width))
    empty = max(0, width - filled)
    bar_fill = f"[{fill_color}]{'━' * filled}[/{fill_color}]" if filled else ""
    bar_empty = f"[{C_SEP}]{'─' * empty}[/{C_SEP}]" if empty else ""
    return bar_fill + bar_empty


def render_muted_note(console: Console, message: str, *, prefix: str = "–") -> None:
    console.print(f"  [{C_MUTED}]{escape(prefix)} {safe(message, single_line=True)}[/{C_MUTED}]")


# =====================================================================
# PROGRESS INDICATORS (Accurate live metrics, transient cleanup)
# =====================================================================
class _ThroughputColumn(ProgressColumn):
    """Display accurate processing speed (items/s) only when speed is measurable."""

    def render(self, task: Task) -> Text:
        speed = task.finished_speed or task.speed
        if speed is None or speed <= 0:
            return Text("", style=C_MUTED)
        return Text(f"{speed:,.1f}/s", style=C_MUTED)


class _FoundColumn(ProgressColumn):
    """Display live detection count only when tracked in task.fields['found']."""

    def render(self, task: Task) -> Text:
        found = task.fields.get("found")
        if found is None:
            return Text("", style=C_MUTED)
        color = C_SUCCESS if found > 0 else C_MUTED
        return Text(f"found:{found}", style=color)


def create_progress(console: Console, *, know_total: bool = True) -> Progress:
    """Create a transient, single-line cyan Rich Progress bar that never overlaps results."""
    cols: list[ProgressColumn] = [
        SpinnerColumn("dots", style=C_PRIMARY),
        TextColumn(f"[{C_PRIMARY}]●[/{C_PRIMARY}] [bold {C_TEXT}]{{task.description}}[/bold {C_TEXT}]"),
    ]
    if know_total:
        cols.extend(
            [
                BarColumn(bar_width=22, style=C_SEP, complete_style=C_PRIMARY, finished_style=C_SUCCESS),
                MofNCompleteColumn(),
                TaskProgressColumn(),
                _FoundColumn(),
                _ThroughputColumn(),
                TimeElapsedColumn(),
                TimeRemainingColumn(compact=True, elapsed_when_finished=False),
            ]
        )
    else:
        cols.extend([_FoundColumn(), TimeElapsedColumn()])
    return Progress(*cols, console=console, transient=True, expand=False)
