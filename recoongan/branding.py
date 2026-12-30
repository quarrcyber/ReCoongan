"""Compact startup brand header for ReCoongan."""

from __future__ import annotations

from rich.console import Console

from .scan_context import tool_version
from .ui import render_brand_header


RECOONGAN_BANNER = "RECOONGAN  ·  Automated Web Reconnaissance"


def print_recoongan_banner(
    console: Console,
    *,
    subtitle: str = "Automated Web Reconnaissance",
) -> None:
    """Render a clean, compact brand heading instead of a bulky ASCII banner."""
    ver = tool_version()
    render_brand_header(
        console,
        version=None if ver == "unknown" else ver,
        subtitle=subtitle,
    )
