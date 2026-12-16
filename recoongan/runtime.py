"""Small platform adaptations for the CLI, with no import-time side effects."""

import os
import sys


def configure_console() -> None:
    """Keep Unicode paths and captured output readable on Windows terminals."""
    if os.name != "nt":
        return
    for stream in (sys.stdout, sys.stderr):
        # Test runners and embedded callers may supply streams without reconfigure.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
