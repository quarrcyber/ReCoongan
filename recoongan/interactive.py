"""Compatibility facade for the guided menu.

The guided menu implementation lives in :mod:`recoongan.menu`. This module
keeps the historical import path stable for the CLI and existing integrations.
"""

from .menu import (
    MODULES,
    PROFILES,
    ScanOutcome,
    ScanPlan,
    ask,
    collect_plan,
    equivalent_command,
    execute_plan,
    numeric_validator,
    parse_args,
    path_value,
    positive_float,
    preview_plan,
    print_summary,
    read_targets,
    run_interactive,
    save_batch_manifest,
    target_arguments,
    validate_report_path,
    validate_target,
    validate_targets_file,
    validate_wordlist,
)

# Existing callers patch ``interactive.questionary`` in menu tests. The
# object is shared with menu.py, so those patches continue to affect prompts.
from . import menu as _menu

questionary = _menu.questionary

__all__ = [
    "MODULES", "PROFILES", "ScanOutcome", "ScanPlan", "ask", "collect_plan",
    "equivalent_command", "execute_plan", "numeric_validator", "parse_args",
    "path_value", "positive_float", "preview_plan", "print_summary", "questionary", "read_targets",
    "run_interactive", "save_batch_manifest", "target_arguments", "validate_report_path",
    "validate_target", "validate_targets_file", "validate_wordlist",
]
