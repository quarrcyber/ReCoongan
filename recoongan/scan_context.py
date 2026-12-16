"""Serializable session evidence, independent of terminal and report templates."""

from dataclasses import dataclass, field, fields, is_dataclass
from datetime import datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any
from uuid import uuid4


def timestamp() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def tool_version() -> str:
    try:
        return version("recoongan")
    except PackageNotFoundError:
        return "unknown"


def normalize(value: Any) -> Any:
    """Convert scanner dataclasses without losing nested evidence or booleans."""
    if is_dataclass(value):
        # Traverse the evidence once instead of deep-copying the entire session first.
        return {item.name: normalize(getattr(value, item.name)) for item in fields(value)}
    if isinstance(value, dict):
        return {str(key): normalize(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [normalize(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    return value


@dataclass
class StepResult:
    key: str
    title: str
    flags: str
    phase: int = 1
    status: str = "pending"
    started_at: str | None = None
    finished_at: str | None = None
    note: str = ""
    data: dict = field(default_factory=dict)


@dataclass
class TargetContext:
    target: str
    status: str = "pending"
    started_at: str | None = None
    finished_at: str | None = None
    baseline: dict = field(default_factory=dict)
    steps: list[StepResult] = field(default_factory=list)
    error: str | None = None


@dataclass
class ScanContext:
    targets: list[TargetContext] = field(default_factory=list)
    settings: dict = field(default_factory=dict)
    report_id: str = field(default_factory=lambda: "RCN-" + datetime.now().strftime("%Y%m%d-") + uuid4().hex[:8])
    started_at: str = field(default_factory=timestamp)
    finished_at: str | None = None
    version: str = field(default_factory=tool_version)
    interrupted: bool = False
    schema_version: int = 1

    def to_dict(self) -> dict:
        return normalize(self)
