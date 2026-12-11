"""Core data models for the modular defensive site-audit framework."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from site_checker.client import HttpClient
    from site_checker.config import AuditConfig


class CheckStatus(str, Enum):
    """Execution status of a single audit check."""

    PASSED = "PASSED"
    FAILED = "FAILED"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"


@dataclass(frozen=True)
class LabReference:
    """Pointer to a reference lab in ALL_LABS_SOLUTIONS.md and PortSwigger."""

    report_id: str
    ru_title: str
    en_title: str
    level: str
    url: str
    solutions_doc: str = "ALL_LABS_SOLUTIONS.md"


@dataclass
class AuditContext:
    """Runtime configuration and shared services passed to every check handler."""

    config: "AuditConfig"
    logger: logging.Logger
    client: "HttpClient"
    dry_run: bool = True
    demo_error_target: str | None = None
    strict_unimplemented: bool = False
    project_root: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)

    @property
    def target_url(self) -> str:
        """Return normalized target base URL."""
        return self.config.target.base_url.rstrip("/")

    def should_demo_error(self, check_id: str, topic_slug: str) -> bool:
        """Return True when synthetic error demonstration is requested for this check."""
        if not self.demo_error_target:
            return False
        token = self.demo_error_target.strip().lower()
        return token in (check_id.lower(), topic_slug.lower(), "all")


@dataclass
class CheckResult:
    """Structured outcome returned by a check handler."""

    check_id: str
    topic_slug: str
    status: CheckStatus
    summary: str
    target_endpoint: str = ""
    missing_config: tuple[str, ...] = ()
    code_location: str = ""
    error_location: str = ""
    traceback_text: str = ""
    evidence: dict[str, str] = field(default_factory=dict)


CheckHandler = Callable[[AuditContext, "CheckSpec"], CheckResult]


@dataclass(frozen=True)
class CheckSpec:
    """Metadata, required config paths, and handler binding for one audit check."""

    check_id: str
    topic_slug: str
    verify_focus: str
    expected_defense: str
    required_config: tuple[str, ...]
    lab: LabReference | None
    handler: CheckHandler


@dataclass(frozen=True)
class TopicSpec:
    """Group of checks matching a PortSwigger Web Security Academy topic."""

    slug: str
    site_number: int
    report_block: str | None
    title: str
    site_url: str
    summary: str
    checks: tuple[CheckSpec, ...] = ()
