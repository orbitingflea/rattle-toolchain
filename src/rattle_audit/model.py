from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any


class Severity(StrEnum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class Category(StrEnum):
    SOUNDNESS_ESCAPE = "soundness-escape"
    TRUST_BOUNDARY = "trust-boundary"
    TEST_COVERAGE = "test-coverage"
    VERIFICATION_HYGIENE = "verification-hygiene"
    CONFIG = "config"


@dataclass(frozen=True, slots=True)
class Finding:
    """One diagnostic finding reported by rattle-audit."""

    rule: str
    severity: Severity
    category: Category
    path: str
    line: int
    col: int
    subject: str
    message: str
    snippet: str = ""
    allowed_by: str | None = None

    def sort_key(self) -> tuple[str, int, int, str, str]:
        return (self.path, self.line, self.col, self.rule, self.subject)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule": self.rule,
            "severity": str(self.severity),
            "category": str(self.category),
            "path": self.path,
            "line": self.line,
            "col": self.col,
            "subject": self.subject,
            "message": self.message,
        }
        if self.snippet:
            data["snippet"] = self.snippet
        if self.allowed_by is not None:
            data["allowed_by"] = self.allowed_by
        return data


def _match_subject(value: str, pattern: str) -> bool:
    if pattern == "*" or value == pattern:
        return True
    if "*" not in pattern:
        return False
    escaped = pattern.replace("[", "[[]").replace("?", "[?]")
    return fnmatchcase(value, escaped)


@dataclass(frozen=True, slots=True)
class AllowRule:
    """Allowlist entry suppressing matching soundness or trust-boundary findings."""

    rule: str
    subject: str = "*"
    path: str = "*"
    reason: str = ""

    def matches(self, finding: Finding) -> bool:
        return (
            fnmatchcase(finding.rule, self.rule)
            and _match_subject(finding.subject, self.subject)
            and fnmatchcase(finding.path, self.path)
        )

    def label(self) -> str:
        if self.path == "*":
            return f"{self.rule}:{self.subject}"
        return f"{self.rule}:{self.subject}@{self.path}"


@dataclass(frozen=True, slots=True)
class AuditConfig:
    """Configuration controlling audit checks, exclusions, and allowlists."""

    allow: tuple[AllowRule, ...] = ()
    exclude: tuple[str, ...] = (
        ".git",
        ".hg",
        "bazel-*",
        "target",
        "node_modules",
        "__pycache__",
        ".venv",
    )
    check_contracts: bool = False
    check_unsafe_blocks: bool = False
    strict: bool = False
    fail_on_stale_allow: bool = True
    verdict_axioms_paths: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class AuditReport:
    """Complete result of auditing one or more Rattle/AnTT paths."""

    scanned_files: int
    findings: tuple[Finding, ...] = field(default_factory=tuple)
    suppressed: tuple[Finding, ...] = field(default_factory=tuple)
    stale_allows: tuple[AllowRule, ...] = field(default_factory=tuple)

    def active_findings(self, include_info: bool = False) -> tuple[Finding, ...]:
        if include_info:
            return self.findings
        return tuple(f for f in self.findings if f.severity != Severity.INFO)

    def has_blocking(self, strict: bool = False) -> bool:
        for finding in self.findings:
            if finding.severity == Severity.ERROR:
                return True
            if strict and finding.severity == Severity.WARNING:
                return True
        return False

    def counts(self) -> dict[str, int]:
        errors = sum(1 for f in self.findings if f.severity == Severity.ERROR)
        warnings = sum(1 for f in self.findings if f.severity == Severity.WARNING)
        infos = sum(1 for f in self.findings if f.severity == Severity.INFO)
        return {
            "scanned_files": self.scanned_files,
            "errors": errors,
            "warnings": warnings,
            "info": infos,
            "suppressed": len(self.suppressed),
            "stale_allows": len(self.stale_allows),
        }

    def trust_boundary_inventory(self) -> list[dict[str, Any]]:
        all_items = sorted(
            (
                f
                for f in (*self.findings, *self.suppressed)
                if f.category in (Category.SOUNDNESS_ESCAPE, Category.TRUST_BOUNDARY)
            ),
            key=lambda item: item.sort_key(),
        )
        return [item.to_dict() for item in all_items]

    def to_dict(self, include_info: bool = False) -> dict[str, Any]:
        return {
            "summary": self.counts(),
            "findings": [f.to_dict() for f in self.active_findings(include_info=include_info)],
            "suppressed": [f.to_dict() for f in self.suppressed],
            "stale_allows": [
                {
                    "rule": r.rule,
                    "subject": r.subject,
                    "path": r.path,
                    "reason": r.reason,
                }
                for r in self.stale_allows
            ],
            "trust_boundary": self.trust_boundary_inventory(),
        }
