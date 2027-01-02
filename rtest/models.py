"""Typed domain models for standalone Rattle test discovery and execution."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

BackendName = Literal["native", "native-o3", "interpret", "wasm"]
ExpectedOutcome = Literal["pass", "panics", "ignored"]
ResultStatus = Literal["passed", "failed", "ignored"]

BACKENDS: tuple[BackendName, ...] = ("native", "native-o3", "interpret", "wasm")


class RTestError(RuntimeError):
    """Raised when toolchain resolution, crate setup, or compilation fails."""


@dataclass(frozen=True)
class CrateSpec:
    """Single user crate in a test build graph."""

    name: str
    root: Path
    deps: tuple[str, ...] = ()
    features: tuple[str, ...] = ()
    edition: str | None = None
    env: tuple[tuple[str, str], ...] = ()
    no_debug_assertions: bool = False
    no_std: bool = False


@dataclass(frozen=True)
class TestCase:
    """Single discovered `#[test]` function from `rattle test-list`."""

    __test__ = False
    test_id: str
    name: str
    expected: ExpectedOutcome
    expected_panic_hex: str = ""

    @property
    def expected_panic_bytes(self) -> bytes:
        return (
            bytes.fromhex(self.expected_panic_hex) if self.expected_panic_hex else b""
        )

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.test_id,
            "name": self.name,
            "expected": self.expected,
        }
        if self.expected_panic_hex:
            data["expected_panic_hex"] = self.expected_panic_hex
            data["expected_panic"] = self.expected_panic_bytes.decode(
                "utf-8", errors="replace"
            )
        return data


@dataclass(frozen=True)
class TestResult:
    """Execution result for one test case (and seed in interpreter mode)."""

    __test__ = False
    case: TestCase
    backend: BackendName
    status: ResultStatus
    reason: str
    duration_s: float
    harness: str
    seed: int | None = None
    stdout: str = ""
    stderr: str = ""
    outcome: str = ""

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "id": self.case.test_id,
            "name": self.case.name,
            "expected": self.case.expected,
            "backend": self.backend,
            "status": self.status,
            "reason": self.reason,
            "duration_s": round(self.duration_s, 6),
            "harness": self.harness,
        }
        if self.seed is not None:
            data["seed"] = self.seed
        if self.stdout:
            data["stdout"] = self.stdout
        if self.stderr:
            data["stderr"] = self.stderr
        if self.outcome:
            data["outcome"] = self.outcome
        return data


@dataclass(frozen=True)
class SuiteReport:
    """Aggregate result of running a crate's test suite."""

    crate_name: str
    backend: BackendName
    results: tuple[TestResult, ...]
    filtered_out: int
    build_duration_s: float
    total_duration_s: float

    @property
    def passed(self) -> int:
        return sum(1 for item in self.results if item.status == "passed")

    @property
    def failed(self) -> int:
        return sum(1 for item in self.results if item.status == "failed")

    @property
    def ignored(self) -> int:
        return sum(1 for item in self.results if item.status == "ignored")

    @property
    def ok(self) -> bool:
        return self.failed == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "crate_name": self.crate_name,
            "backend": self.backend,
            "summary": {
                "passed": self.passed,
                "failed": self.failed,
                "ignored": self.ignored,
                "filtered_out": self.filtered_out,
                "build_duration_s": round(self.build_duration_s, 6),
                "total_duration_s": round(self.total_duration_s, 6),
            },
            "results": [item.to_dict() for item in self.results],
        }
