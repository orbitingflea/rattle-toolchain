"""Typed domain models for standalone Rattle formal verification."""

from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

STDLIB_ORDER: tuple[str, ...] = (
    "core",
    "os",
    "access",
    "heap",
    "global",
    "alloc",
    "std",
)

STDLIB_DEPS: dict[str, tuple[str, ...]] = {
    "core": (),
    "os": ("core",),
    "access": ("core", "os"),
    "heap": ("core", "os", "access"),
    "global": ("core",),
    "alloc": ("core", "global"),
    "std": ("core", "os", "access", "heap", "global", "alloc"),
}


class ProveError(RuntimeError):
    """Raised when proof setup, archive validation, or crate resolution fails."""


@contextmanager
def exclusive_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive advisory lock on `lock_path` for cache synchronization."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def expand_stdlib_deps(direct: tuple[str, ...]) -> tuple[str, ...]:
    """Return the transitive closure of stdlib crate dependencies in topological order."""
    needed: set[str] = set()
    stack = list(direct)
    while stack:
        crate = stack.pop()
        if crate not in STDLIB_DEPS:
            known = ", ".join(STDLIB_ORDER)
            raise ProveError(f"Unknown stdlib crate {crate!r} (valid: {known})")
        if crate in needed:
            continue
        needed.add(crate)
        stack.extend(STDLIB_DEPS[crate])
    return tuple(crate for crate in STDLIB_ORDER if crate in needed)


@dataclass(frozen=True)
class CrateSpec:
    """Normalized description of a single user Rattle crate and its AnTT inputs."""

    name: str
    root_dir: Path
    kind: str
    root_file: Path
    deps: tuple[str, ...] = ()
    stdlib_deps: tuple[str, ...] = ("core",)
    specs: tuple[tuple[str, Path], ...] = ()
    proofs: tuple[tuple[str, Path], ...] = ()
    axioms: tuple[str, ...] = ()
    unproved_modules: tuple[str, ...] = ()
    features: tuple[str, ...] = ()
    edition: str | None = None
    debug_assertions: bool = True
    env_vars: tuple[tuple[str, str], ...] = ()
    sliced: bool = False


@dataclass(frozen=True)
class StepTiming:
    """Execution record for one `rattle` compiler or prover invocation."""

    crate: str
    step: str
    ok: bool
    duration_s: float
    output_path: Path | None = None
    returncode: int = 0
    stdout: str = ""
    stderr: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "crate": self.crate,
            "step": self.step,
            "ok": self.ok,
            "duration_s": round(self.duration_s, 3),
            "output_path": str(self.output_path) if self.output_path else None,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


@dataclass(frozen=True)
class OpenGoal:
    """Parsed open proof obligation reported by `rattle theorem`."""

    function: str
    file: str | None
    line: int | None
    goal: str
    statement: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "function": self.function,
            "file": self.file,
            "line": self.line,
            "goal": self.goal,
            "statement": self.statement,
        }


@dataclass(frozen=True)
class ProveResult:
    """Aggregate result returned by `trial`, `check`, and `build` commands."""

    ok: bool
    command: str
    target: str
    steps: tuple[StepTiming, ...]
    binary_path: Path | None = None
    binary_sha256: str | None = None
    binary_size: int | None = None
    axioms: tuple[str, ...] = ()
    axioms_file: Path | None = None
    open_goals: tuple[OpenGoal, ...] = ()
    run_returncode: int | None = None
    run_stdout: str | None = None
    run_stderr: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "command": self.command,
            "target": self.target,
            "total_duration_s": round(sum(s.duration_s for s in self.steps), 3),
            "steps": [s.to_dict() for s in self.steps],
            "axioms": list(self.axioms),
            "open_goals": [g.to_dict() for g in self.open_goals],
        }
        if self.binary_path is not None:
            payload["binary_path"] = str(self.binary_path)
            payload["binary_sha256"] = self.binary_sha256
            payload["binary_size"] = self.binary_size
        if self.axioms_file is not None:
            payload["axioms_file"] = str(self.axioms_file)
        if self.run_returncode is not None:
            payload["run"] = {
                "returncode": self.run_returncode,
                "stdout": self.run_stdout or "",
                "stderr": self.run_stderr or "",
            }
        return payload


@dataclass(frozen=True)
class CheckedArchiveEntry:
    """Metadata for one `<sha256>.tar` entry inside `build/checked`."""

    tar_name: str
    key: str
    key_matches: bool
    size: int
    primary_artifact: str
    member_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "tar_name": self.tar_name,
            "key": self.key,
            "key_matches": self.key_matches,
            "size": self.size,
            "primary_artifact": self.primary_artifact,
            "member_count": self.member_count,
        }


@dataclass(frozen=True)
class CheckedInspection:
    """Integrity and coverage summary for a `build/checked` directory."""

    checked_dir: Path
    ok: bool
    tar_count: int
    total_bytes: int
    has_checked_logic: bool
    has_checked_linux_logic: bool
    stdlib_coverage: dict[str, tuple[str, ...]] = field(default_factory=dict)
    missing_required: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    entries: tuple[CheckedArchiveEntry, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "checked_dir": str(self.checked_dir),
            "tar_count": self.tar_count,
            "total_bytes": self.total_bytes,
            "has_checked_logic": self.has_checked_logic,
            "has_checked_linux_logic": self.has_checked_linux_logic,
            "stdlib_coverage": {k: list(v) for k, v in self.stdlib_coverage.items()},
            "missing_required": list(self.missing_required),
            "errors": list(self.errors),
            "entries": [e.to_dict() for e in self.entries],
        }
