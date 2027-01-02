"""Shared execution result types, exit classification, and subprocess helpers."""

from __future__ import annotations

import signal
import subprocess
from dataclasses import dataclass
from typing import Literal

OutcomeKind = Literal[
    "ok",
    "exit",
    "abort",
    "trap",
    "signal",
    "fault",
    "deadlock",
    "compile_error",
    "timeout",
    "error",
]


@dataclass(frozen=True)
class MissingCapability:
    function: str
    needs: str


@dataclass(frozen=True)
class RunResult:
    backend: str
    kind: OutcomeKind
    exit_code: int | None
    stdout: str
    stderr: str
    detail: str
    compile_ms: float
    run_ms: float
    missing: tuple[MissingCapability, ...] = ()
    seed: int | None = None
    raw_stdout: bytes | None = None
    raw_stderr: bytes | None = None


@dataclass(frozen=True)
class TestEntry:
    test_id: str
    name: str
    should_panic: bool
    expected: str = ""
    ignored: bool = False


class CompileFailure(RuntimeError):
    """Raised when a Rattle or WebAssembly compilation step fails."""


def parse_interpreter_outcome(text: str) -> tuple[OutcomeKind, int | None, str]:
    """Parse the outcome file emitted by `rattle interpret`."""
    cleaned = text.strip()
    if not cleaned:
        return ("error", None, "empty interpreter outcome")
    first_line = cleaned.splitlines()[0].strip()

    if first_line == "returned a value that isn't a scalar":
        return ("ok", 0, cleaned)
    if first_line.startswith("returned "):
        raw_code = first_line[len("returned ") :].strip()
        try:
            code = int(raw_code)
        except ValueError:
            return ("error", None, cleaned)
        return ("ok" if code == 0 else "exit", code, cleaned)
    if first_line.startswith("exited with status "):
        raw_code = first_line[len("exited with status ") :].strip()
        try:
            code = int(raw_code)
        except ValueError:
            return ("error", None, cleaned)
        return ("ok" if code == 0 else "exit", code, cleaned)
    if first_line.startswith("aborted:"):
        return ("abort", 132, cleaned)
    if first_line.startswith("faulted:"):
        return ("fault", None, cleaned)
    if first_line == "deadlocked":
        return ("deadlock", None, cleaned)
    return ("error", None, cleaned)


def classify_process_exit(
    returncode: int, *, wasm_host: bool = False
) -> tuple[OutcomeKind, int]:
    """Normalize a native or Node/wasm process return code into an OutcomeKind."""
    if returncode == 0:
        return ("ok", 0)
    if returncode == -int(signal.SIGILL) or (wasm_host and returncode == 132):
        return ("abort", 132)
    if returncode == -int(signal.SIGTRAP) or (wasm_host and returncode == 133):
        return ("trap", 133)
    if returncode < 0:
        return ("signal", 128 + abs(returncode))
    return ("exit", returncode)


def decode_output_bytes(data: bytes | str | None) -> tuple[str, bytes]:
    if data is None:
        return "", b""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace"), data
    return data, data.encode("utf-8")


def run_checked(
    cmd: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a compiler subprocess and raise CompileFailure on non-zero exit."""
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
        env=env,
    )
    if proc.returncode != 0:
        msg = (
            proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        )
        raise CompileFailure(msg)
    return proc
