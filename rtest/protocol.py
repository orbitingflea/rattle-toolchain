"""Upstream-aligned Rattle test protocol, harness templates, and outcome evaluation."""

from __future__ import annotations

import re
from typing import Literal

from .models import RTestError, TestCase

PASSED_EXIT_CODE = 50
ERROR_EXIT_CODE = 51
NO_SUCH_TEST_EXIT_CODE = 52
SIGILL_EXIT_CODE = 132
SIGTRAP_EXIT_CODE = 133

_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{1,16}$")
_HEX_BYTES_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
_PANIC_START_RE = re.compile(rb"panicked(?:: | at [^\n]*:\n)")

PROTOCOL_RT = """\
const PASSED: u8 = 50;
const RETURNED_AN_ERROR: u8 = 51;
pub const NO_SUCH_TEST: u8 = 52;

macro_rules! run_requested {
    ($($id:literal => $test:path,)*) => {
        match protocol::requested() {
            $(Some($id) => protocol::Outcome::status($test()),)*
            _ => protocol::NO_SUCH_TEST,
        }
    };
}

pub fn requested() -> Option<u64> {
    let argument = std::env::args().nth(1)?;
    u64::from_str_radix(&argument, 16).ok()
}

pub trait Outcome {
    fn status(self) -> u8;
}

impl Outcome for () {
    fn status(self) -> u8 {
        PASSED
    }
}

impl Outcome for u8 {
    fn status(self) -> u8 {
        if self == 0 { PASSED } else { RETURNED_AN_ERROR }
    }
}
"""

PLAIN_HARNESS_RT = """\
#![dialect(Rust)]

#[macro_use]
mod protocol;

macro_rules! with_tests {
    ($callback:ident) => { builtin # with_tests };
}

fn main() -> u8 {
    with_tests!(run_requested)
}
"""

WITH_IO_HARNESS_RT = """\
#![dialect(Rust)]

#[macro_use]
mod protocol;

macro_rules! with_io_tests {
    ($callback:ident) => { builtin # with_io_tests };
}

fn main() -> u8
    always io { ⊤ }
{
    with_io_tests!(run_requested)
}
"""


def render_interpret_harness(test_id: str, *, with_io: bool) -> str:
    """Render a minimal single-test harness for `rattle interpret`."""
    if not _HEX_ID_RE.match(test_id):
        raise RTestError(f"Invalid hexadecimal test id: {test_id!r}")
    macro_name = "with_io_tests" if with_io else "with_tests"
    io_clause = "\n    always io { ⊤ }" if with_io else ""
    return (
        "#![dialect(Rust)]\n\n"
        f"const PASSED: u8 = {PASSED_EXIT_CODE};\n"
        f"const RETURNED_AN_ERROR: u8 = {ERROR_EXIT_CODE};\n"
        f"const NO_SUCH_TEST: u8 = {NO_SUCH_TEST_EXIT_CODE};\n\n"
        "trait Outcome {\n"
        "    fn status(self) -> u8;\n"
        "}\n\n"
        "impl Outcome for () {\n"
        "    fn status(self) -> u8 {\n"
        "        PASSED\n"
        "    }\n"
        "}\n\n"
        "impl Outcome for u8 {\n"
        "    fn status(self) -> u8 {\n"
        "        if self == 0 { PASSED } else { RETURNED_AN_ERROR }\n"
        "    }\n"
        "}\n\n"
        f"macro_rules! {macro_name} {{\n"
        f"    ($callback:ident) => {{ builtin # {macro_name} }};\n"
        "}\n\n"
        "macro_rules! run_one {\n"
        "    ($($id:literal => $test:path,)*) => {\n"
        f"        match 0x{test_id}_u64 {{\n"
        "            $($id => Outcome::status($test()),)*\n"
        "            _ => NO_SUCH_TEST,\n"
        "        }\n"
        "    };\n"
        "}\n\n"
        f"fn main() -> u8{io_clause}\n"
        "{\n"
        f"    {macro_name}!(run_one)\n"
        "}\n"
    )


def parse_test_list(text: str) -> tuple[TestCase, ...]:
    """Parse `rattle test-list` output into ordered `TestCase` records."""
    cases: list[TestCase] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or len(parts) > 4:
            raise RTestError(f"Malformed test-list line {lineno}: {raw_line!r}")
        test_id, name = parts[0], parts[1]
        if not _HEX_ID_RE.match(test_id):
            raise RTestError(f"Invalid test id on test-list line {lineno}: {test_id!r}")
        if len(parts) == 2:
            cases.append(TestCase(test_id=test_id, name=name, expected="pass"))
            continue
        kind = parts[2]
        if kind == "ignored":
            if len(parts) != 3:
                raise RTestError(
                    f"Unexpected trailing token on ignored test line {lineno}: {raw_line!r}"
                )
            cases.append(TestCase(test_id=test_id, name=name, expected="ignored"))
        elif kind == "panics":
            expected_hex = parts[3] if len(parts) == 4 else ""
            if expected_hex and not _HEX_BYTES_RE.match(expected_hex):
                raise RTestError(
                    f"Invalid hex panic message on test-list line {lineno}: {expected_hex!r}"
                )
            cases.append(
                TestCase(
                    test_id=test_id,
                    name=name,
                    expected="panics",
                    expected_panic_hex=expected_hex.lower(),
                )
            )
        else:
            raise RTestError(
                f"Unknown expectation {kind!r} on test-list line {lineno}: {raw_line!r}"
            )
    return tuple(cases)


def normalize_exit_code(returncode: int) -> int:
    """Convert Python subprocess negative signal returncodes to POSIX 128+sig."""
    return 128 - returncode if returncode < 0 else returncode


def match_panic_message(stderr_bytes: bytes, expected_bytes: bytes) -> bool:
    """Match panic text following the last line-start panic header, or else the first."""
    if not expected_bytes:
        return True
    trimmed = stderr_bytes[:-1] if stderr_bytes.endswith(b"\n") else stderr_bytes
    line_start_matches: list[re.Match[bytes]] = []
    first_any: re.Match[bytes] | None = None
    for match in _PANIC_START_RE.finditer(trimmed):
        if first_any is None:
            first_any = match
        if match.start() == 0 or trimmed[match.start() - 1 : match.start()] == b"\n":
            line_start_matches.append(match)
    chosen = line_start_matches[-1] if line_start_matches else first_any
    if chosen is None:
        return False
    message = trimmed[chosen.end() :]
    return expected_bytes in message


def reason_for_exit_code(status: int) -> str:
    """Return a human-readable failure reason matching upstream `run_tests.sh`."""
    if status == PASSED_EXIT_CODE:
        return "didn't panic"
    if status == ERROR_EXIT_CODE:
        return "returned an error"
    if status == SIGILL_EXIT_CODE:
        return "panicked"
    if status == SIGTRAP_EXIT_CODE:
        return "ran out of room"
    return f"status {status}"


def evaluate_process_outcome(
    case: TestCase,
    returncode: int,
    stderr_bytes: bytes,
    *,
    timed_out: bool,
) -> tuple[Literal["passed", "failed"], str]:
    """Evaluate a native or WebAssembly harness subprocess result."""
    if timed_out:
        return "failed", "timed out"
    status = normalize_exit_code(returncode)
    if case.expected == "pass":
        if status == PASSED_EXIT_CODE:
            return "passed", ""
        return "failed", reason_for_exit_code(status)
    if case.expected == "panics":
        if status != SIGILL_EXIT_CODE:
            return "failed", reason_for_exit_code(status)
        if match_panic_message(stderr_bytes, case.expected_panic_bytes):
            return "passed", ""
        return "failed", "panicked without the expected message"
    if status == PASSED_EXIT_CODE:
        return "passed", ""
    return "failed", reason_for_exit_code(status)


def evaluate_interpret_outcome(
    case: TestCase,
    outcome_text: str,
    stderr_bytes: bytes,
    *,
    timed_out: bool,
) -> tuple[Literal["passed", "failed"], str]:
    """Evaluate a `rattle interpret` `.outcome` file, failing loudly on any UB fault."""
    if timed_out:
        return "failed", "timed out"
    first_line = (
        outcome_text.strip().splitlines()[0].strip() if outcome_text.strip() else ""
    )
    if not first_line:
        return "failed", "missing interpreter outcome"
    if first_line.startswith("faulted:"):
        detail = first_line[len("faulted:") :].strip() or "undefined behavior"
        return "failed", f"undefined behavior ({detail})"
    if first_line == "deadlocked" or first_line.startswith("deadlocked"):
        return "failed", "deadlocked"
    if first_line == f"returned {PASSED_EXIT_CODE}":
        if case.expected == "panics":
            return "failed", "didn't panic"
        return "passed", ""
    if first_line == f"returned {ERROR_EXIT_CODE}":
        return "failed", "returned an error"
    if first_line == "aborted: UserAbort":
        if case.expected == "panics":
            if match_panic_message(stderr_bytes, case.expected_panic_bytes):
                return "passed", ""
            return "failed", "panicked without the expected message"
        return "failed", "panicked"
    if first_line.startswith("exited "):
        return "failed", f"exited early ({first_line})"
    if first_line.startswith("returned "):
        return "failed", f"unexpected return ({first_line})"
    return "failed", f"interpreter {first_line}"
