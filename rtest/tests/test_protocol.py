"""Unit tests for Rattle test-list parsing, panic matching, and outcome evaluation."""

from __future__ import annotations

import pytest

from rtest.models import RTestError, TestCase
from rtest.protocol import (
    evaluate_interpret_outcome,
    evaluate_process_outcome,
    match_panic_message,
    normalize_exit_code,
    parse_test_list,
    render_interpret_harness,
)


def test_parse_test_list_all_forms() -> None:
    text = (
        "\n"
        "86bbbb7e64434df0 demo::test_ok\n"
        "1e03009bd9810b8f demo::test_panics_msg panics 626f6f6d\n"
        "06f3151bd758a7f6 demo::test_panics_any panics\n"
        "779ef2324a68d7c7 demo::test_skip ignored\n"
    )
    cases = parse_test_list(text)
    assert len(cases) == 4
    assert cases[0] == TestCase("86bbbb7e64434df0", "demo::test_ok", "pass")
    assert cases[1] == TestCase(
        "1e03009bd9810b8f", "demo::test_panics_msg", "panics", "626f6f6d"
    )
    assert cases[1].expected_panic_bytes == b"boom"
    assert cases[2] == TestCase("06f3151bd758a7f6", "demo::test_panics_any", "panics")
    assert cases[3] == TestCase("779ef2324a68d7c7", "demo::test_skip", "ignored")


@pytest.mark.parametrize(
    "bad_line",
    [
        "only_one_token",
        "not_hex demo::test_bad",
        "deadbeef demo::test_bad unknown",
        "deadbeef demo::test_bad ignored extra",
        "deadbeef demo::test_bad panics xyz",
        "deadbeef demo::test_bad panics abc",
        "deadbeef demo::test_bad panics 61 extra",
    ],
)
def test_parse_test_list_rejects_malformed(bad_line: str) -> None:
    with pytest.raises(RTestError):
        parse_test_list(bad_line)


def test_match_panic_message_follows_upstream_semantics() -> None:
    assert match_panic_message(b"", b"") is True
    assert match_panic_message(b"panicked: division by zero\n", b"division") is True
    assert (
        match_panic_message(b"panicked at src/lib.rt:12:5:\nkaboom!\n", b"boom") is True
    )
    assert (
        match_panic_message(
            b"warning: boom before panic\npanicked at src/lib.rt:12:5:\nother error\n",
            b"boom",
        )
        is False
    )
    assert (
        match_panic_message(b"panicked: first boom\npanicked: second error\n", b"boom")
        is False
    )
    assert (
        match_panic_message(b"panicked: first error\npanicked: second boom\n", b"boom")
        is True
    )
    assert match_panic_message(b"prefix panicked: inline boom\n", b"boom") is True
    assert match_panic_message(b"panicked: raw \xff\xfe bytes\n", b"\xff\xfe") is True


def test_normalize_exit_code() -> None:
    assert normalize_exit_code(50) == 50
    assert normalize_exit_code(-4) == 132
    assert normalize_exit_code(-5) == 133


def test_evaluate_process_outcome() -> None:
    c_pass = TestCase("1", "t::ok", "pass")
    c_panic = TestCase("2", "t::p", "panics", b"boom".hex())
    c_panic_any = TestCase("3", "t::pa", "panics")

    assert evaluate_process_outcome(c_pass, 50, b"", timed_out=False) == ("passed", "")
    assert evaluate_process_outcome(c_pass, 51, b"", timed_out=False) == (
        "failed",
        "returned an error",
    )
    assert evaluate_process_outcome(c_pass, -4, b"", timed_out=False) == (
        "failed",
        "panicked",
    )
    assert evaluate_process_outcome(c_pass, -5, b"", timed_out=False) == (
        "failed",
        "ran out of room",
    )
    assert evaluate_process_outcome(c_pass, 0, b"", timed_out=False) == (
        "failed",
        "status 0",
    )
    assert evaluate_process_outcome(c_pass, 124, b"", timed_out=True) == (
        "failed",
        "timed out",
    )

    assert evaluate_process_outcome(
        c_panic, -4, b"panicked at a.rt:1:1:\nkaboom\n", timed_out=False
    ) == ("passed", "")
    assert evaluate_process_outcome(
        c_panic, 132, b"panicked: kaboom\n", timed_out=False
    ) == ("passed", "")
    assert evaluate_process_outcome(
        c_panic, -4, b"panicked: wrong\n", timed_out=False
    ) == ("failed", "panicked without the expected message")
    assert evaluate_process_outcome(c_panic, 50, b"", timed_out=False) == (
        "failed",
        "didn't panic",
    )
    assert evaluate_process_outcome(c_panic_any, 132, b"", timed_out=False) == (
        "passed",
        "",
    )


def test_evaluate_interpret_outcome_flags_ub_even_on_should_panic() -> None:
    c_pass = TestCase("1", "t::ok", "pass")
    c_panic = TestCase("2", "t::p", "panics", b"boom".hex())

    assert evaluate_interpret_outcome(c_pass, "returned 50", b"", timed_out=False) == (
        "passed",
        "",
    )
    assert evaluate_interpret_outcome(c_pass, "returned 51", b"", timed_out=False) == (
        "failed",
        "returned an error",
    )
    assert evaluate_interpret_outcome(c_pass, "exited 0", b"", timed_out=False) == (
        "failed",
        "exited early (exited 0)",
    )
    assert evaluate_interpret_outcome(
        c_pass, "faulted: Overflow\n  thread 0", b"", timed_out=False
    ) == ("failed", "undefined behavior (Overflow)")
    assert evaluate_interpret_outcome(
        c_panic, "faulted: Overflow\n  thread 0", b"", timed_out=False
    ) == ("failed", "undefined behavior (Overflow)")
    assert evaluate_interpret_outcome(c_panic, "deadlocked", b"", timed_out=False) == (
        "failed",
        "deadlocked",
    )
    assert evaluate_interpret_outcome(
        c_panic,
        "aborted: UserAbort\n  thread 0",
        b"panicked: boom\n",
        timed_out=False,
    ) == ("passed", "")
    assert evaluate_interpret_outcome(c_panic, "returned 50", b"", timed_out=False) == (
        "failed",
        "didn't panic",
    )
    assert evaluate_interpret_outcome(c_pass, "", b"", timed_out=False) == (
        "failed",
        "missing interpreter outcome",
    )
    assert evaluate_interpret_outcome(c_pass, "returned 50", b"", timed_out=True) == (
        "failed",
        "timed out",
    )


def test_render_interpret_harness_plain_and_io() -> None:
    plain = render_interpret_harness("deadbeef", with_io=False)
    assert "builtin # with_tests" in plain
    assert "0xdeadbeef_u64" in plain
    assert "always io" not in plain

    with_io = render_interpret_harness("deadbeef", with_io=True)
    assert "builtin # with_io_tests" in with_io
    assert "always io { ⊤ }" in with_io

    with pytest.raises(RTestError):
        render_interpret_harness("not-hex", with_io=False)
