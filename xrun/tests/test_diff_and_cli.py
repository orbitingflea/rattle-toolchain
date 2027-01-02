from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from xrun import stdlib as xrun_stdlib
from xrun.cli import main
from xrun.diff import (
    compare_results,
    format_diff_report,
    report_to_dict,
    result_to_dict,
)
from xrun.models import RunResult
from xrun.tests.conftest import real_toolchain_paths


def test_compare_results_parity_and_discrepancies() -> None:
    ok_native = RunResult("native", "ok", 0, "42\n", "", "exit 0", 10.0, 2.0)
    ok_interp = RunResult(
        "interpret", "ok", 0, "42\n", "", "returned 0", 12.0, 3.0, seed=0
    )
    ok_wasm = RunResult("wasm", "ok", 0, "42\n", "", "exit 0", 40.0, 8.0)
    rep = compare_results("demo.rt", [ok_native, ok_interp, ok_wasm])
    assert rep.passed
    assert "PASS: demo.rt" in format_diff_report(rep)

    ub_interp = RunResult(
        "interpret",
        "fault",
        None,
        "",
        "",
        "faulted: Overflow\n  thread 0",
        12.0,
        3.0,
        seed=0,
    )
    rep_ub = compare_results("ub.rt", [ok_native, ub_interp, ok_wasm])
    assert not rep_ub.passed
    assert [d.kind for d in rep_ub.discrepancies] == ["ub_fault"]

    bad_wasm = RunResult("wasm", "exit", 1, "99\n", "oops\n", "exit 1", 40.0, 8.0)
    rep_div = compare_results("div.rt", [ok_native, bad_wasm])
    assert not rep_div.passed
    assert {d.kind for d in rep_div.discrepancies} == {
        "outcome_mismatch",
        "stdout_mismatch",
        "stderr_mismatch",
    }


def test_cli_diff_detects_ub_and_o3_divergence(
    fake_toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base_flags = [
        "--rattle-home",
        str(fake_toolchain.rattle_home),
        "--wasm-dir",
        str(fake_toolchain.wasm_dir),
        "--cache-dir",
        str(fake_toolchain.cache_dir),
    ]

    ok_file = tmp_path / "ok.rt"
    ok_file.write_text("//@stdout=sum=42\n", encoding="utf-8")
    assert main([*base_flags, "diff", str(ok_file), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert [r["backend"] for r in payload["results"]] == ["native", "interpret", "wasm"]

    ub_file = tmp_path / "ub.rt"
    ub_file.write_text(
        "//@stdout=-2147483648\n//@interp-outcome=faulted: Overflow\n",
        encoding="utf-8",
    )
    assert main(["diff", *base_flags, str(ub_file), "--json"]) == 1
    ub_payload = json.loads(capsys.readouterr().out)
    assert ub_payload["passed"] is False
    assert ub_payload["discrepancies"][0]["kind"] == "ub_fault"

    o3_div = tmp_path / "o3_div.rt"
    o3_div.write_text("//@native-stdout=1\n//@native-o3-stdout=2\n", encoding="utf-8")
    assert (
        main([*base_flags, "diff", "--backends", "native,native-o3", str(o3_div)]) == 1
    )
    text = capsys.readouterr().out
    assert "stdout_mismatch" in text


def test_cli_rejects_args_with_interpret_and_handles_run_and_cache(
    fake_toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base_flags = [
        "--rattle-home",
        str(fake_toolchain.rattle_home),
        "--wasm-dir",
        str(fake_toolchain.wasm_dir),
        "--cache-dir",
        str(fake_toolchain.cache_dir),
    ]
    prog = tmp_path / "echo.rt"
    prog.write_text("//@echo-args=1\n", encoding="utf-8")

    assert main([*base_flags, "diff", str(prog), "--", "hello"]) == 2
    assert "does not accept program arguments" in capsys.readouterr().err

    assert (
        main(
            [*base_flags, "diff", "--backends", "native,wasm", str(prog), "--", "hello"]
        )
        == 0
    )
    assert "PASS:" in capsys.readouterr().out

    assert main([*base_flags, "cache", "warm"]) == 0
    assert "Warmed stdlib cache" in capsys.readouterr().out

    assert main([*base_flags, "cache", "path"]) == 0
    cache_path = Path(capsys.readouterr().out.strip())
    assert cache_path.is_dir()

    assert main(["--cache-dir", str(fake_toolchain.cache_dir), "cache", "clean"]) == 0
    assert "Cleaned stdlib cache" in capsys.readouterr().out
    assert not cache_path.exists()

    assert main([*base_flags, "run", "--backend", "native", str(prog), "--", "x"]) == 0
    assert capsys.readouterr().out == "echo|x\n"

    bad = tmp_path / "bad.rt"
    bad.write_text("//@compile-error\n", encoding="utf-8")
    assert main([*base_flags, "run", "--backend", "native", str(bad)]) == 1
    bad_err = capsys.readouterr().err
    assert bad_err.count("synthetic compile failure") == 1
    assert bad_err.startswith("rattle-xrun [native] compile_error:\n")

    assert (
        main(
            [
                "--rattle-home",
                str(fake_toolchain.rattle_home),
                "--cache-dir",
                str(fake_toolchain.cache_dir),
                "diff",
                str(prog),
            ]
        )
        == 2
    )
    assert "ygg-rattle-wasm is not configured" in capsys.readouterr().err

    assert (
        main(
            [
                *base_flags,
                "diff",
                "--crate-name",
                "other_name",
                str(prog),
            ]
        )
        == 2
    )
    assert "derives crate name 'echo'" in capsys.readouterr().err


def test_cli_run_preserves_raw_binary_output(
    fake_toolchain, tmp_path: Path, capsysbinary: pytest.CaptureFixture[bytes]
) -> None:
    prog = tmp_path / "raw.rt"
    prog.write_text("//@stdout-hex=fffe0d0a\n//@stderr-hex=8081\n", encoding="utf-8")
    rc = main(
        [
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--cache-dir",
            str(fake_toolchain.cache_dir),
            "run",
            "--backend",
            "native",
            str(prog),
        ]
    )
    assert rc == 0
    captured = capsysbinary.readouterr()
    assert captured.out == b"\xff\xfe\r\n"
    assert captured.err == b"\x80\x81"


def test_compare_results_distinguishes_signals_and_raw_bytes() -> None:
    sig_native = RunResult(
        "native", "signal", 139, "", "", "killed by signal 11", 5.0, 1.0
    )
    exit_interp = RunResult(
        "interpret", "exit", 139, "", "", "exited with status 139", 5.0, 1.0
    )
    rep_sig = compare_results("crash.rt", [sig_native, exit_interp])
    assert not rep_sig.passed
    assert [d.kind for d in rep_sig.discrepancies] == ["outcome_mismatch"]

    crlf = RunResult(
        "native", "ok", 0, "a\r\n", "", "exit 0", 5.0, 1.0, raw_stdout=b"a\r\n"
    )
    lf = RunResult("wasm", "ok", 0, "a\n", "", "exit 0", 5.0, 1.0, raw_stdout=b"a\n")
    rep_eol = compare_results("eol.rt", [crlf, lf])
    assert not rep_eol.passed
    assert [d.kind for d in rep_eol.discrepancies] == ["stdout_mismatch"]

    bad_a = RunResult(
        "native", "ok", 0, "\ufffd", "", "exit 0", 5.0, 1.0, raw_stdout=b"\xff"
    )
    bad_b = RunResult(
        "wasm", "ok", 0, "\ufffd", "", "exit 0", 5.0, 1.0, raw_stdout=b"\xfe"
    )
    rep_raw = compare_results("bin.rt", [bad_a, bad_b])
    assert not rep_raw.passed
    assert [d.kind for d in rep_raw.discrepancies] == ["stdout_mismatch"]


def test_compare_results_requires_at_least_two_comparable_results(
    fake_toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rep_empty = compare_results("empty.rt", [])
    assert not rep_empty.passed
    assert [d.kind for d in rep_empty.discrepancies] == ["insufficient_results"]

    ok_native = RunResult("native", "ok", 0, "ok\n", "", "exit 0", 5.0, 1.0)
    rep_single_ok = compare_results("one.rt", [ok_native])
    assert not rep_single_ok.passed
    assert [d.kind for d in rep_single_ok.discrepancies] == ["insufficient_results"]

    sig_native = RunResult(
        "native", "signal", 139, "", "", "killed by signal 11 (139)", 5.0, 1.0
    )
    rep_single_sig = compare_results("crash.rt", [sig_native])
    assert not rep_single_sig.passed
    assert [d.kind for d in rep_single_sig.discrepancies] == ["insufficient_results"]

    ub_interp = RunResult(
        "interpret", "fault", None, "", "", "faulted: Overflow", 5.0, 1.0, seed=0
    )
    rep_with_fault = compare_results("ub.rt", [ok_native, ub_interp])
    assert not rep_with_fault.passed
    assert [d.kind for d in rep_with_fault.discrepancies] == ["ub_fault"]

    base_flags = [
        "--rattle-home",
        str(fake_toolchain.rattle_home),
        "--wasm-dir",
        str(fake_toolchain.wasm_dir),
        "--cache-dir",
        str(fake_toolchain.cache_dir),
    ]
    prog = tmp_path / "single.rt"
    prog.write_text("//@stdout=hi\n", encoding="utf-8")

    assert main([*base_flags, "diff", "--backends", "native", str(prog)]) == 2
    assert "at least two" in capsys.readouterr().err

    assert main([*base_flags, "diff", "--backends", "interpret", str(prog)]) == 2
    assert "at least two" in capsys.readouterr().err

    assert (
        main(
            [
                *base_flags,
                "diff",
                "--backends",
                "interpret",
                "--seeds",
                "0,1",
                str(prog),
            ]
        )
        == 0
    )
    assert "PASS:" in capsys.readouterr().out


def test_json_results_preserve_raw_binary_bytes(
    fake_toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad_a = RunResult(
        "native",
        "ok",
        0,
        "\ufffd",
        "\ufffd",
        "exit 0",
        5.0,
        1.0,
        raw_stdout=b"\xff",
        raw_stderr=b"\x80",
    )
    bad_b = RunResult(
        "wasm",
        "ok",
        0,
        "\ufffd",
        "\ufffd",
        "exit 0",
        5.0,
        1.0,
        raw_stdout=b"\xfe",
        raw_stderr=b"\x81",
    )
    dict_a = result_to_dict(bad_a)
    dict_b = result_to_dict(bad_b)
    assert dict_a["stdout"] == dict_b["stdout"] == "\ufffd"
    assert dict_a["stdout_base64"] != dict_b["stdout_base64"]
    assert base64.b64decode(str(dict_a["stdout_base64"])) == b"\xff"
    assert base64.b64decode(str(dict_b["stdout_base64"])) == b"\xfe"
    assert base64.b64decode(str(dict_a["stderr_base64"])) == b"\x80"
    assert base64.b64decode(str(dict_b["stderr_base64"])) == b"\x81"

    rep_dict = report_to_dict(compare_results("bin.rt", [bad_a, bad_b]))
    results = rep_dict["results"]
    assert isinstance(results, list)
    assert base64.b64decode(results[0]["stdout_base64"]) == b"\xff"
    assert base64.b64decode(results[1]["stdout_base64"]) == b"\xfe"

    prog = tmp_path / "raw_json.rt"
    prog.write_text("//@stdout-hex=fffe0d0a\n//@stderr-hex=8081\n", encoding="utf-8")
    rc = main(
        [
            "--rattle-home",
            str(fake_toolchain.rattle_home),
            "--cache-dir",
            str(fake_toolchain.cache_dir),
            "run",
            "--backend",
            "native",
            "--json",
            str(prog),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert base64.b64decode(payload["stdout_base64"]) == b"\xff\xfe\r\n"
    assert base64.b64decode(payload["stderr_base64"]) == b"\x80\x81"


def test_cli_diff_multi_seed_reuses_stdlib_key_and_user_mirs(
    fake_toolchain,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    log_file = tmp_path / "rattle.log"
    monkeypatch.setenv("FAKE_RATTLE_LOG", str(log_file))

    key_calls = 0
    real_compute_key = xrun_stdlib.compute_stdlib_cache_key

    def _counting_compute_key(*args, **kwargs):
        nonlocal key_calls
        key_calls += 1
        return real_compute_key(*args, **kwargs)

    monkeypatch.setattr(xrun_stdlib, "compute_stdlib_cache_key", _counting_compute_key)

    util = tmp_path / "util.rt"
    util.write_text("pub fn helper() -> i32 { 1 }\n", encoding="utf-8")
    app = tmp_path / "app.rt"
    app.write_text(
        "//@stdout=ok\n//@interp-seed-2-stdout=diverged\n",
        encoding="utf-8",
    )

    base_flags = [
        "--rattle-home",
        str(fake_toolchain.rattle_home),
        "--cache-dir",
        str(fake_toolchain.cache_dir),
    ]
    rc = main(
        [
            *base_flags,
            "diff",
            "--backends",
            "interpret",
            "--seeds",
            "0,1,2,3",
            "--dep",
            f"util={util}",
            str(app),
            "--json",
        ]
    )
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert [r["backend"] for r in payload["results"]] == [
        "interpret(seed=0)",
        "interpret(seed=1)",
        "interpret(seed=2)",
        "interpret(seed=3)",
    ]
    assert [r["stdout"] for r in payload["results"]] == [
        "ok\n",
        "ok\n",
        "diverged\n",
        "ok\n",
    ]
    assert [d["kind"] for d in payload["discrepancies"]] == ["stdout_mismatch"]

    assert key_calls == 1
    logged = log_file.read_text(encoding="utf-8").splitlines()
    assert logged.count("interface:util") == 1
    assert logged.count("mir:util") == 1
    assert logged.count("mir:app") == 1
    assert logged.count("interpret:app") == 4

    log_file.unlink()
    key_calls = 0
    bad = tmp_path / "bad_multi.rt"
    bad.write_text("//@compile-error\n", encoding="utf-8")
    rc_bad = main(
        [
            *base_flags,
            "diff",
            "--backends",
            "interpret",
            "--seeds",
            "0,1,2",
            str(bad),
            "--json",
        ]
    )
    assert rc_bad == 1
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_payload["passed"] is False
    assert len(bad_payload["results"]) == 3
    assert all(r["kind"] == "compile_error" for r in bad_payload["results"])
    assert key_calls == 1
    bad_logged = log_file.read_text(encoding="utf-8").splitlines()
    assert bad_logged.count("mir:bad_multi") == 1
    assert bad_logged.count("interpret:bad_multi") == 0


def test_live_end_to_end_when_real_toolchain_present(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = real_toolchain_paths(tmp_path)
    if paths is None:
        pytest.skip(
            "RATTLE_HOME and YGG_RATTLE_WASM_DIR not set for live integration test"
        )

    base_flags = [
        "--rattle-home",
        str(paths.rattle_home),
        "--wasm-dir",
        str(paths.wasm_dir),
        "--cache-dir",
        str(paths.cache_dir),
    ]

    ok_rt = tmp_path / "calc.rt"
    ok_rt.write_text(
        "fn add(a: i32, b: i32) -> i32 { a + b }\n"
        "#[test]\n"
        "fn test_add() { assert_eq!(add(19, 23), 42); }\n"
        'fn main() { println!("sum={}", add(19, 23)); }\n',
        encoding="utf-8",
    )
    assert main([*base_flags, "diff", str(ok_rt), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["passed"] is True
    assert all(r["stdout"] == "sum=42\n" for r in report["results"])

    ub_rt = tmp_path / "overflow_ub.rt"
    ub_rt.write_text(
        "fn add(a: i32, b: i32) -> i32 { a + b }\n"
        'fn main() { println!("v={}", add(2147483647, 1)); }\n',
        encoding="utf-8",
    )
    assert main([*base_flags, "diff", str(ub_rt), "--json"]) == 1
    ub_report = json.loads(capsys.readouterr().out)
    assert ub_report["passed"] is False
    assert any(d["kind"] == "ub_fault" for d in ub_report["discrepancies"])

    assert main([*base_flags, "test-list", str(ok_rt), "--json"]) == 0
    tests = json.loads(capsys.readouterr().out)
    assert len(tests) == 1
    assert tests[0]["name"] == "calc::test_add"
    assert tests[0]["should_panic"] is False

    for code in (132, 133):
        exit_rt = tmp_path / f"exit_{code}.rt"
        exit_rt.write_text(
            f"fn main() {{ std::process::exit({code}); }}\n", encoding="utf-8"
        )
        assert main([*base_flags, "diff", str(exit_rt), "--json"]) == 0
        exit_report = json.loads(capsys.readouterr().out)
        assert exit_report["passed"] is True
        assert all(
            r["kind"] == "exit" and r["exit_code"] == code
            for r in exit_report["results"]
        )

    panic_rt = tmp_path / "panic_parity.rt"
    panic_rt.write_text('fn main() { panic!("boom"); }\n', encoding="utf-8")
    assert main([*base_flags, "diff", str(panic_rt), "--json"]) == 0
    panic_report = json.loads(capsys.readouterr().out)
    assert panic_report["passed"] is True
    assert all(
        r["kind"] == "abort" and r["exit_code"] == 132 for r in panic_report["results"]
    )
