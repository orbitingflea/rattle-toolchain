"""Regression tests for runner timeout budgets, interpreter fail-fast, JUnit XML, and CI guard."""

from __future__ import annotations

import os
import stat
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from rtest.builder import BuiltTestSuite
from rtest.models import CrateSpec, SuiteReport, TestCase, TestResult
from rtest.report import build_junit_xml
from rtest.runner import execute_test_suite
from rtest.toolchain_env import ToolchainEnv

_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _write_executable(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    os.chmod(path, stat.S_IRWXU)
    return path


def _make_env(tmp_path: Path, rattle_bin: Path) -> ToolchainEnv:
    return ToolchainEnv(
        rattle_home=tmp_path / "rattle-home",
        rattle_bin=rattle_bin,
        wasm_dir=None,
        node_bin=None,
        build_cache_dir=tmp_path / "cache",
    )


def test_process_case_shares_timeout_budget_across_harnesses(tmp_path: Path) -> None:
    io_invoked = tmp_path / "io_invoked"
    plain_bin = _write_executable(
        tmp_path / "plain_harness",
        "#!/usr/bin/env python3\nimport sys, time\ntime.sleep(0.35)\nsys.exit(52)\n",
    )
    io_bin = _write_executable(
        tmp_path / "io_harness",
        (
            "#!/usr/bin/env python3\n"
            "import pathlib, sys, time\n"
            f"pathlib.Path({str(io_invoked)!r}).write_text('ran', encoding='utf-8')\n"
            "time.sleep(0.35)\n"
            "sys.exit(50)\n"
        ),
    )
    case = TestCase(test_id="0000000000000005", name="demo::io_test", expected="pass")
    suite = BuiltTestSuite(
        target=CrateSpec(name="demo", root=tmp_path / "lib.rt"),
        backend="native",
        cases=(case,),
        has_io_tests=True,
        work_dir=tmp_path / "work",
        plain_binary=plain_bin,
        io_binary=io_bin,
    )
    env = _make_env(tmp_path, tmp_path / "rattle")

    report = execute_test_suite(suite, env, timeout_s=0.55)
    assert len(report.results) == 1
    assert report.results[0].status == "failed"
    assert report.results[0].reason == "timed out"
    assert io_invoked.is_file()


def test_interpret_case_shares_timeout_budget_across_harnesses(tmp_path: Path) -> None:
    fake_rattle = _write_executable(
        tmp_path / "rattle",
        r"""#!/usr/bin/env python3
import pathlib, sys, time

args = sys.argv[1:]
step = args[0]
out = None
crate_name = ""
i = 1
while i < len(args):
    if args[i] == "--output":
        out = pathlib.Path(args[i + 1]); i += 2
    elif args[i] == "--crate-name":
        crate_name = args[i + 1]; i += 2
    elif args[i] in ("--library-crates", "--seed", "--interface", "--codegen-interface"):
        i += 2
    else:
        i += 1

out.parent.mkdir(parents=True, exist_ok=True)
if step == "mir":
    out.write_text(f"mir:{crate_name}\n", encoding="utf-8")
elif step == "interpret":
    time.sleep(0.35)
    if crate_name == "rtest_interp_io":
        out.write_text("returned 50\n", encoding="utf-8")
    else:
        out.write_text("returned 52\n", encoding="utf-8")
else:
    sys.exit(2)
""",
    )
    case = TestCase(test_id="0000000000000005", name="demo::io_test", expected="pass")
    suite = BuiltTestSuite(
        target=CrateSpec(name="demo", root=tmp_path / "lib.rt"),
        backend="interpret",
        cases=(case,),
        has_io_tests=True,
        work_dir=tmp_path / "work",
    )
    env = _make_env(tmp_path, fake_rattle)

    report = execute_test_suite(suite, env, timeout_s=0.60, seeds=(0,))
    assert len(report.results) == 1
    assert report.results[0].status == "failed"
    assert report.results[0].reason == "timed out"


def test_interpret_fail_fast_skips_compiling_queued_harnesses(tmp_path: Path) -> None:
    compiled_log = tmp_path / "compiled.log"
    fake_rattle = _write_executable(
        tmp_path / "rattle",
        f"""#!/usr/bin/env python3
import pathlib, sys

args = sys.argv[1:]
step = args[0]
out = None
i = 1
while i < len(args):
    if args[i] == "--output":
        out = pathlib.Path(args[i + 1]); i += 2
    elif args[i] in ("--crate-name", "--library-crates", "--seed", "--interface", "--codegen-interface"):
        i += 2
    else:
        i += 1

out.parent.mkdir(parents=True, exist_ok=True)
if step == "mir":
    tid = out.parent.name
    with pathlib.Path({str(compiled_log)!r}).open("a", encoding="utf-8") as fh:
        fh.write(f"{{tid}}\\n")
    if tid == "0000000000000002":
        sys.stderr.write("should not compile queued harness after fail-fast\\n")
        sys.exit(1)
    out.write_text("mir\\n", encoding="utf-8")
elif step == "interpret":
    out.write_text("returned 51\\n", encoding="utf-8")
else:
    sys.exit(2)
""",
    )
    cases = (
        TestCase(test_id="0000000000000001", name="demo::first_fails", expected="pass"),
        TestCase(
            test_id="0000000000000002", name="demo::queued_second", expected="pass"
        ),
    )
    suite = BuiltTestSuite(
        target=CrateSpec(name="demo", root=tmp_path / "lib.rt"),
        backend="interpret",
        cases=cases,
        has_io_tests=False,
        work_dir=tmp_path / "work",
    )
    env = _make_env(tmp_path, fake_rattle)

    report = execute_test_suite(
        suite, env, jobs=1, fail_fast=True, seeds=(0,), timeout_s=5.0
    )
    assert report.failed == 1
    assert [r.case.name for r in report.results] == ["demo::first_fails"]
    assert compiled_log.read_text(encoding="utf-8").splitlines() == ["0000000000000001"]


def test_junit_xml_strips_xml_1_0_forbidden_noncharacters() -> None:
    report = SuiteReport(
        crate_name="demo",
        backend="native",
        results=(
            TestResult(
                case=TestCase("1", "demo::nonchars", "pass"),
                backend="native",
                status="failed",
                reason="bad\ufffe\uffffreason",
                duration_s=0.01,
                harness="plain",
                stdout="ok-\u00e9-\ufffe-\uffff-\x00-\U0001f600\n",
                stderr="err-\ufffe-\uffff\n",
                outcome="out-\ufffe-\uffff",
            ),
        ),
        filtered_out=0,
        build_duration_s=0.01,
        total_duration_s=0.02,
    )

    xml_str = build_junit_xml(report)
    assert "\ufffe" not in xml_str
    assert "\uffff" not in xml_str
    root = ET.fromstring(xml_str)
    case_el = root.find("./testsuite/testcase")
    assert case_el is not None
    out_el = case_el.find("system-out")
    assert out_el is not None
    assert out_el.text == "ok-\u00e9----\U0001f600\n"
    err_el = case_el.find("system-err")
    assert err_el is not None
    assert err_el.text == "err--\n"
    fail_el = case_el.find("failure")
    assert fail_el is not None
    assert fail_el.attrib["message"] == "badreason"
    assert fail_el.text == "out--\n\nerr--"


def test_rtest_workflow_env_guard_fails_under_set_e() -> None:
    workflow_text = (_REPO_ROOT / ".github" / "workflows" / "rtest.yml").read_text(
        encoding="utf-8"
    )
    guard_lines = [
        line.strip()
        for line in workflow_text.splitlines()
        if "test -n" in line
        and ("RATTLE_HOME" in line or "YGG_RATTLE_WASM_DIR" in line)
    ]
    assert guard_lines, "expected test -n guards in .github/workflows/rtest.yml"
    script = "\n".join(guard_lines) + "\necho REACHED\n"

    missing_rattle = subprocess.run(
        ["bash", "-ec", script],
        env={"RATTLE_HOME": "", "YGG_RATTLE_WASM_DIR": "/tmp/wasm"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_rattle.returncode != 0
    assert "REACHED" not in missing_rattle.stdout

    missing_wasm = subprocess.run(
        ["bash", "-ec", script],
        env={"RATTLE_HOME": "/tmp/rattle", "YGG_RATTLE_WASM_DIR": ""},
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_wasm.returncode != 0
    assert "REACHED" not in missing_wasm.stdout

    both_present = subprocess.run(
        ["bash", "-ec", script],
        env={"RATTLE_HOME": "/tmp/rattle", "YGG_RATTLE_WASM_DIR": "/tmp/wasm"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert both_present.returncode == 0
    assert "REACHED" in both_present.stdout
