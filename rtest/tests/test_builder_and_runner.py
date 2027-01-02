"""Offline unit tests for crate graph resolution, filtering, caching, reporting, and CLI."""

from __future__ import annotations

import json
import os
import stat
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from rtest.builder import _dep_iface_args
from rtest.cache import StdlibArtifacts, compute_stdlib_cache_key
from rtest.cli import main
from rtest.graph import (
    parse_dep_spec,
    parse_env_specs,
    resolve_crate_entry,
    sort_user_deps,
)
from rtest.models import CrateSpec, RTestError, SuiteReport, TestCase, TestResult
from rtest.report import build_junit_xml, format_text_report
from rtest.runner import filter_test_cases
from rtest.toolchain_env import STDLIB_NAMES


def _make_fake_toolchain(root: Path) -> Path:
    rattle_home = root / "rattle-fake"
    build_dir = rattle_home / "build"
    build_dir.mkdir(parents=True)
    for crate in STDLIB_NAMES:
        src_dir = rattle_home / "library" / crate / "src"
        src_dir.mkdir(parents=True)
        (src_dir / "lib.rt").write_text(f"// fake {crate}\n", encoding="utf-8")

    fake_rattle = build_dir / "rattle"
    fake_rattle.write_text(
        r"""#!/usr/bin/env python3
import os, pathlib, stat, sys

args = sys.argv[1:]
step = args[0]
out = None
cg_out = None
exp_out = None
crate_name = ""
if_io = False
seed = "0"
i = 1
while i < len(args):
    tok = args[i]
    if tok == "--output":
        out = pathlib.Path(args[i + 1]); i += 2
    elif tok == "--codegen-output":
        cg_out = pathlib.Path(args[i + 1]); i += 2
    elif tok == "--export-output":
        exp_out = pathlib.Path(args[i + 1]); i += 2
    elif tok == "--crate-name":
        crate_name = args[i + 1]; i += 2
    elif tok == "--seed":
        seed = args[i + 1]; i += 2
    elif tok == "--if-io-tests":
        if_io = True; i += 2
    elif tok in ("--interface", "--codegen-interface", "--library-crates", "--feature", "--edition", "--env", "--no-debug-assertions"):
        i += 2
    else:
        i += 1

def write_file(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data, encoding="utf-8")

if step == "test-list":
    write_file(out, (
        "0000000000000001 demo::pass_plain\n"
        "0000000000000002 demo::fail_err\n"
        "0000000000000003 demo::panic_ok panics 626f6f6d\n"
        "0000000000000004 demo::skip_me ignored\n"
        "0000000000000005 demo::pass_io\n"
    ))
elif step == "interface":
    write_file(out, f"rti:{crate_name}")
    if cg_out:
        write_file(cg_out, f"rtc:{crate_name}")
elif step == "bodies":
    write_file(out, f"rtb:{crate_name}")
    if exp_out:
        write_file(exp_out, f"rtg:{crate_name}")
elif step == "object":
    write_file(out, f"obj:{crate_name}")
elif step == "mir":
    if if_io:
        write_file(out, "io-mir")
    else:
        write_file(out, f"mir:{crate_name}")
elif step == "link":
    is_io = crate_name == "rtest_io_harness"
    script = r'''#!/usr/bin/env python3
import sys
tid = sys.argv[1]
is_io = %r
if is_io:
    if tid == "0000000000000005":
        sys.exit(50)
    sys.exit(52)
if tid == "0000000000000001":
    print("hello from pass_plain")
    sys.exit(50)
if tid == "0000000000000002":
    sys.exit(51)
if tid == "0000000000000003":
    sys.stderr.write("panicked at demo.rt:9:1:\nkaboom!\n")
    sys.exit(132)
if tid == "0000000000000004":
    sys.exit(50)
sys.exit(52)
''' % is_io
    write_file(out, script)
    os.chmod(out, stat.S_IRWXU)
elif step == "interpret":
    mir_arg = args[-1]
    tid = pathlib.Path(mir_arg).parent.name
    if crate_name == "rtest_interp_io":
        write_file(out, "returned 50\n" if tid == "0000000000000005" else "returned 52\n")
    elif tid == "0000000000000001":
        write_file(out, "returned 50\n")
    elif tid == "0000000000000002":
        write_file(out, "faulted: Overflow\n  thread 0\n")
    elif tid == "0000000000000003":
        sys.stderr.write("panicked: kaboom!\n")
        write_file(out, "aborted: UserAbort\n")
    else:
        write_file(out, "returned 52\n")
else:
    sys.stderr.write(f"unexpected step {step}\n")
    sys.exit(2)
""",
        encoding="utf-8",
    )
    os.chmod(fake_rattle, stat.S_IRWXU)
    return rattle_home


def test_resolve_crate_entry_and_deps(tmp_path: Path) -> None:
    lib_dir = tmp_path / "my-crate"
    (lib_dir / "src").mkdir(parents=True)
    lib_rt = lib_dir / "src" / "lib.rt"
    lib_rt.write_text("", encoding="utf-8")

    assert resolve_crate_entry(lib_dir) == ("my_crate", lib_rt.resolve())
    assert resolve_crate_entry(lib_rt) == ("my_crate", lib_rt.resolve())
    assert resolve_crate_entry(lib_rt, crate_name="custom") == (
        "custom",
        lib_rt.resolve(),
    )

    single = tmp_path / "solo-test.rt"
    single.write_text("", encoding="utf-8")
    assert resolve_crate_entry(single) == ("solo_test", single.resolve())

    rs_dir = tmp_path / "rust-dialect"
    (rs_dir / "src").mkdir(parents=True)
    lib_rs = rs_dir / "src" / "lib.rs"
    lib_rs.write_text("", encoding="utf-8")
    assert resolve_crate_entry(rs_dir) == ("rust_dialect", lib_rs.resolve())

    with pytest.raises(RTestError):
        resolve_crate_entry(tmp_path / "missing")
    with pytest.raises(RTestError):
        resolve_crate_entry(lib_rt, crate_name="std")
    with pytest.raises(RTestError):
        resolve_crate_entry(lib_rt, crate_name="ygg_runtime")
    with pytest.raises(RTestError):
        resolve_crate_entry(lib_rt, crate_name="rtest_interp_plain")
    with pytest.raises(RTestError):
        resolve_crate_entry(lib_rt, crate_name="bad-name")


def test_sort_user_deps_topo_and_cycles(tmp_path: Path) -> None:
    a = tmp_path / "a.rt"
    b = tmp_path / "b.rt"
    c = tmp_path / "c.rt"
    for p in (a, b, c):
        p.write_text("", encoding="utf-8")

    dep_b = parse_dep_spec(f"b={b},a")
    dep_a = parse_dep_spec(f"a={a}")
    target = CrateSpec(name="app", root=c)
    ordered = sort_user_deps([dep_b, dep_a], target)
    assert [d.name for d in ordered] == ["a", "b"]

    cyc_a = CrateSpec(name="a", root=a, deps=("b",))
    cyc_b = CrateSpec(name="b", root=b, deps=("a",))
    with pytest.raises(RTestError, match="cycle"):
        sort_user_deps([cyc_a, cyc_b], target)

    with pytest.raises(RTestError, match="unknown"):
        sort_user_deps([CrateSpec(name="a", root=a, deps=("ghost",))], target)

    with pytest.raises(RTestError, match="same name"):
        sort_user_deps([dep_a], CrateSpec(name="a", root=c))

    assert parse_env_specs(["FOO=bar", "X=1=2"]) == (("FOO", "bar"), ("X", "1=2"))
    with pytest.raises(RTestError):
        parse_env_specs(["NO_EQUALS"])


def test_dep_iface_args_expands_transitive_stdlib_deps_when_no_std(
    tmp_path: Path,
) -> None:
    stdlib = StdlibArtifacts(
        cache_key="0" * 32,
        cache_root=tmp_path,
        interfaces={name: tmp_path / f"{name}.rti" for name in STDLIB_NAMES},
        codegen_interfaces={name: tmp_path / f"{name}.rtc" for name in STDLIB_NAMES},
        exports={},
        objects={},
        mirs={},
    )
    user_ifaces = {"helper": (tmp_path / "helper.rti", tmp_path / "helper.rtc")}

    def _iface_names(args: list[str]) -> list[str]:
        return [
            Path(args[i + 1]).stem
            for i in range(0, len(args), 2)
            if args[i] == "--interface"
        ]

    alloc_names = _iface_names(
        _dep_iface_args(
            stdlib,
            dep_names=("helper",),
            user_ifaces=user_ifaces,
            user_dep_graph={"helper": ("alloc",)},
            include_std=False,
        )
    )
    assert alloc_names == ["core", "global", "alloc", "helper"]

    heap_names = _iface_names(
        _dep_iface_args(
            stdlib,
            dep_names=("helper",),
            user_ifaces=user_ifaces,
            user_dep_graph={"helper": ("heap",)},
            include_std=False,
        )
    )
    assert heap_names == ["core", "os", "access", "heap", "helper"]

    direct_alloc_names = _iface_names(
        _dep_iface_args(
            stdlib,
            dep_names=("alloc",),
            user_ifaces={},
            user_dep_graph={},
            include_std=False,
        )
    )
    assert direct_alloc_names == ["core", "global", "alloc"]

    std_names = _iface_names(
        _dep_iface_args(
            stdlib,
            dep_names=("helper",),
            user_ifaces=user_ifaces,
            user_dep_graph={"helper": ("std",)},
            include_std=False,
        )
    )
    assert set(std_names) == set(STDLIB_NAMES) | {"helper"}
    assert std_names[-1] == "helper"
    assert std_names.index("os") < std_names.index("access") < std_names.index("heap")
    assert std_names.index("global") < std_names.index("alloc")
    assert std_names.index("heap") < std_names.index("std")
    assert std_names.index("alloc") < std_names.index("std")


def test_filter_test_cases() -> None:
    cases = (
        TestCase("1", "demo::alpha", "pass"),
        TestCase("2", "demo::alpha_two", "pass"),
        TestCase("3", "demo::beta", "ignored"),
    )
    run, skipped, filtered = filter_test_cases(cases)
    assert [c.name for c in run] == ["demo::alpha", "demo::alpha_two"]
    assert [c.name for c in skipped] == ["demo::beta"]
    assert filtered == 0

    run, skipped, filtered = filter_test_cases(
        cases, filters=("demo::alpha",), exact=True
    )
    assert [c.name for c in run] == ["demo::alpha"]
    assert skipped == ()
    assert filtered == 2

    run, skipped, filtered = filter_test_cases(cases, ignored_only=True)
    assert [c.name for c in run] == ["demo::beta"]
    assert skipped == ()
    assert filtered == 2

    run, skipped, filtered = filter_test_cases(cases, include_ignored=True)
    assert len(run) == 3
    assert skipped == ()
    assert filtered == 0


def test_stdlib_cache_key_tracks_content_not_mtime(tmp_path: Path) -> None:
    home = _make_fake_toolchain(tmp_path)
    rattle_bin = home / "build" / "rattle"
    key1 = compute_stdlib_cache_key(home, rattle_bin)
    os.utime(rattle_bin, (0, 0))
    assert compute_stdlib_cache_key(home, rattle_bin) == key1

    core_rt = home / "library" / "core" / "src" / "lib.rt"
    core_rt.write_text("// changed\n", encoding="utf-8")
    os.utime(core_rt, (0, 0))
    assert compute_stdlib_cache_key(home, rattle_bin) != key1


def test_reporting_text_and_junit() -> None:
    report = SuiteReport(
        crate_name="demo",
        backend="interpret",
        results=(
            TestResult(
                case=TestCase("1", "demo::ok", "pass"),
                backend="interpret",
                status="passed",
                reason="",
                duration_s=0.012,
                harness="plain",
                seed=0,
                stdout="hi\x00\x1b[31m!\n",
            ),
            TestResult(
                case=TestCase("2", "demo::ub", "pass"),
                backend="interpret",
                status="failed",
                reason="undefined behavior (Overflow)",
                duration_s=0.02,
                harness="plain",
                seed=0,
                outcome="faulted: Overflow",
            ),
            TestResult(
                case=TestCase("3", "demo::skip", "ignored"),
                backend="interpret",
                status="ignored",
                reason="ignored",
                duration_s=0.0,
                harness="none",
            ),
        ),
        filtered_out=1,
        build_duration_s=0.1,
        total_duration_s=0.15,
    )
    txt = format_text_report(report, show_output=True)
    assert "demo::ok [seed=0] ... ok" in txt
    assert "demo::ub [seed=0] ... FAILED" in txt
    assert "undefined behavior (Overflow)" in txt
    assert "1 passed; 1 failed; 1 ignored; 1 filtered out" in txt

    xml_str = build_junit_xml(report)
    root = ET.fromstring(xml_str)
    suite = root.find("testsuite")
    assert suite is not None
    assert suite.attrib["tests"] == "3"
    assert suite.attrib["failures"] == "1"
    assert suite.attrib["skipped"] == "1"


def test_cli_end_to_end_with_fake_toolchain(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rattle_home = _make_fake_toolchain(tmp_path)
    build_cache = tmp_path / "build-cache"
    crate_dir = tmp_path / "demo"
    (crate_dir / "src").mkdir(parents=True)
    (crate_dir / "src" / "lib.rt").write_text("// demo\n", encoding="utf-8")
    junit_path = tmp_path / "out" / "report.xml"

    rc = main(
        [
            "list",
            str(crate_dir),
            "--rattle-home",
            str(rattle_home),
            "--build-cache-dir",
            str(build_cache),
            "--json",
        ]
    )
    assert rc == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["total"] == 5
    assert listed["crate_name"] == "demo"

    rc = main(
        [
            "run",
            str(crate_dir),
            "--rattle-home",
            str(rattle_home),
            "--build-cache-dir",
            str(build_cache),
            "--junit",
            str(junit_path),
            "--json",
        ]
    )
    assert rc == 1
    run_payload = json.loads(capsys.readouterr().out)
    assert run_payload["ok"] is False
    assert run_payload["summary"]["passed"] == 3
    assert run_payload["summary"]["failed"] == 1
    assert run_payload["summary"]["ignored"] == 1
    assert junit_path.is_file()

    rc = main(
        [
            "run",
            str(crate_dir),
            "--rattle-home",
            str(rattle_home),
            "--build-cache-dir",
            str(build_cache),
            "--backend",
            "interpret",
            "--seeds",
            "0,1",
            "--filter",
            "pass_",
            "--json",
        ]
    )
    assert rc == 0
    interp_payload = json.loads(capsys.readouterr().out)
    assert interp_payload["summary"]["passed"] == 4
    assert interp_payload["summary"]["failed"] == 0

    rc = main(
        [
            "run",
            str(crate_dir),
            "--rattle-home",
            str(rattle_home),
            "--build-cache-dir",
            str(build_cache),
            "--seeds",
            "0",
        ]
    )
    assert rc == 1
    assert "--seeds is only supported" in capsys.readouterr().err

    rc = main(
        [
            "run",
            str(crate_dir),
            "--rattle-home",
            str(rattle_home),
            "--build-cache-dir",
            str(build_cache),
            "--jobs",
            "1",
            "--fail-fast",
            "--json",
        ]
    )
    assert rc == 1
    ff_payload = json.loads(capsys.readouterr().out)
    assert ff_payload["ok"] is False
    assert ff_payload["summary"]["failed"] == 1

    rc = main(
        [
            "run",
            str(crate_dir),
            "--rattle-home",
            str(rattle_home),
            "--build-cache-dir",
            str(build_cache),
            "--timeout",
            "nan",
        ]
    )
    assert rc == 1
    assert "finite positive" in capsys.readouterr().err

    unrelated = build_cache / "keep-me.txt"
    unrelated.write_text("do not delete\n", encoding="utf-8")
    rc = main(
        [
            "cache",
            "clean",
            "--build-cache-dir",
            str(build_cache),
        ]
    )
    assert rc == 0
    assert not (build_cache / "stdlib").exists()
    assert unrelated.is_file()
