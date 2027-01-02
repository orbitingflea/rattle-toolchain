from __future__ import annotations

import signal
from pathlib import Path

import pytest

from xrun.env import ToolchainError
from xrun.graph import CrateOptions, CrateSpec, resolve_crate_graph
from xrun.models import classify_process_exit, parse_interpreter_outcome
from xrun.native import (
    build_native,
    list_tests,
    parse_test_list_line,
    run_interpret,
    run_native,
)
from xrun.stdlib import clean_cache, compute_stdlib_cache_key, ensure_stdlib
from xrun.wasm import run_wasm


@pytest.mark.parametrize(
    ("raw", "expected_kind", "expected_code"),
    [
        ("returned 0\n", "ok", 0),
        ("returned 5\n", "exit", 5),
        ("returned a value that isn't a scalar\n", "ok", 0),
        ("exited with status 0\n  thread 0", "ok", 0),
        ("exited with status 7\n  thread 0", "exit", 7),
        ("aborted: UserAbort\n  thread 0", "abort", 132),
        ("faulted: Overflow\n  thread 0", "fault", None),
        ("deadlocked\n", "deadlock", None),
        ("", "error", None),
        ("unexpected line", "error", None),
    ],
)
def test_parse_interpreter_outcome(
    raw: str,
    expected_kind: str,
    expected_code: int | None,
) -> None:
    kind, code, _detail = parse_interpreter_outcome(raw)
    assert kind == expected_kind
    assert code == expected_code


def test_stdlib_cache_reuses_and_invalidates(
    fake_toolchain, monkeypatch, tmp_path: Path
) -> None:
    log_file = tmp_path / "rattle.log"
    monkeypatch.setenv("FAKE_RATTLE_LOG", str(log_file))

    key1 = compute_stdlib_cache_key(fake_toolchain)
    art1 = ensure_stdlib(
        fake_toolchain, need_objects=True, need_mir=True, profile="dev"
    )
    first_calls = log_file.read_text(encoding="utf-8").splitlines()
    assert len(first_calls) == 7 * 4
    assert art1.cache_key == key1

    ensure_stdlib(fake_toolchain, need_objects=True, need_mir=True, profile="dev")
    second_calls = log_file.read_text(encoding="utf-8").splitlines()
    assert second_calls == first_calls

    core_src = fake_toolchain.library_dir / "core" / "src" / "lib.rt"
    core_src.write_text("// modified stdlib core\n", encoding="utf-8")
    key2 = compute_stdlib_cache_key(fake_toolchain)
    assert key2 != key1

    cleaned = clean_cache(fake_toolchain)
    assert not cleaned.exists()

    foreign_cache = tmp_path / "foreign-project"
    foreign_stdlib = foreign_cache / "stdlib"
    foreign_stdlib.mkdir(parents=True)
    precious = foreign_stdlib / "keep.rt"
    precious.write_text("fn keep() {}\n", encoding="utf-8")
    foreign_paths = fake_toolchain.__class__(
        rattle_home=fake_toolchain.rattle_home,
        rattle_bin=fake_toolchain.rattle_bin,
        library_dir=fake_toolchain.library_dir,
        wasm_dir=fake_toolchain.wasm_dir,
        wasm_cli=fake_toolchain.wasm_cli,
        cache_dir=foreign_cache,
    )
    with pytest.raises(ToolchainError, match="missing .rattle-xrun-cache marker"):
        clean_cache(foreign_paths)
    with pytest.raises(ToolchainError, match="without .rattle-xrun-cache marker"):
        ensure_stdlib(foreign_paths)
    assert precious.is_file()


def test_native_interpret_wasm_and_test_list(fake_toolchain, tmp_path: Path) -> None:
    prog = tmp_path / "sample.rt"
    prog.write_text(
        "//@stdout=hello 42\n"
        "//@echo-args=1\n"
        "//@wasm-missing=sample::foo needs ioctl\n"
        "//@tests=aaa111 sample::t_ok\\nbbb222 sample::t_panic panics 626f6f6d\\nccc333 sample::t_ign ignored\\nddd444 sample::t_any_panic panics \n",
        encoding="utf-8",
    )
    graph = resolve_crate_graph(prog)

    bin_out = tmp_path / "sample_bin"
    compile_ms = build_native(fake_toolchain, graph, bin_out)
    assert compile_ms >= 0.0
    assert bin_out.is_file()

    nat = run_native(fake_toolchain, graph, args=("arg1", "arg2"))
    assert nat.kind == "ok"
    assert nat.exit_code == 0
    assert nat.stdout == "sample|arg1|arg2\nhello 42\n"

    wasm = run_wasm(fake_toolchain, graph, args=("arg1", "arg2"))
    assert wasm.kind == "ok"
    assert wasm.exit_code == 0
    assert wasm.stdout == "sample|arg1|arg2\nhello 42\n"
    assert len(wasm.missing) == 1
    assert wasm.missing[0].function == "sample::foo"
    assert wasm.missing[0].needs == "ioctl"

    interp = run_interpret(fake_toolchain, graph, seed=3, label="interpret(seed=3)")
    assert interp.backend == "interpret(seed=3)"
    assert interp.kind == "ok"
    assert interp.seed == 3

    tests = list_tests(fake_toolchain, graph)
    assert len(tests) == 4
    assert tests[0].test_id == "aaa111"
    assert tests[0].should_panic is False
    assert tests[0].ignored is False
    assert tests[1].test_id == "bbb222"
    assert tests[1].should_panic is True
    assert tests[1].expected == "boom"
    assert tests[2].test_id == "ccc333"
    assert tests[2].ignored is True
    assert tests[2].should_panic is False
    assert tests[3].test_id == "ddd444"
    assert tests[3].should_panic is True
    assert tests[3].expected == ""

    with pytest.raises(ToolchainError, match="Invalid hex panic message"):
        parse_test_list_line("aaa111 sample::bad panics not-hex")


def test_max_type_depth_propagates_to_object_and_link(
    fake_toolchain, tmp_path: Path
) -> None:
    prog = tmp_path / "deep.rt"
    prog.write_text("//@stdout=ok\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)
    opts = CrateOptions(max_type_depth=256)
    res = run_native(fake_toolchain, graph, options=opts)
    assert res.kind == "ok"
    assert res.stdout == "ok\n"


def test_wasm_rejects_nested_deps_and_unsupported_options(
    fake_toolchain, tmp_path: Path
) -> None:
    util = tmp_path / "util.rt"
    mid = tmp_path / "mid.rt"
    app = tmp_path / "app.rt"
    for p in (util, mid, app):
        p.write_text("\n", encoding="utf-8")

    nested_graph = resolve_crate_graph(
        app,
        None,
        [
            CrateSpec(name="util", root=util),
            CrateSpec(name="mid", root=mid, deps=("util",)),
        ],
    )
    res_nested = run_wasm(fake_toolchain, nested_graph)
    assert res_nested.kind == "compile_error"
    assert "nested user dependencies" in res_nested.detail

    stdlib_dep_graph = resolve_crate_graph(
        app,
        None,
        [CrateSpec(name="util", root=util, deps=("alloc",))],
    )
    res_stdlib_dep = run_wasm(fake_toolchain, stdlib_dep_graph)
    assert res_stdlib_dep.kind == "compile_error"
    assert "explicit stdlib dependencies" in res_stdlib_dep.detail

    assert classify_process_exit(132) == ("exit", 132)
    assert classify_process_exit(133) == ("exit", 133)
    assert classify_process_exit(-int(signal.SIGILL)) == ("abort", 132)
    assert classify_process_exit(-int(signal.SIGTRAP)) == ("trap", 133)
    assert classify_process_exit(132, wasm_host=True) == ("abort", 132)
    assert classify_process_exit(133, wasm_host=True) == ("trap", 133)

    simple_graph = resolve_crate_graph(app)
    res_opt = run_wasm(
        fake_toolchain, simple_graph, options=CrateOptions(features=("app/x",))
    )
    assert res_opt.kind == "compile_error"
    assert "--feature" in res_opt.detail

    renamed_graph = resolve_crate_graph(app, crate_name="custom_app")
    res_renamed = run_wasm(fake_toolchain, renamed_graph)
    assert res_renamed.kind == "compile_error"
    assert "derives crate name 'app'" in res_renamed.detail

    flat_main = tmp_path / "flat-pkg" / "main.rt"
    flat_main.parent.mkdir()
    flat_main.write_text("\n", encoding="utf-8")
    flat_graph = resolve_crate_graph(flat_main)
    res_flat = run_wasm(fake_toolchain, flat_graph)
    assert res_flat.kind == "compile_error"
    assert "cannot build it as 'flat_pkg'" in res_flat.detail

    alt_bin = tmp_path / "alt-rattle"
    alt_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    alt_bin.chmod(0o755)
    override_paths = fake_toolchain.__class__(
        rattle_home=fake_toolchain.rattle_home,
        rattle_bin=alt_bin,
        library_dir=fake_toolchain.library_dir,
        wasm_dir=fake_toolchain.wasm_dir,
        wasm_cli=fake_toolchain.wasm_cli,
        cache_dir=fake_toolchain.cache_dir,
    )
    res_override = run_wasm(override_paths, simple_graph)
    assert res_override.kind == "compile_error"
    assert "overridden compiler" in res_override.detail

    no_wasm = fake_toolchain.__class__(
        rattle_home=fake_toolchain.rattle_home,
        rattle_bin=fake_toolchain.rattle_bin,
        library_dir=fake_toolchain.library_dir,
        wasm_dir=None,
        wasm_cli=None,
        cache_dir=fake_toolchain.cache_dir,
    )
    with pytest.raises(ToolchainError, match="not configured"):
        run_wasm(no_wasm, simple_graph)
