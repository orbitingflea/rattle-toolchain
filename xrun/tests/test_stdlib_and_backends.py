from __future__ import annotations

import signal
from pathlib import Path

import pytest

from xrun.cli import main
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
        ("returned 256\n", "ok", 0),
        ("returned -1\n", "exit", 255),
        ("returned a value that isn't a scalar\n", "ok", 0),
        ("exited with status 0\n  thread 0", "ok", 0),
        ("exited with status 7\n  thread 0", "exit", 7),
        ("exited with status 256\n  thread 0", "ok", 0),
        ("exited with status 257\n  thread 0", "exit", 1),
        ("exited with status -1\n  thread 0", "exit", 255),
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

    ext_mod = tmp_path / "ext_stdlib_mod"
    ext_mod.mkdir()
    ext_rt = ext_mod / "extra.rt"
    ext_rt.write_text("fn ext1() {}\n", encoding="utf-8")
    core_dir = fake_toolchain.library_dir / "core" / "src"
    (core_dir / "linked_mod").symlink_to(ext_mod, target_is_directory=True)
    (core_dir / "self_cycle").symlink_to(core_dir, target_is_directory=True)
    key_link1 = compute_stdlib_cache_key(fake_toolchain)
    ext_rt.write_text("fn ext2() {}\n", encoding="utf-8")
    key_link2 = compute_stdlib_cache_key(fake_toolchain)
    assert key_link2 != key_link1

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
    assert classify_process_exit(256) == ("ok", 0)
    assert classify_process_exit(-int(signal.SIGILL)) == ("abort", 132)
    assert classify_process_exit(-int(signal.SIGTRAP)) == ("trap", 133)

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


def test_wasm_distinguishes_exit_132_133_from_abort_and_trap(
    fake_toolchain, tmp_path: Path
) -> None:
    for code in (132, 133):
        prog = tmp_path / f"exit_{code}.rt"
        prog.write_text(f"//@exit={code}\n", encoding="utf-8")
        graph = resolve_crate_graph(prog)
        nat = run_native(fake_toolchain, graph)
        wasm = run_wasm(fake_toolchain, graph)
        assert nat.kind == "exit"
        assert nat.exit_code == code
        assert wasm.kind == "exit"
        assert wasm.exit_code == code

    host_dir = fake_toolchain.wasm_dir / "host"
    (host_dir / "host.js").write_text(
        r"""
export class Exit extends Error {
  constructor(status) {
    super(`exited ${status}`);
    this.status = status;
  }
}
export class Abort extends Error {
  constructor(kind, text = "") {
    super(text || `abort ${kind}`);
    this.kind = kind;
  }
}
export function notesOf(module) {
  return module.notes;
}
export function giveInputs() {}
export function createHost() {
  return { rattle: {}, attach() {} };
}
""",
        encoding="utf-8",
    )
    (host_dir / "kernel.js").write_text(
        r"""
export const WAITS = Symbol("waits");
export function createKernel() {
  return {
    has: () => false,
    call: () => 0n,
    next: Infinity,
    tick() {},
    attach() {},
    close() {},
  };
}
""",
        encoding="utf-8",
    )
    (host_dir / "node-network.js").write_text(
        "export function nodeNetwork() { return { settle() {} }; }\n",
        encoding="utf-8",
    )
    (host_dir / "threads.js").write_text(
        r"""
import { Abort, Exit } from "./host.js";
export const endOf = (error) =>
  error instanceof Exit ? { status: error.status }
  : error instanceof Abort ? { kind: error.kind, text: error.message }
  : { error: String(error) };
export function createPool(module, { onEnd }) {
  return {
    async runMain() {
      const mode = module.directives["wasm-mode"];
      if (mode === "threaded-exit-132") onEnd({ status: 132 });
      else if (mode === "threaded-abort") onEnd({ kind: 0, text: "thread panic" });
      else if (mode === "threaded-trap") onEnd({ kind: 1, text: "ran out of stack" });
      else if (mode === "threaded-runtime-trap") {
        onEnd({ error: "RuntimeError: divide by zero\n    at wasm://wasm/0:1:1" });
      }
      else if (mode === "threaded-stack-range-error") {
        onEnd({ error: "RangeError: Maximum call stack size exceeded\n    at wasm://wasm/0:1:1" });
      }
      else if (mode === "threaded-host-range-error") {
        onEnd({ error: "RangeError: invalid buffer length\n    at host.js:1:1" });
      }
      else onEnd({ status: 0 });
    },
  };
}
""",
        encoding="utf-8",
    )
    (host_dir / "node-thread.js").write_text("// stub\n", encoding="utf-8")
    (host_dir / "node.js").write_text(
        r"""
import { Abort, Exit } from "./host.js";
export function writeAll() {}
globalThis.WebAssembly = {
  RuntimeError: globalThis.WebAssembly.RuntimeError,
  Module: class {
    constructor(bytes) {
      this.directives = JSON.parse(Buffer.from(bytes).toString("utf8"));
      const mode = this.directives["wasm-mode"] || "";
      this.notes = mode.startsWith("threaded-") ? { threads: {} } : {};
    }
  },
  Instance: class {
    constructor(module) {
      const d = module.directives;
      this.exports = {
        memory: {},
        main() {
          const mode = d["wasm-mode"];
          if (mode === "exit-132") throw new Exit(132);
          if (mode === "exit-133") throw new Exit(133);
          if (mode === "abort") throw new Abort(0, "panicked: boom");
          if (mode === "trap") throw new Abort(1, "ran out of stack");
          if (mode === "runtime-trap") {
            throw new WebAssembly.RuntimeError("memory access out of bounds");
          }
          if (mode === "stack-range-error") {
            throw new RangeError("Maximum call stack size exceeded");
          }
          if (mode === "host-range-error") {
            throw new RangeError("invalid buffer length");
          }
          if (mode === "nan-status") return Number.NaN;
          if (mode === "crash") {
            process.stderr.write("program stderr before crash\n");
            throw new Error("unexpected host failure");
          }
          return Number(d["wasm-exit"] ?? d["exit"] ?? "0");
        },
      };
    }
  },
};
""",
        encoding="utf-8",
    )

    cases = [
        ("exit-132", "exit", 132),
        ("exit-133", "exit", 133),
        ("abort", "abort", 132),
        ("trap", "trap", 133),
        ("runtime-trap", "trap", 133),
        ("stack-range-error", "trap", 133),
        ("threaded-exit-132", "exit", 132),
        ("threaded-abort", "abort", 132),
        ("threaded-trap", "trap", 133),
        ("threaded-runtime-trap", "trap", 133),
        ("threaded-stack-range-error", "trap", 133),
    ]
    for mode, expected_kind, expected_code in cases:
        prog = tmp_path / f"structured_{mode.replace('-', '_')}.rt"
        prog.write_text(f"//@wasm-mode={mode}\n", encoding="utf-8")
        res = run_wasm(fake_toolchain, resolve_crate_graph(prog))
        assert res.kind == expected_kind, f"{mode}: {res}"
        assert res.exit_code == expected_code, f"{mode}: {res}"

    for mode, expected_err in (
        ("crash", "unexpected host failure"),
        ("host-range-error", "invalid buffer length"),
        ("threaded-host-range-error", "invalid buffer length"),
        ("nan-status", "invalid wasm exit status"),
    ):
        err_prog = tmp_path / f"structured_{mode.replace('-', '_')}.rt"
        err_prog.write_text(f"//@wasm-mode={mode}\n", encoding="utf-8")
        err_res = run_wasm(fake_toolchain, resolve_crate_graph(err_prog))
        assert err_res.kind == "error", f"{mode}: {err_res}"
        assert expected_err in err_res.detail
        if mode == "crash":
            assert err_res.stderr == "program stderr before crash\n"
            assert "program stderr before crash" not in err_res.detail


def test_wasm_falls_back_to_run_when_structured_exports_missing(
    fake_toolchain, tmp_path: Path
) -> None:
    host_dir = fake_toolchain.wasm_dir / "host"
    for name in (
        "host.js",
        "kernel.js",
        "node-network.js",
        "threads.js",
        "node-thread.js",
    ):
        (host_dir / name).write_text(
            "export const placeholder = 1;\n", encoding="utf-8"
        )

    prog = tmp_path / "fallback.rt"
    prog.write_text("//@stdout=fallback-ok\n", encoding="utf-8")
    graph = resolve_crate_graph(prog)

    res_no_write_all = run_wasm(fake_toolchain, graph)
    assert res_no_write_all.kind == "ok"
    assert res_no_write_all.stdout == "fallback-ok\n"

    orig_node = (host_dir / "node.js").read_text(encoding="utf-8")
    (host_dir / "node.js").write_text(
        orig_node + "\nexport function writeAll() {}\n", encoding="utf-8"
    )
    res_missing_internals = run_wasm(fake_toolchain, graph)
    assert res_missing_internals.kind == "ok"
    assert res_missing_internals.stdout == "fallback-ok\n"


def test_cli_run_wasm_host_error_does_not_duplicate_stderr(
    fake_toolchain, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    host_dir = fake_toolchain.wasm_dir / "host"
    (host_dir / "node.js").write_text(
        r"""
export async function run(bytes) {
  const directives = JSON.parse(Buffer.from(bytes).toString("utf8"));
  process.stderr.write("prog-err-line\n");
  if (directives["host-fail"] === "throw") {
    setInterval(() => {}, 10000);
    throw new Error("boom host exception");
  }
  if (directives["host-fail"] === "exit2") {
    process.stderr.write("raw host crash\n");
    process.exit(2);
  }
  return 0;
}
""",
        encoding="utf-8",
    )
    base_flags = [
        "--rattle-home",
        str(fake_toolchain.rattle_home),
        "--wasm-dir",
        str(fake_toolchain.wasm_dir),
        "--cache-dir",
        str(fake_toolchain.cache_dir),
    ]

    throw_prog = tmp_path / "throw_fail.rt"
    throw_prog.write_text("//@host-fail=throw\n", encoding="utf-8")
    assert (
        main(
            [
                *base_flags,
                "run",
                "--backend",
                "wasm",
                "--timeout",
                "2",
                str(throw_prog),
            ]
        )
        == 1
    )
    throw_err = capsys.readouterr().err
    assert throw_err.count("prog-err-line") == 1
    assert throw_err.count("boom host exception") == 1
    assert "host/node.js" in throw_err

    exit2_prog = tmp_path / "exit2_fail.rt"
    exit2_prog.write_text("//@host-fail=exit2\n", encoding="utf-8")
    assert main([*base_flags, "run", "--backend", "wasm", str(exit2_prog)]) == 2
    exit2_err = capsys.readouterr().err
    assert exit2_err.count("prog-err-line") == 1
    assert exit2_err.count("raw host crash") == 1
    assert "rattle-xrun [wasm] error (exit 2)" in exit2_err
