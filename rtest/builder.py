"""Compilation of user crates, test lists, and backend-specific test harnesses."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from .cache import StdlibArtifacts
from .graph import sort_user_deps
from .models import BackendName, CrateSpec, RTestError, TestCase
from .protocol import (
    PLAIN_HARNESS_RT,
    PROTOCOL_RT,
    WITH_IO_HARNESS_RT,
    parse_test_list,
)
from .toolchain_env import ALL_LIBRARY_CRATES, STDLIB_DAG, STDLIB_NAMES, ToolchainEnv

_STDLIB_DEPS: dict[str, tuple[str, ...]] = dict(STDLIB_DAG)


@dataclass(frozen=True)
class BuiltTestSuite:
    """Compiled test artifacts ready for execution by `runner.py`."""

    target: CrateSpec
    backend: BackendName | Literal["list"]
    cases: tuple[TestCase, ...]
    has_io_tests: bool
    work_dir: Path
    plain_binary: Path | None = None
    io_binary: Path | None = None
    plain_wasm: Path | None = None
    io_wasm: Path | None = None
    wasm_runner_js: Path | None = None
    interpret_mirs: tuple[Path, ...] = ()
    interpret_iface_args: tuple[str, ...] = ()


def _crate_option_args(spec: CrateSpec) -> list[str]:
    args: list[str] = []
    for feat in spec.features:
        args.extend(["--feature", f"{spec.name}/{feat}"])
    if spec.edition:
        args.extend(["--edition", f"{spec.name}/{spec.edition}"])
    if spec.no_debug_assertions:
        args.extend(["--no-debug-assertions", spec.name])
    for key, val in spec.env:
        args.extend(["--env", f"{spec.name}/{key}={val}"])
    return args


def _run_cmd(cmd: Sequence[str], *, label: str) -> None:
    try:
        proc = subprocess.run(
            list(cmd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise RTestError(f"Failed to execute {label}: {exc}") from exc
    if proc.returncode != 0:
        detail = (
            proc.stderr or proc.stdout
        ).strip() or f"exit status {proc.returncode}"
        raise RTestError(f"{label} failed:\n{detail}")


def _write_harness_sources(harness_dir: Path) -> tuple[Path, Path]:
    harness_dir.mkdir(parents=True, exist_ok=True)
    (harness_dir / "protocol.rt").write_text(PROTOCOL_RT, encoding="utf-8")
    plain_rt = harness_dir / "plain.rt"
    io_rt = harness_dir / "with_io.rt"
    plain_rt.write_text(PLAIN_HARNESS_RT, encoding="utf-8")
    io_rt.write_text(WITH_IO_HARNESS_RT, encoding="utf-8")
    return plain_rt, io_rt


def _write_wasm_helpers(work_dir: Path, wasm_dir: Path) -> tuple[Path, Path]:
    mir_url = (wasm_dir / "src" / "mir.ts").resolve().as_uri()
    link_url = (wasm_dir / "src" / "link.ts").resolve().as_uri()
    host_url = (wasm_dir / "host" / "node.js").resolve().as_uri()

    compile_js = work_dir / "rtest_compile_wasm.mjs"
    compile_js.write_text(
        'import { readFileSync, writeFileSync } from "node:fs";\n'
        f'import {{ readMir }} from "{mir_url}";\n'
        f'import {{ compile }} from "{link_url}";\n'
        "const [outPath, ...mirPaths] = process.argv.slice(2);\n"
        "const mirs = mirPaths.map((p) => readMir(readFileSync(p)));\n"
        "const { bytes } = compile(mirs, { stackSize: 8 << 20, maxMemory: 2 ** 32 });\n"
        "writeFileSync(outPath, bytes);\n",
        encoding="utf-8",
    )

    runner_js = work_dir / "rtest_run_wasm.mjs"
    runner_js.write_text(
        'import { readFileSync } from "node:fs";\n'
        f'import {{ run }} from "{host_url}";\n'
        "const [wasmPath, testId] = process.argv.slice(2);\n"
        'const code = await run(readFileSync(wasmPath), { args: ["rattle-test", testId] });\n'
        "process.exitCode = code;\n",
        encoding="utf-8",
    )
    return compile_js, runner_js


def _std_iface_args(stdlib: StdlibArtifacts, *, include_std: bool) -> list[str]:
    names = STDLIB_NAMES if include_std else ("core",)
    args: list[str] = []
    for name in names:
        args.extend(
            [
                "--interface",
                str(stdlib.interfaces[name]),
                "--codegen-interface",
                str(stdlib.codegen_interfaces[name]),
            ]
        )
    return args


def _dep_iface_args(
    stdlib: StdlibArtifacts,
    dep_names: Sequence[str],
    user_ifaces: dict[str, tuple[Path, Path]],
    user_dep_graph: dict[str, tuple[str, ...]],
    *,
    include_std: bool,
) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for name in STDLIB_NAMES if include_std else ("core",):
        seen.add(name)
        ordered.append(name)

    def add_transitive(name: str) -> None:
        if name in seen:
            return
        children = _STDLIB_DEPS.get(name)
        if children is None:
            children = user_dep_graph.get(name, ())
        for child in children:
            add_transitive(child)
        seen.add(name)
        ordered.append(name)

    for name in dep_names:
        add_transitive(name)

    args: list[str] = []
    for name in ordered:
        if name in stdlib.interfaces:
            rti, rtc = stdlib.interfaces[name], stdlib.codegen_interfaces[name]
        else:
            rti, rtc = user_ifaces[name]
        args.extend(["--interface", str(rti), "--codegen-interface", str(rtc)])
    return args


def _compile_native_harness(
    rattle_bin: Path,
    *,
    crate_name: str,
    src_path: Path,
    work_dir: Path,
    harness_ifaces: Sequence[str],
    all_exports: Sequence[str],
    all_objects: Sequence[str],
    optimize_o3: bool,
    if_io_rti: Path | None = None,
) -> Path | None:
    rtb = work_dir / f"{crate_name}.rtb"
    bodies_cmd = [
        str(rattle_bin),
        "bodies",
        "--crate-name",
        crate_name,
        "--output",
        str(rtb),
        "--library-crates",
        ALL_LIBRARY_CRATES,
    ]
    if if_io_rti is not None:
        bodies_cmd.extend(["--if-io-tests", str(if_io_rti)])
    bodies_cmd.extend([*harness_ifaces, str(src_path)])
    _run_cmd(bodies_cmd, label=f"rattle bodies ({crate_name})")
    if if_io_rti is not None and (not rtb.is_file() or rtb.stat().st_size == 0):
        return None

    obj = work_dir / f"{crate_name}.o"
    binary = work_dir / crate_name
    obj_cmd = [
        str(rattle_bin),
        "object",
        "--crate-name",
        crate_name,
        "--output",
        str(obj),
        "--library-crates",
        ALL_LIBRARY_CRATES,
    ]
    if optimize_o3:
        obj_cmd.append("-O3")
    obj_cmd.extend([str(rtb), *all_exports])
    _run_cmd(obj_cmd, label=f"rattle object ({crate_name})")
    _run_cmd(
        [
            str(rattle_bin),
            "link",
            "--unproved",
            "--crate-name",
            crate_name,
            "--output",
            str(binary),
            "--library-crates",
            ALL_LIBRARY_CRATES,
            *all_objects,
            str(obj),
        ],
        label=f"rattle link ({crate_name})",
    )
    return binary


def _compile_user_crate(
    env: ToolchainEnv,
    stdlib: StdlibArtifacts,
    spec: CrateSpec,
    ifaces: Sequence[str],
    *,
    work_dir: Path,
    prior_exports: Sequence[Path],
    need_native: bool,
    need_mir: bool,
    optimize_o3: bool,
    with_tests: bool,
) -> tuple[Path, Path, Path | None, Path | None, Path | None]:
    flags = _crate_option_args(spec)
    test_flag = ["--tests"] if with_tests else []
    rti = work_dir / f"{spec.name}.rti"
    rtc = work_dir / f"{spec.name}.rtc"
    _run_cmd(
        [
            str(env.rattle_bin),
            "interface",
            *test_flag,
            "--crate-name",
            spec.name,
            "--output",
            str(rti),
            "--codegen-output",
            str(rtc),
            "--library-crates",
            ALL_LIBRARY_CRATES,
            *flags,
            *ifaces,
            str(spec.root),
        ],
        label=f"rattle interface ({spec.name})",
    )

    rtg: Path | None = None
    obj: Path | None = None
    if need_native:
        rtb = work_dir / f"{spec.name}.rtb"
        rtg = work_dir / f"{spec.name}.rtg"
        obj = work_dir / f"{spec.name}.o"
        _run_cmd(
            [
                str(env.rattle_bin),
                "bodies",
                *test_flag,
                "--crate-name",
                spec.name,
                "--output",
                str(rtb),
                "--export-output",
                str(rtg),
                "--library-crates",
                ALL_LIBRARY_CRATES,
                *flags,
                *ifaces,
                str(spec.root),
            ],
            label=f"rattle bodies ({spec.name})",
        )
        obj_cmd = [
            str(env.rattle_bin),
            "object",
            *test_flag,
            "--crate-name",
            spec.name,
            "--output",
            str(obj),
            "--library-crates",
            ALL_LIBRARY_CRATES,
            *flags,
        ]
        if optimize_o3:
            obj_cmd.append("-O3")
        obj_cmd.extend(
            [
                str(rtb),
                *(str(p) for p in stdlib.ordered_exports()),
                *(str(p) for p in prior_exports),
            ]
        )
        _run_cmd(obj_cmd, label=f"rattle object ({spec.name})")

    mir: Path | None = None
    if need_mir:
        mir = work_dir / f"{spec.name}.mir"
        _run_cmd(
            [
                str(env.rattle_bin),
                "mir",
                *test_flag,
                "--crate-name",
                spec.name,
                "--output",
                str(mir),
                "--library-crates",
                ALL_LIBRARY_CRATES,
                *flags,
                *ifaces,
                str(spec.root),
            ],
            label=f"rattle mir ({spec.name})",
        )
    return rti, rtc, rtg, obj, mir


def build_test_suite(
    env: ToolchainEnv,
    stdlib: StdlibArtifacts,
    target: CrateSpec,
    user_deps: Sequence[CrateSpec],
    *,
    backend: BackendName | Literal["list"],
    work_dir: Path,
) -> BuiltTestSuite:
    """Compile target crate, dependencies, test-list, and backend-specific harnesses."""
    sorted_deps = sort_user_deps(user_deps, target)
    work_dir.mkdir(parents=True, exist_ok=True)
    need_native = backend in ("native", "native-o3")
    need_mir = backend in ("interpret", "wasm")
    optimize_o3 = backend == "native-o3"

    user_ifaces: dict[str, tuple[Path, Path]] = {}
    user_dep_graph: dict[str, tuple[str, ...]] = {d.name: d.deps for d in sorted_deps}
    user_exports: list[Path] = []
    user_objects: list[Path] = []
    user_mirs: list[Path] = []

    for dep in sorted_deps:
        dep_ifaces = _dep_iface_args(
            stdlib,
            dep.deps,
            user_ifaces,
            user_dep_graph,
            include_std=not dep.no_std,
        )
        rti, rtc, rtg, obj, mir = _compile_user_crate(
            env,
            stdlib,
            dep,
            dep_ifaces,
            work_dir=work_dir,
            prior_exports=user_exports,
            need_native=need_native,
            need_mir=need_mir,
            optimize_o3=optimize_o3,
            with_tests=False,
        )
        user_ifaces[dep.name] = (rti, rtc)
        if rtg is not None and obj is not None:
            user_exports.append(rtg)
            user_objects.append(obj)
        if mir is not None:
            user_mirs.append(mir)

    target_ifaces = _dep_iface_args(
        stdlib,
        tuple(d.name for d in sorted_deps),
        user_ifaces,
        user_dep_graph,
        include_std=not target.no_std,
    )
    target_flags = _crate_option_args(target)

    test_list_path = work_dir / f"{target.name}.tests"
    _run_cmd(
        [
            str(env.rattle_bin),
            "test-list",
            "--tests",
            "--crate-name",
            target.name,
            "--output",
            str(test_list_path),
            "--library-crates",
            ALL_LIBRARY_CRATES,
            *target_flags,
            *target_ifaces,
            str(target.root),
        ],
        label=f"rattle test-list ({target.name})",
    )
    cases = parse_test_list(test_list_path.read_text(encoding="utf-8"))

    if backend == "list":
        return BuiltTestSuite(
            target=target,
            backend="list",
            cases=cases,
            has_io_tests=False,
            work_dir=work_dir,
        )

    target_rti, target_rtc, target_rtg, target_obj, target_mir = _compile_user_crate(
        env,
        stdlib,
        target,
        target_ifaces,
        work_dir=work_dir,
        prior_exports=user_exports,
        need_native=need_native and bool(cases),
        need_mir=need_mir and bool(cases),
        optimize_o3=optimize_o3,
        with_tests=True,
    )
    if not cases:
        return BuiltTestSuite(
            target=target,
            backend=backend,
            cases=(),
            has_io_tests=False,
            work_dir=work_dir,
        )

    harness_ifaces = [
        *_std_iface_args(stdlib, include_std=True),
        "--interface",
        str(target_rti),
        "--codegen-interface",
        str(target_rtc),
    ]
    plain_rt, io_rt = _write_harness_sources(work_dir / "harness")

    if need_native:
        assert target_rtg is not None and target_obj is not None
        all_exports = [
            *(str(p) for p in stdlib.ordered_exports()),
            *(str(p) for p in user_exports),
            str(target_rtg),
        ]
        all_objects = [
            *(str(p) for p in stdlib.ordered_objects()),
            *(str(p) for p in user_objects),
            str(target_obj),
        ]
        plain_bin = _compile_native_harness(
            env.rattle_bin,
            crate_name="rtest_plain_harness",
            src_path=plain_rt,
            work_dir=work_dir,
            harness_ifaces=harness_ifaces,
            all_exports=all_exports,
            all_objects=all_objects,
            optimize_o3=optimize_o3,
        )
        io_bin = _compile_native_harness(
            env.rattle_bin,
            crate_name="rtest_io_harness",
            src_path=io_rt,
            work_dir=work_dir,
            harness_ifaces=harness_ifaces,
            all_exports=all_exports,
            all_objects=all_objects,
            optimize_o3=optimize_o3,
            if_io_rti=target_rti,
        )
        return BuiltTestSuite(
            target=target,
            backend=backend,
            cases=cases,
            has_io_tests=io_bin is not None,
            work_dir=work_dir,
            plain_binary=plain_bin,
            io_binary=io_bin,
        )

    assert need_mir and target_mir is not None
    io_mir_probe = work_dir / "rtest_io_harness.mir"
    _run_cmd(
        [
            str(env.rattle_bin),
            "mir",
            "--crate-name",
            "rtest_io_harness",
            "--output",
            str(io_mir_probe),
            "--library-crates",
            ALL_LIBRARY_CRATES,
            "--if-io-tests",
            str(target_rti),
            *harness_ifaces,
            str(io_rt),
        ],
        label="rattle mir (io harness probe)",
    )
    has_io_tests = io_mir_probe.is_file() and io_mir_probe.stat().st_size > 0

    if backend == "interpret":
        return BuiltTestSuite(
            target=target,
            backend="interpret",
            cases=cases,
            has_io_tests=has_io_tests,
            work_dir=work_dir,
            interpret_mirs=(*stdlib.ordered_mirs(), *user_mirs, target_mir),
            interpret_iface_args=tuple(harness_ifaces),
        )

    if env.wasm_dir is None or env.node_bin is None or stdlib.ygg_runtime_mir is None:
        raise RTestError("WebAssembly backend environment is incomplete")

    plain_mir = work_dir / "rtest_plain_harness.mir"
    _run_cmd(
        [
            str(env.rattle_bin),
            "mir",
            "--crate-name",
            "rtest_plain_harness",
            "--output",
            str(plain_mir),
            "--library-crates",
            ALL_LIBRARY_CRATES,
            *harness_ifaces,
            str(plain_rt),
        ],
        label="rattle mir (plain harness)",
    )

    compile_js, runner_js = _write_wasm_helpers(work_dir, env.wasm_dir)
    base_wasm_mirs = [
        *(str(p) for p in stdlib.ordered_mirs()),
        str(stdlib.ygg_runtime_mir),
        *(str(p) for p in user_mirs),
        str(target_mir),
    ]
    plain_wasm = work_dir / "rtest_plain_harness.wasm"
    _run_cmd(
        [
            env.node_bin,
            "--experimental-strip-types",
            "--no-warnings",
            str(compile_js),
            str(plain_wasm),
            *base_wasm_mirs,
            str(plain_mir),
        ],
        label="ygg-rattle-wasm compile (plain harness)",
    )

    io_wasm: Path | None = None
    if has_io_tests:
        io_wasm = work_dir / "rtest_io_harness.wasm"
        _run_cmd(
            [
                env.node_bin,
                "--experimental-strip-types",
                "--no-warnings",
                str(compile_js),
                str(io_wasm),
                *base_wasm_mirs,
                str(io_mir_probe),
            ],
            label="ygg-rattle-wasm compile (io harness)",
        )

    return BuiltTestSuite(
        target=target,
        backend="wasm",
        cases=cases,
        has_io_tests=has_io_tests,
        work_dir=work_dir,
        plain_wasm=plain_wasm,
        io_wasm=io_wasm,
        wasm_runner_js=runner_js,
    )
