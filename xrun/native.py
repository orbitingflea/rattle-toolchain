"""Native x86-64 compilation, MIR interpretation, and test-list discovery via `rattle`."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from xrun.env import ToolchainError, ToolchainPaths
from xrun.graph import (
    DEFAULT_CRATE_OPTIONS,
    STDLIB_CRATES,
    CrateOptions,
    CrateSpec,
    direct_stdlib_deps,
    option_flags,
    user_crate_deps,
)
from xrun.models import (
    CompileFailure,
    RunResult,
    TestEntry,
    classify_process_exit,
    decode_output_bytes,
    parse_interpreter_outcome,
    run_checked,
)
from xrun.stdlib import LIBRARY_CRATES_ARG, StdlibProfile, ensure_stdlib

TEST_ID_RE = re.compile(r"^[0-9a-fA-F]+$")


def parse_test_list_line(raw_line: str) -> TestEntry:
    """Parse one line of `rattle test-list` output, decoding hex panic messages."""
    parts = raw_line.strip().split()
    if len(parts) < 2 or not TEST_ID_RE.match(parts[0]):
        raise ToolchainError(f"Unrecognized `rattle test-list` line: {raw_line!r}")
    test_id, name, rest = parts[0], parts[1], parts[2:]
    if not rest:
        return TestEntry(test_id=test_id, name=name, should_panic=False)
    if rest == ["ignored"]:
        return TestEntry(test_id=test_id, name=name, should_panic=False, ignored=True)
    if rest[0] == "panics":
        if len(rest) == 1:
            return TestEntry(test_id=test_id, name=name, should_panic=True)
        if len(rest) == 2:
            try:
                expected = bytes.fromhex(rest[1]).decode("utf-8", errors="replace")
            except ValueError as exc:
                raise ToolchainError(
                    f"Invalid hex panic message in `rattle test-list` line: {raw_line!r}"
                ) from exc
            return TestEntry(
                test_id=test_id, name=name, should_panic=True, expected=expected
            )
    raise ToolchainError(f"Unrecognized `rattle test-list` line: {raw_line!r}")


def _interface_flags(
    spec: CrateSpec,
    stdlib_ifaces: dict[str, Path],
    stdlib_cgs: dict[str, Path],
    user_ifaces: dict[str, Path],
    user_cgs: dict[str, Path],
) -> list[str]:
    flags: list[str] = []
    for dep in direct_stdlib_deps(spec):
        flags.extend(
            [
                "--interface",
                str(stdlib_ifaces[dep]),
                "--codegen-interface",
                str(stdlib_cgs[dep]),
            ]
        )
    for dep in user_crate_deps(spec):
        flags.extend(
            [
                "--interface",
                str(user_ifaces[dep]),
                "--codegen-interface",
                str(user_cgs[dep]),
            ]
        )
    return flags


def _compile_user_interface(
    paths: ToolchainPaths,
    spec: CrateSpec,
    stage: Path,
    opt_flags: list[str],
    iface_args: list[str],
    timeout: float,
) -> tuple[Path, Path]:
    rti = stage / f"{spec.name}.rti"
    rtc = stage / f"{spec.name}.rtc"
    run_checked(
        [
            str(paths.rattle_bin),
            "interface",
            "--library-crates",
            LIBRARY_CRATES_ARG,
            "--crate-name",
            spec.name,
            "--output",
            str(rti),
            "--codegen-output",
            str(rtc),
            *opt_flags,
            *iface_args,
            str(spec.root),
        ],
        timeout=timeout,
    )
    return rti, rtc


def build_native(
    paths: ToolchainPaths,
    graph: Sequence[CrateSpec],
    output: Path,
    *,
    profile: StdlibProfile = "dev",
    options: CrateOptions = DEFAULT_CRATE_OPTIONS,
    timeout: float = 120.0,
) -> float:
    """Compile and link graph into a native x86-64 binary using cached stdlib artifacts."""
    t0 = time.monotonic()
    stdlib = ensure_stdlib(
        paths,
        need_objects=True,
        profile=profile,
        max_type_depth=options.max_type_depth,
        timeout=timeout,
    )
    output_path = output.expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    opt_flags = option_flags(options, include_threads=True)

    with tempfile.TemporaryDirectory(prefix="rattle-xrun-native-") as tmp:
        stage = Path(tmp)
        user_ifaces: dict[str, Path] = {}
        user_cgs: dict[str, Path] = {}
        user_exports: list[Path] = []
        user_objects: list[Path] = []

        stdlib_exports = [stdlib.exports[crate] for crate in STDLIB_CRATES]
        stdlib_objects = [stdlib.objects[crate] for crate in STDLIB_CRATES]

        for idx, spec in enumerate(graph):
            is_entry = idx == len(graph) - 1
            iface_args = _interface_flags(
                spec,
                stdlib.interfaces,
                stdlib.codegen_interfaces,
                user_ifaces,
                user_cgs,
            )
            if not is_entry:
                rti, rtc = _compile_user_interface(
                    paths, spec, stage, opt_flags, iface_args, timeout
                )
                user_ifaces[spec.name] = rti
                user_cgs[spec.name] = rtc

            rtb = stage / f"{spec.name}.rtb"
            rtg = stage / f"{spec.name}.rtg"
            run_checked(
                [
                    str(paths.rattle_bin),
                    "bodies",
                    "--library-crates",
                    LIBRARY_CRATES_ARG,
                    "--crate-name",
                    spec.name,
                    "--output",
                    str(rtb),
                    "--export-output",
                    str(rtg),
                    *opt_flags,
                    *iface_args,
                    str(spec.root),
                ],
                timeout=timeout,
            )

            obj = stage / f"{spec.name}.o"
            obj_cmd = [
                str(paths.rattle_bin),
                "object",
                "--crate-name",
                spec.name,
                "--output",
                str(obj),
            ]
            if profile == "o3":
                obj_cmd.append("-O3")
            if options.max_type_depth is not None:
                obj_cmd.extend(["--max-type-depth", str(options.max_type_depth)])
            if options.threads is not None:
                obj_cmd.extend(["--threads", str(options.threads)])
            obj_cmd.append(str(rtb))
            obj_cmd.extend(str(path) for path in stdlib_exports)
            obj_cmd.extend(str(path) for path in user_exports)
            run_checked(obj_cmd, timeout=timeout)

            user_exports.append(rtg)
            user_objects.append(obj)

        entry = graph[-1]
        link_tmp = output_path.parent / f".{output_path.name}.{os.getpid()}.tmp"
        link_cmd = [
            str(paths.rattle_bin),
            "link",
            "--unproved",
            "--crate-name",
            entry.name,
            "--output",
            str(link_tmp),
        ]
        if options.max_type_depth is not None:
            link_cmd.extend(["--max-type-depth", str(options.max_type_depth)])
        link_cmd.extend(str(path) for path in stdlib_objects)
        link_cmd.extend(str(path) for path in user_objects)
        try:
            run_checked(link_cmd, timeout=timeout)
            os.replace(link_tmp, output_path)
        finally:
            if link_tmp.exists():
                link_tmp.unlink()

    return (time.monotonic() - t0) * 1000.0


def run_native(
    paths: ToolchainPaths,
    graph: Sequence[CrateSpec],
    *,
    profile: StdlibProfile = "dev",
    args: Sequence[str] = (),
    options: CrateOptions = DEFAULT_CRATE_OPTIONS,
    compile_timeout: float = 120.0,
    run_timeout: float = 30.0,
) -> RunResult:
    """Build and execute graph natively on x86-64 Linux."""
    backend_name = "native-o3" if profile == "o3" else "native"
    entry = graph[-1]
    with tempfile.TemporaryDirectory(prefix="rattle-xrun-bin-") as tmp:
        binary = Path(tmp) / entry.name
        t0 = time.monotonic()
        try:
            compile_ms = build_native(
                paths,
                graph,
                binary,
                profile=profile,
                options=options,
                timeout=compile_timeout,
            )
        except (CompileFailure, ToolchainError) as exc:
            return RunResult(
                backend=backend_name,
                kind="compile_error",
                exit_code=None,
                stdout="",
                stderr=str(exc),
                detail=str(exc),
                compile_ms=(time.monotonic() - t0) * 1000.0,
                run_ms=0.0,
            )
        except subprocess.TimeoutExpired:
            return RunResult(
                backend=backend_name,
                kind="timeout",
                exit_code=None,
                stdout="",
                stderr="native compilation timed out",
                detail="native compilation timed out",
                compile_ms=(time.monotonic() - t0) * 1000.0,
                run_ms=0.0,
            )

        run_t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [entry.name, *args],
                executable=str(binary),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=run_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            out_str, out_raw = decode_output_bytes(exc.stdout)
            err_str, err_raw = decode_output_bytes(exc.stderr)
            return RunResult(
                backend=backend_name,
                kind="timeout",
                exit_code=None,
                stdout=out_str,
                stderr=err_str,
                detail=f"timed out after {run_timeout}s",
                compile_ms=compile_ms,
                run_ms=(time.monotonic() - run_t0) * 1000.0,
                raw_stdout=out_raw,
                raw_stderr=err_raw,
            )

        run_ms = (time.monotonic() - run_t0) * 1000.0
        kind, normalized_code = classify_process_exit(proc.returncode)
        detail = f"exit {normalized_code}"
        if kind == "abort":
            detail = "aborted (SIGILL / 132)"
        elif kind == "trap":
            detail = "trapped (SIGTRAP / 133)"
        elif kind == "signal":
            detail = f"killed by signal {abs(proc.returncode)} ({normalized_code})"
        out_str, out_raw = decode_output_bytes(proc.stdout)
        err_str, err_raw = decode_output_bytes(proc.stderr)
        return RunResult(
            backend=backend_name,
            kind=kind,
            exit_code=normalized_code,
            stdout=out_str,
            stderr=err_str,
            detail=detail,
            compile_ms=compile_ms,
            run_ms=run_ms,
            raw_stdout=out_raw,
            raw_stderr=err_raw,
        )


def run_interpret(
    paths: ToolchainPaths,
    graph: Sequence[CrateSpec],
    *,
    seed: int = 0,
    options: CrateOptions = DEFAULT_CRATE_OPTIONS,
    compile_timeout: float = 120.0,
    run_timeout: float = 30.0,
    label: str | None = None,
) -> RunResult:
    """Compile graph to MIR and run Rattle's UB-checking interpreter."""
    backend_name = label or "interpret"
    entry = graph[-1]
    t0 = time.monotonic()
    try:
        stdlib = ensure_stdlib(
            paths,
            need_mir=True,
            max_type_depth=options.max_type_depth,
            timeout=compile_timeout,
        )
    except ToolchainError as exc:
        return RunResult(
            backend=backend_name,
            kind="compile_error",
            exit_code=None,
            stdout="",
            stderr=str(exc),
            detail=str(exc),
            compile_ms=(time.monotonic() - t0) * 1000.0,
            run_ms=0.0,
            seed=seed,
        )
    except subprocess.TimeoutExpired:
        return RunResult(
            backend=backend_name,
            kind="timeout",
            exit_code=None,
            stdout="",
            stderr="stdlib MIR compilation timed out",
            detail="stdlib MIR compilation timed out",
            compile_ms=(time.monotonic() - t0) * 1000.0,
            run_ms=0.0,
            seed=seed,
        )

    opt_flags = option_flags(options, include_threads=True)
    with tempfile.TemporaryDirectory(prefix="rattle-xrun-interp-") as tmp:
        stage = Path(tmp)
        user_ifaces: dict[str, Path] = {}
        user_cgs: dict[str, Path] = {}
        user_mirs: list[Path] = []
        try:
            for idx, spec in enumerate(graph):
                is_entry = idx == len(graph) - 1
                iface_args = _interface_flags(
                    spec,
                    stdlib.interfaces,
                    stdlib.codegen_interfaces,
                    user_ifaces,
                    user_cgs,
                )
                if not is_entry:
                    rti, rtc = _compile_user_interface(
                        paths, spec, stage, opt_flags, iface_args, compile_timeout
                    )
                    user_ifaces[spec.name] = rti
                    user_cgs[spec.name] = rtc

                mir_path = stage / f"{spec.name}.mir"
                run_checked(
                    [
                        str(paths.rattle_bin),
                        "mir",
                        "--library-crates",
                        LIBRARY_CRATES_ARG,
                        "--crate-name",
                        spec.name,
                        "--output",
                        str(mir_path),
                        *opt_flags,
                        *iface_args,
                        str(spec.root),
                    ],
                    timeout=compile_timeout,
                )
                user_mirs.append(mir_path)
        except CompileFailure as exc:
            return RunResult(
                backend=backend_name,
                kind="compile_error",
                exit_code=None,
                stdout="",
                stderr=str(exc),
                detail=str(exc),
                compile_ms=(time.monotonic() - t0) * 1000.0,
                run_ms=0.0,
                seed=seed,
            )
        except subprocess.TimeoutExpired:
            return RunResult(
                backend=backend_name,
                kind="timeout",
                exit_code=None,
                stdout="",
                stderr="MIR compilation timed out",
                detail="MIR compilation timed out",
                compile_ms=(time.monotonic() - t0) * 1000.0,
                run_ms=0.0,
                seed=seed,
            )

        compile_ms = (time.monotonic() - t0) * 1000.0
        outcome_path = stage / f"{entry.name}.outcome"
        interp_cmd = [
            str(paths.rattle_bin),
            "interpret",
            "--crate-name",
            entry.name,
            "--seed",
            str(seed),
            "--output",
            str(outcome_path),
        ]
        if options.max_type_depth is not None:
            interp_cmd.extend(["--max-type-depth", str(options.max_type_depth)])
        interp_cmd.extend(str(stdlib.mirs[crate]) for crate in STDLIB_CRATES)
        interp_cmd.extend(str(path) for path in user_mirs)

        run_t0 = time.monotonic()
        try:
            proc = subprocess.run(
                interp_cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=run_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            out_str, out_raw = decode_output_bytes(exc.stdout)
            err_str, err_raw = decode_output_bytes(exc.stderr)
            return RunResult(
                backend=backend_name,
                kind="timeout",
                exit_code=None,
                stdout=out_str,
                stderr=err_str,
                detail=f"timed out after {run_timeout}s",
                compile_ms=compile_ms,
                run_ms=(time.monotonic() - run_t0) * 1000.0,
                seed=seed,
                raw_stdout=out_raw,
                raw_stderr=err_raw,
            )

        run_ms = (time.monotonic() - run_t0) * 1000.0
        out_str, out_raw = decode_output_bytes(proc.stdout)
        err_str, err_raw = decode_output_bytes(proc.stderr)
        if proc.returncode != 0:
            err = err_str.strip() or f"rattle interpret exited with {proc.returncode}"
            return RunResult(
                backend=backend_name,
                kind="error",
                exit_code=proc.returncode,
                stdout=out_str,
                stderr=err_str,
                detail=err,
                compile_ms=compile_ms,
                run_ms=run_ms,
                seed=seed,
                raw_stdout=out_raw,
                raw_stderr=err_raw,
            )

        if not outcome_path.is_file():
            return RunResult(
                backend=backend_name,
                kind="error",
                exit_code=None,
                stdout=out_str,
                stderr=err_str,
                detail="rattle interpret did not write an outcome file",
                compile_ms=compile_ms,
                run_ms=run_ms,
                seed=seed,
                raw_stdout=out_raw,
                raw_stderr=err_raw,
            )

        outcome_text = outcome_path.read_text(encoding="utf-8", errors="replace")
        kind, code, detail = parse_interpreter_outcome(outcome_text)
        return RunResult(
            backend=backend_name,
            kind=kind,
            exit_code=code,
            stdout=out_str,
            stderr=err_str,
            detail=detail,
            compile_ms=compile_ms,
            run_ms=run_ms,
            seed=seed,
            raw_stdout=out_raw,
            raw_stderr=err_raw,
        )


def list_tests(
    paths: ToolchainPaths,
    graph: Sequence[CrateSpec],
    *,
    options: CrateOptions = DEFAULT_CRATE_OPTIONS,
    timeout: float = 60.0,
) -> list[TestEntry]:
    """Discover #[test] functions in the entry crate via `rattle test-list --tests`."""
    stdlib = ensure_stdlib(
        paths, max_type_depth=options.max_type_depth, timeout=timeout
    )
    opt_flags = option_flags(options, include_threads=True)

    with tempfile.TemporaryDirectory(prefix="rattle-xrun-tests-") as tmp:
        stage = Path(tmp)
        user_ifaces: dict[str, Path] = {}
        user_cgs: dict[str, Path] = {}

        for spec in graph[:-1]:
            iface_args = _interface_flags(
                spec,
                stdlib.interfaces,
                stdlib.codegen_interfaces,
                user_ifaces,
                user_cgs,
            )
            rti, rtc = _compile_user_interface(
                paths, spec, stage, opt_flags, iface_args, timeout
            )
            user_ifaces[spec.name] = rti
            user_cgs[spec.name] = rtc

        entry = graph[-1]
        out_path = stage / f"{entry.name}.tests"
        iface_args = _interface_flags(
            entry,
            stdlib.interfaces,
            stdlib.codegen_interfaces,
            user_ifaces,
            user_cgs,
        )
        run_checked(
            [
                str(paths.rattle_bin),
                "test-list",
                "--tests",
                "--library-crates",
                LIBRARY_CRATES_ARG,
                "--crate-name",
                entry.name,
                "--output",
                str(out_path),
                *opt_flags,
                *iface_args,
                str(entry.root),
            ],
            timeout=timeout,
        )

        entries: list[TestEntry] = []
        for raw_line in out_path.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            entries.append(parse_test_list_line(raw_line))
        return entries
