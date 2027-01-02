"""WebAssembly compilation and Node execution backend via `ygg-rattle-wasm`."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from xrun.env import ToolchainError, ToolchainPaths, require_wasm
from xrun.graph import (
    DEFAULT_CRATE_OPTIONS,
    DEFAULT_USER_STDLIB_DEPS,
    CrateOptions,
    CrateSpec,
    direct_stdlib_deps,
    user_crate_deps,
)
from xrun.models import (
    CompileFailure,
    MissingCapability,
    RunResult,
    classify_process_exit,
    decode_output_bytes,
    run_checked,
)
from xrun.stdlib import file_lock

MISSING_WARN_RE = re.compile(
    r"^(?P<fn>\S+)\s+needs\s+(?P<needs>.+?)(?:,\s+which isn't supported yet.*)?$"
)
NODE_RUN_SCRIPT = (
    'import { readFileSync } from "node:fs";'
    'import { pathToFileURL } from "node:url";'
    "const { run } = await import(pathToFileURL(process.argv[1]).href);"
    "const bytes = readFileSync(process.argv[2]);"
    "const args = JSON.parse(process.argv[3]);"
    "process.exitCode = await run(bytes, { args });"
)


def _parse_missing_capabilities(stderr_text: str) -> tuple[MissingCapability, ...]:
    found: list[MissingCapability] = []
    for line in stderr_text.splitlines():
        match = MISSING_WARN_RE.match(line.strip())
        if match is not None:
            found.append(
                MissingCapability(
                    function=match.group("fn"), needs=match.group("needs")
                )
            )
    return tuple(found)


def _wasm_lock_path(paths: ToolchainPaths, wasm_dir: Path) -> Path:
    digest = hashlib.sha256(str(wasm_dir).encode()).hexdigest()[:16]
    return paths.cache_dir / "locks" / f"wasm-{digest}.lock"


def _ygg_derived_crate_name(source: Path) -> str:
    resolved = source.expanduser().resolve()
    stem = resolved.stem
    own = resolved.parent.parent.name if stem in ("main", "lib") else stem
    return own.replace("-", "_")


def validate_wasm_request(
    paths: ToolchainPaths, graph: Sequence[CrateSpec], options: CrateOptions
) -> tuple[Path, Path, str]:
    wasm_dir, wasm_cli, node_bin = require_wasm(paths)
    expected_compiler = (paths.rattle_home / "build" / "rattle").resolve()
    if paths.rattle_bin != expected_compiler:
        raise ToolchainError(
            f"WebAssembly backend (ygg-rattle-wasm) always invokes {expected_compiler} "
            f"under RATTLE_HOME and cannot use overridden compiler {paths.rattle_bin}"
        )
    entry = graph[-1]
    wasm_name = _ygg_derived_crate_name(entry.root)
    if wasm_name != entry.name:
        raise ToolchainError(
            f"WebAssembly backend (ygg-rattle-wasm) derives crate name {wasm_name!r} "
            f"from {entry.root} and cannot build it as {entry.name!r}"
        )
    for spec in graph[:-1]:
        nested = user_crate_deps(spec)
        if nested:
            raise ToolchainError(
                f"WebAssembly backend does not support nested user dependencies "
                f"({spec.name} depends on {', '.join(nested)})"
            )
        extra_stdlib = [
            dep
            for dep in direct_stdlib_deps(spec)
            if dep not in DEFAULT_USER_STDLIB_DEPS
        ]
        if extra_stdlib:
            raise ToolchainError(
                f"WebAssembly backend does not support explicit stdlib dependencies "
                f"on {spec.name!r} ({', '.join(extra_stdlib)})"
            )
    if (
        options.features
        or options.editions
        or options.envs
        or options.no_debug_assertions
        or options.max_type_depth is not None
    ):
        raise ToolchainError(
            "WebAssembly backend (ygg-rattle-wasm) does not accept --feature, --edition, "
            "--env, --no-debug-assertions, or --max-type-depth"
        )
    return wasm_dir, wasm_cli, node_bin


def build_wasm(
    paths: ToolchainPaths,
    graph: Sequence[CrateSpec],
    output: Path,
    *,
    simd: bool = True,
    threads: bool | None = None,
    names: bool = True,
    options: CrateOptions = DEFAULT_CRATE_OPTIONS,
    timeout: float = 60.0,
) -> tuple[float, tuple[MissingCapability, ...]]:
    """Compile graph to a WebAssembly module using ygg-rattle-wasm."""
    wasm_dir, wasm_cli, node_bin = validate_wasm_request(paths, graph, options)

    output_path = output.expanduser().resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    entry = graph[-1]

    cmd = [
        node_bin,
        "--experimental-strip-types",
        "--no-warnings",
        str(wasm_cli),
        "build",
    ]
    for dep in graph[:-1]:
        cmd.extend(["--with", f"{dep.name}={dep.root}"])
    if not simd:
        cmd.append("--no-simd")
    if threads is True:
        cmd.append("--threads")
    elif threads is False:
        cmd.append("--no-threads")
    if not names:
        cmd.append("--no-names")
    cmd.extend([str(entry.root), str(output_path)])

    env = dict(os.environ)
    env["RATTLE_HOME"] = str(paths.rattle_home)

    t0 = time.monotonic()
    with file_lock(_wasm_lock_path(paths, wasm_dir)):
        proc = run_checked(cmd, timeout=timeout, env=env)
    compile_ms = (time.monotonic() - t0) * 1000.0
    missing = _parse_missing_capabilities(proc.stderr)
    return compile_ms, missing


def run_wasm(
    paths: ToolchainPaths,
    graph: Sequence[CrateSpec],
    *,
    args: Sequence[str] = (),
    simd: bool = True,
    threads: bool | None = None,
    options: CrateOptions = DEFAULT_CRATE_OPTIONS,
    compile_timeout: float = 60.0,
    run_timeout: float = 30.0,
) -> RunResult:
    """Compile graph with ygg-rattle-wasm and execute it in Node."""
    wasm_dir, _wasm_cli, node_bin = require_wasm(paths)
    host_node = wasm_dir / "host" / "node.js"
    entry = graph[-1]

    with tempfile.TemporaryDirectory(prefix="rattle-xrun-wasm-") as tmp:
        wasm_path = Path(tmp) / f"{entry.name}.wasm"
        t0 = time.monotonic()
        try:
            compile_ms, missing = build_wasm(
                paths,
                graph,
                wasm_path,
                simd=simd,
                threads=threads,
                options=options,
                timeout=compile_timeout,
            )
        except (CompileFailure, ToolchainError) as exc:
            return RunResult(
                backend="wasm",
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
                backend="wasm",
                kind="timeout",
                exit_code=None,
                stdout="",
                stderr="wasm compilation timed out",
                detail="wasm compilation timed out",
                compile_ms=(time.monotonic() - t0) * 1000.0,
                run_ms=0.0,
            )

        argv_json = json.dumps([entry.name, *args])
        run_t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [
                    node_bin,
                    "--input-type=module",
                    "-e",
                    NODE_RUN_SCRIPT,
                    str(host_node),
                    str(wasm_path),
                    argv_json,
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=run_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            out_str, out_raw = decode_output_bytes(exc.stdout)
            err_str, err_raw = decode_output_bytes(exc.stderr)
            return RunResult(
                backend="wasm",
                kind="timeout",
                exit_code=None,
                stdout=out_str,
                stderr=err_str,
                detail=f"timed out after {run_timeout}s",
                compile_ms=compile_ms,
                run_ms=(time.monotonic() - run_t0) * 1000.0,
                missing=missing,
                raw_stdout=out_raw,
                raw_stderr=err_raw,
            )

        run_ms = (time.monotonic() - run_t0) * 1000.0
        kind, normalized_code = classify_process_exit(proc.returncode, wasm_host=True)
        detail = f"exit {normalized_code}"
        if kind == "abort":
            detail = "aborted (132)"
        elif kind == "trap":
            detail = "overflowed/trapped (133)"
        elif kind == "signal":
            detail = f"killed by signal {abs(proc.returncode)} ({normalized_code})"
        out_str, out_raw = decode_output_bytes(proc.stdout)
        err_str, err_raw = decode_output_bytes(proc.stderr)
        return RunResult(
            backend="wasm",
            kind=kind,
            exit_code=normalized_code,
            stdout=out_str,
            stderr=err_str,
            detail=detail,
            compile_ms=compile_ms,
            run_ms=run_ms,
            missing=missing,
            raw_stdout=out_raw,
            raw_stderr=err_raw,
        )
