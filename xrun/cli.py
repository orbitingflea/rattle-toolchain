"""Command-line interface for rattle-xrun."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from xrun.diff import (
    compare_results,
    format_diff_report,
    report_to_dict,
    result_to_dict,
)
from xrun.env import (
    ToolchainError,
    ToolchainPaths,
    default_cache_dir,
    resolve_toolchain,
)
from xrun.graph import CrateOptions, parse_dep_spec, resolve_crate_graph
from xrun.models import CompileFailure, RunResult
from xrun.native import (
    build_native,
    list_tests,
    run_interpret,
    run_interpret_seeds,
    run_native,
)
from xrun.stdlib import (
    StdlibProfile,
    clean_cache,
    compute_stdlib_cache_key,
    ensure_stdlib,
)
from xrun.wasm import build_wasm, run_wasm, validate_wasm_request

VALID_BACKENDS = ("native", "native-o3", "interpret", "wasm")


def _add_toolchain_args(
    parser: argparse.ArgumentParser, *, suppress_defaults: bool = False
) -> None:
    default = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument(
        "--rattle-home",
        type=Path,
        default=default,
        help="Path to extracted Rattle directory",
    )
    parser.add_argument(
        "--rattle-compiler",
        type=Path,
        default=default,
        help="Path to rattle compiler binary",
    )
    parser.add_argument(
        "--wasm-dir",
        type=Path,
        default=default,
        help="Path to extracted ygg-rattle-wasm directory",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=default,
        help="Path to stdlib artifact cache directory",
    )


def _add_crate_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--crate-name", help="Override inferred entry crate name")
    parser.add_argument(
        "--dep",
        action="append",
        default=[],
        metavar="NAME=ROOT[,DEP...]",
        help="Add a user dependency crate",
    )
    parser.add_argument("--feature", action="append", default=[], metavar="CRATE/NAME")
    parser.add_argument("--edition", action="append", default=[], metavar="CRATE/YEAR")
    parser.add_argument(
        "--env", action="append", default=[], metavar="CRATE/NAME=VALUE"
    )
    parser.add_argument(
        "--no-debug-assertions", action="append", default=[], metavar="CRATE"
    )
    parser.add_argument("--threads", type=int, help="Compiler thread count")
    parser.add_argument(
        "--max-type-depth", type=int, help="Rattle --max-type-depth limit"
    )


def _add_wasm_args(
    parser: argparse.ArgumentParser, *, include_names: bool = False
) -> None:
    parser.add_argument(
        "--no-simd", action="store_true", help="Disable wasm SIMD instructions"
    )
    parser.add_argument(
        "--no-threads", action="store_true", help="Disable wasm shared-memory threads"
    )
    parser.add_argument(
        "--wasm-threads", action="store_true", help="Force wasm shared-memory threads"
    )
    if include_names:
        parser.add_argument(
            "--no-names", action="store_true", help="Strip wasm function names"
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rattle-xrun",
        description=(
            "Cached multi-backend Rattle builder, runner, UB-checking interpreter, "
            "differential parity verifier, and test-list inspector."
        ),
    )
    _add_toolchain_args(parser)
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser(
        "build", help="Compile a Rattle program to native x86-64 or wasm"
    )
    _add_toolchain_args(p_build, suppress_defaults=True)
    _add_crate_args(p_build)
    p_build.add_argument("source", type=Path, help="Entry .rt or .rs source file")
    p_build.add_argument(
        "-o", "--output", type=Path, required=True, help="Output file path"
    )
    p_build.add_argument(
        "--opt", action="store_true", help="Compile native objects with -O3"
    )
    p_build.add_argument(
        "--wasm", action="store_true", help="Compile to WebAssembly via ygg-rattle-wasm"
    )
    _add_wasm_args(p_build, include_names=True)
    p_build.add_argument(
        "--timeout", type=float, default=120.0, help="Compilation timeout in seconds"
    )

    p_run = sub.add_parser(
        "run", help="Compile and execute a Rattle program on one backend"
    )
    _add_toolchain_args(p_run, suppress_defaults=True)
    _add_crate_args(p_run)
    p_run.add_argument("source", type=Path, help="Entry .rt or .rs source file")
    p_run.add_argument(
        "--backend",
        choices=VALID_BACKENDS,
        default="native",
        help="Execution backend (default: native)",
    )
    p_run.add_argument(
        "--seed", type=int, default=0, help="Interpreter schedule seed (default: 0)"
    )
    _add_wasm_args(p_run)
    p_run.add_argument(
        "--timeout", type=float, default=30.0, help="Execution timeout in seconds"
    )
    p_run.add_argument(
        "--compile-timeout",
        type=float,
        default=120.0,
        help="Compile timeout in seconds",
    )
    p_run.add_argument("--json", action="store_true", help="Emit JSON result")

    p_diff = sub.add_parser(
        "diff",
        help="Run differential parity checks across native, UB-checking interpreter, and wasm",
    )
    _add_toolchain_args(p_diff, suppress_defaults=True)
    _add_crate_args(p_diff)
    p_diff.add_argument("source", type=Path, help="Entry .rt or .rs source file")
    p_diff.add_argument(
        "--backends",
        default="native,interpret,wasm",
        help="Comma-separated backends from native,native-o3,interpret,wasm",
    )
    p_diff.add_argument(
        "--seeds",
        default="0",
        help="Comma-separated interpreter seeds (default: 0)",
    )
    _add_wasm_args(p_diff)
    p_diff.add_argument(
        "--timeout", type=float, default=30.0, help="Per-backend run timeout in seconds"
    )
    p_diff.add_argument(
        "--compile-timeout",
        type=float,
        default=120.0,
        help="Compile timeout in seconds",
    )
    p_diff.add_argument("--json", action="store_true", help="Emit JSON report")

    p_tests = sub.add_parser(
        "test-list", help="List #[test] functions in a Rattle crate"
    )
    _add_toolchain_args(p_tests, suppress_defaults=True)
    _add_crate_args(p_tests)
    p_tests.add_argument("source", type=Path, help="Crate root .rt or .rs file")
    p_tests.add_argument(
        "--timeout", type=float, default=60.0, help="Command timeout in seconds"
    )
    p_tests.add_argument("--json", action="store_true", help="Emit JSON list")

    p_cache = sub.add_parser(
        "cache", help="Inspect, warm, or clean the stdlib artifact cache"
    )
    _add_toolchain_args(p_cache, suppress_defaults=True)
    p_cache.add_argument("action", choices=("path", "warm", "clean"))
    p_cache.add_argument(
        "--opt", action="store_true", help="Also warm -O3 stdlib objects"
    )
    p_cache.add_argument(
        "--max-type-depth", type=int, help="Rattle --max-type-depth limit"
    )

    return parser


def _split_program_args(argv: Sequence[str]) -> tuple[list[str], tuple[str, ...]]:
    items = list(argv)
    if "--" not in items:
        return items, ()
    idx = items.index("--")
    return items[:idx], tuple(items[idx + 1 :])


def _wasm_threads_flag(args: argparse.Namespace) -> bool | None:
    if args.no_threads and args.wasm_threads:
        raise ValueError("Cannot pass both --no-threads and --wasm-threads")
    if args.wasm_threads:
        return True
    if args.no_threads:
        return False
    return None


def _crate_options(args: argparse.Namespace) -> CrateOptions:
    return CrateOptions(
        features=tuple(args.feature),
        editions=tuple(args.edition),
        envs=tuple(args.env),
        no_debug_assertions=tuple(args.no_debug_assertions),
        threads=args.threads,
        max_type_depth=args.max_type_depth,
    )


def _parse_backends(raw: str) -> list[str]:
    names = [item.strip() for item in raw.split(",") if item.strip()]
    if not names:
        raise ValueError("--backends must specify at least one backend")
    unknown = [name for name in names if name not in VALID_BACKENDS]
    if unknown:
        raise ValueError(
            f"Unknown backend(s): {', '.join(unknown)}; expected from {', '.join(VALID_BACKENDS)}"
        )
    deduped: list[str] = []
    for name in names:
        if name not in deduped:
            deduped.append(name)
    return deduped


def _parse_seeds(raw: str) -> list[int]:
    items = [item.strip() for item in raw.split(",") if item.strip()]
    if not items:
        raise ValueError("--seeds must specify at least one integer seed")
    seeds: list[int] = []
    for item in items:
        try:
            seed = int(item)
        except ValueError as exc:
            raise ValueError(f"Invalid seed {item!r}: expected integer") from exc
        if seed < 0:
            raise ValueError(f"Invalid seed {seed}: must be non-negative")
        if seed not in seeds:
            seeds.append(seed)
    return seeds


def _resolve_paths(args: argparse.Namespace) -> ToolchainPaths:
    return resolve_toolchain(
        rattle_home=args.rattle_home,
        rattle_compiler=args.rattle_compiler,
        wasm_dir=args.wasm_dir,
        cache_dir=args.cache_dir,
    )


def _cmd_build(paths: ToolchainPaths, args: argparse.Namespace) -> int:
    deps = [parse_dep_spec(spec) for spec in args.dep]
    graph = resolve_crate_graph(args.source, args.crate_name, deps)
    opts = _crate_options(args)

    if args.wasm:
        threads = _wasm_threads_flag(args)
        compile_ms, missing = build_wasm(
            paths,
            graph,
            args.output,
            simd=not args.no_simd,
            threads=threads,
            names=not args.no_names,
            options=opts,
            timeout=args.timeout,
        )
        print(f"Built wasm {args.output} in {compile_ms:.1f}ms")
        for cap in missing:
            print(f"warning: {cap.function} needs {cap.needs}", file=sys.stderr)
        return 0

    profile: StdlibProfile = "o3" if args.opt else "dev"
    compile_ms = build_native(
        paths,
        graph,
        args.output,
        profile=profile,
        options=opts,
        timeout=args.timeout,
    )
    print(f"Built native ({profile}) {args.output} in {compile_ms:.1f}ms")
    return 0


def _write_stream(stream: TextIO, text: str, raw: bytes | None) -> None:
    if raw is not None:
        if not raw:
            return
        buf = getattr(stream, "buffer", None)
        if buf is not None:
            stream.flush()
            buf.write(raw)
            buf.flush()
            return
    if text:
        stream.write(text)


def _cmd_run(
    paths: ToolchainPaths, args: argparse.Namespace, program_args: tuple[str, ...]
) -> int:
    deps = [parse_dep_spec(spec) for spec in args.dep]
    graph = resolve_crate_graph(args.source, args.crate_name, deps)
    opts = _crate_options(args)

    if args.backend == "interpret" and program_args:
        raise ValueError("`rattle interpret` does not accept program arguments")

    if args.backend in ("native", "native-o3"):
        profile: StdlibProfile = "o3" if args.backend == "native-o3" else "dev"
        res = run_native(
            paths,
            graph,
            profile=profile,
            args=program_args,
            options=opts,
            compile_timeout=args.compile_timeout,
            run_timeout=args.timeout,
        )
    elif args.backend == "interpret":
        res = run_interpret(
            paths,
            graph,
            seed=args.seed,
            options=opts,
            compile_timeout=args.compile_timeout,
            run_timeout=args.timeout,
        )
    else:
        res = run_wasm(
            paths,
            graph,
            args=program_args,
            simd=not args.no_simd,
            threads=_wasm_threads_flag(args),
            options=opts,
            compile_timeout=args.compile_timeout,
            run_timeout=args.timeout,
        )

    if args.json:
        print(json.dumps(result_to_dict(res), indent=2))
    elif res.kind == "compile_error":
        print(
            f"rattle-xrun [{res.backend}] compile_error:\n{res.detail}",
            file=sys.stderr,
        )
    else:
        _write_stream(sys.stdout, res.stdout, res.raw_stdout)
        _write_stream(sys.stderr, res.stderr, res.raw_stderr)
        if res.kind in ("fault", "deadlock", "timeout", "error"):
            stderr_bytes = (
                res.raw_stderr
                if res.raw_stderr is not None
                else res.stderr.encode("utf-8")
            )
            prefix = "\n" if stderr_bytes and not stderr_bytes.endswith(b"\n") else ""
            if (
                res.kind == "error"
                and res.stderr.strip()
                and res.detail == res.stderr.strip()
            ):
                suffix = f" (exit {res.exit_code})" if res.exit_code is not None else ""
                print(
                    f"{prefix}rattle-xrun [{res.backend}] error{suffix}",
                    file=sys.stderr,
                )
            else:
                print(
                    f"{prefix}rattle-xrun [{res.backend}] {res.kind}: {res.detail}",
                    file=sys.stderr,
                )

    if res.kind == "ok":
        return 0
    if res.exit_code is not None and res.exit_code != 0:
        return res.exit_code
    return 1


def _cmd_diff(
    paths: ToolchainPaths, args: argparse.Namespace, program_args: tuple[str, ...]
) -> int:
    deps = [parse_dep_spec(spec) for spec in args.dep]
    graph = resolve_crate_graph(args.source, args.crate_name, deps)
    opts = _crate_options(args)
    backends = _parse_backends(args.backends)
    seeds = _parse_seeds(args.seeds)
    planned_runs = sum(
        len(seeds) if backend == "interpret" else 1 for backend in backends
    )
    if planned_runs < 2:
        raise ValueError(
            "`diff` requires at least two runs to compare; "
            "specify multiple --backends or multiple --seeds with interpret"
        )
    wasm_threads = _wasm_threads_flag(args)

    if program_args and "interpret" in backends:
        raise ValueError(
            "`rattle interpret` does not accept program arguments; "
            "use --backends native,wasm when passing program arguments"
        )
    wasm_env: tuple[Path, Path, str] | None = None
    if "wasm" in backends:
        wasm_env = validate_wasm_request(paths, graph, opts)

    results: list[RunResult] = []
    for backend in backends:
        if backend == "native":
            results.append(
                run_native(
                    paths,
                    graph,
                    profile="dev",
                    args=program_args,
                    options=opts,
                    compile_timeout=args.compile_timeout,
                    run_timeout=args.timeout,
                )
            )
        elif backend == "native-o3":
            results.append(
                run_native(
                    paths,
                    graph,
                    profile="o3",
                    args=program_args,
                    options=opts,
                    compile_timeout=args.compile_timeout,
                    run_timeout=args.timeout,
                )
            )
        elif backend == "interpret":
            seed_labels = [
                "interpret"
                if len(seeds) == 1 and seed == 0
                else f"interpret(seed={seed})"
                for seed in seeds
            ]
            results.extend(
                run_interpret_seeds(
                    paths,
                    graph,
                    seeds=seeds,
                    options=opts,
                    compile_timeout=args.compile_timeout,
                    run_timeout=args.timeout,
                    labels=seed_labels,
                )
            )
        else:
            results.append(
                run_wasm(
                    paths,
                    graph,
                    args=program_args,
                    simd=not args.no_simd,
                    threads=wasm_threads,
                    options=opts,
                    compile_timeout=args.compile_timeout,
                    run_timeout=args.timeout,
                    wasm_env=wasm_env,
                )
            )

    report = compare_results(str(args.source), results)
    if args.json:
        print(json.dumps(report_to_dict(report), indent=2))
    else:
        print(format_diff_report(report))
    return 0 if report.passed else 1


def _cmd_test_list(paths: ToolchainPaths, args: argparse.Namespace) -> int:
    deps = [parse_dep_spec(spec) for spec in args.dep]
    graph = resolve_crate_graph(args.source, args.crate_name, deps)
    opts = _crate_options(args)
    entries = list_tests(paths, graph, options=opts, timeout=args.timeout)
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "id": entry.test_id,
                        "name": entry.name,
                        "should_panic": entry.should_panic,
                        "expected": entry.expected,
                        "ignored": entry.ignored,
                    }
                    for entry in entries
                ],
                indent=2,
            )
        )
    else:
        for entry in entries:
            suffix = ""
            if entry.ignored:
                suffix = " [ignored]"
            elif entry.should_panic:
                suffix = (
                    f" [should_panic: {entry.expected}]"
                    if entry.expected
                    else " [should_panic]"
                )
            print(f"{entry.test_id}  {entry.name}{suffix}")
    return 0


def _cmd_cache(paths: ToolchainPaths, args: argparse.Namespace) -> int:
    if args.action == "path":
        key = compute_stdlib_cache_key(paths, max_type_depth=args.max_type_depth)
        print(paths.cache_dir / "stdlib" / key)
        return 0

    artifacts = ensure_stdlib(
        paths,
        need_objects=True,
        need_mir=True,
        profile="dev",
        max_type_depth=args.max_type_depth,
    )
    if args.opt:
        ensure_stdlib(
            paths,
            need_objects=True,
            profile="o3",
            max_type_depth=args.max_type_depth,
        )
    print(f"Warmed stdlib cache at {artifacts.root}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    cli_argv, program_args = _split_program_args(raw_argv)
    parser = _build_parser()
    args = parser.parse_args(cli_argv)
    try:
        if program_args and args.command not in ("run", "diff"):
            raise ValueError(
                f"`{args.command}` does not accept program arguments after `--`"
            )
        if args.command == "cache" and args.action == "clean":
            cache_dir = (
                args.cache_dir.expanduser().resolve()
                if args.cache_dir is not None
                else default_cache_dir()
            )
            removed = clean_cache(cache_dir)
            print(f"Cleaned stdlib cache at {removed}")
            return 0
        paths = _resolve_paths(args)
        if args.command == "build":
            return _cmd_build(paths, args)
        if args.command == "run":
            return _cmd_run(paths, args, program_args)
        if args.command == "diff":
            return _cmd_diff(paths, args, program_args)
        if args.command == "test-list":
            return _cmd_test_list(paths, args)
        if args.command == "cache":
            return _cmd_cache(paths, args)
        parser.error(f"Unknown command: {args.command}")
    except subprocess.TimeoutExpired as exc:
        print(f"error: command timed out after {exc.timeout}s", file=sys.stderr)
        return 1
    except CompileFailure as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (ToolchainError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0
