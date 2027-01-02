"""Command-line interface for `rattle-test`."""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path

from .builder import build_test_suite
from .cache import CacheTier, clean_build_cache, ensure_stdlib_artifacts
from .graph import parse_dep_spec, parse_env_specs, resolve_crate_entry
from .models import BACKENDS, BackendName, CrateSpec, RTestError
from .report import format_text_report, write_junit_xml
from .runner import execute_test_suite, filter_test_cases
from .toolchain_env import default_build_cache_dir, resolve_environment


def _add_toolchain_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--rattle-home",
        type=Path,
        default=None,
        help="Path to extracted Rattle compiler directory (default: $RATTLE_HOME or releases.json)",
    )
    parser.add_argument(
        "--wasm-dir",
        type=Path,
        default=None,
        help="Path to extracted ygg-rattle-wasm directory (default: $YGG_RATTLE_WASM_DIR or releases.json)",
    )
    parser.add_argument(
        "--build-cache-dir",
        type=Path,
        default=None,
        help="Persistent cache for compiled stdlib test artifacts (default: $RATTLE_TEST_CACHE)",
    )
    parser.add_argument(
        "--release",
        default=None,
        help="Release tag from releases.json when auto-fetching toolchain components",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to releases.json when auto-fetching toolchain components",
    )
    parser.add_argument(
        "--cache-dir",
        dest="toolchain_cache_dir",
        type=Path,
        default=None,
        help="Persistent archive cache directory passed to toolchain fetcher",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=None,
        help="Read release archives from a local directory when auto-fetching",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Override download base URL when auto-fetching release archives",
    )


def _add_crate_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "target",
        type=Path,
        help="Crate directory (with src/lib.rt or src/main.rt) or root .rt/.rs file",
    )
    parser.add_argument(
        "--crate-name",
        default=None,
        help="Override inferred target crate name",
    )
    parser.add_argument(
        "--dep",
        action="append",
        default=[],
        metavar="NAME=PATH[,DEP...]",
        help="Repeatable local dependency crate specification",
    )
    parser.add_argument(
        "--feature",
        action="append",
        default=[],
        dest="features",
        help="Enable cfg(feature = NAME) in the target crate (repeatable)",
    )
    parser.add_argument(
        "--edition",
        default=None,
        help="Rust edition for .rs files in the target crate",
    )
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        dest="env_vars",
        metavar="KEY=VALUE",
        help="Compile-time env!() binding for the target crate (repeatable)",
    )
    parser.add_argument(
        "--no-debug-assertions",
        action="store_true",
        help="Disable cfg(debug_assertions) in .rs files of the target crate",
    )
    parser.add_argument(
        "--no-std",
        action="store_true",
        help="Link only `core` (plus explicit --dep crates) into the target crate",
    )


def _add_filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--filter",
        action="append",
        default=[],
        dest="filters",
        help="Run or list only tests matching this substring (repeatable)",
    )
    parser.add_argument(
        "--exact",
        action="store_true",
        help="Require --filter patterns to match full test names exactly",
    )
    ignore_group = parser.add_mutually_exclusive_group()
    ignore_group.add_argument(
        "--include-ignored",
        action="store_true",
        help="Include #[ignore] tests alongside normal tests",
    )
    ignore_group.add_argument(
        "--ignored",
        dest="ignored_only",
        action="store_true",
        help="Select only #[ignore] tests",
    )


def _parse_seeds(raw: str | None) -> tuple[int, ...]:
    if not raw:
        return (0,)
    seeds: list[int] = []
    for token in raw.split(","):
        tok = token.strip()
        if not tok:
            continue
        try:
            value = int(tok, 10)
        except ValueError as exc:
            raise RTestError(f"Invalid interpreter seed {tok!r}") from exc
        if value < 0:
            raise RTestError(f"Interpreter seed must be non-negative, got {value}")
        seeds.append(value)
    if not seeds:
        raise RTestError("--seeds must specify at least one integer seed")
    return tuple(seeds)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rattle-test",
        description="Standalone Bazel-free test runner for Rattle crates across native, interpreter, and WebAssembly.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser(
        "run",
        help="Compile and execute #[test] functions in a Rattle crate",
    )
    _add_crate_args(p_run)
    _add_filter_args(p_run)
    _add_toolchain_args(p_run)
    p_run.add_argument(
        "--backend",
        choices=BACKENDS,
        default="native",
        help="Execution backend (default: native)",
    )
    p_run.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=min(os.cpu_count() or 1, 8),
        help="Maximum parallel test executions (default: min(cpus, 8))",
    )
    p_run.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Per-test timeout in seconds (default: 60)",
    )
    p_run.add_argument(
        "--seeds",
        default=None,
        help="Comma-separated schedule seeds for --backend interpret (default: 0)",
    )
    p_run.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop scheduling remaining tests after the first failure",
    )
    p_run.add_argument(
        "--show-output",
        action="store_true",
        help="Print captured stdout/stderr for passing tests too",
    )
    p_run.add_argument("--json", action="store_true", help="Emit JSON report")
    p_run.add_argument(
        "--junit",
        type=Path,
        default=None,
        help="Write a JUnit XML test report to this path",
    )

    p_list = sub.add_parser(
        "list",
        help="Discover and print #[test] functions without executing them",
    )
    _add_crate_args(p_list)
    _add_filter_args(p_list)
    _add_toolchain_args(p_list)
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    p_cache = sub.add_parser(
        "cache",
        help="Inspect, warm, or clean the compiled standard library cache",
    )
    cache_sub = p_cache.add_subparsers(dest="cache_command", required=True)

    p_cache_path = cache_sub.add_parser("path", help="Print build cache directory path")
    p_cache_path.add_argument(
        "--build-cache-dir",
        type=Path,
        default=None,
        help="Override cache directory path",
    )

    p_cache_warm = cache_sub.add_parser(
        "warm", help="Pre-build cached standard library artifacts for a backend"
    )
    _add_toolchain_args(p_cache_warm)
    p_cache_warm.add_argument(
        "--backend",
        choices=BACKENDS,
        default="native",
        help="Backend tier to pre-build (default: native)",
    )
    p_cache_warm.add_argument("--json", action="store_true", help="Emit JSON output")

    p_cache_clean = cache_sub.add_parser(
        "clean", help="Delete cached standard library build artifacts"
    )
    p_cache_clean.add_argument(
        "--build-cache-dir",
        type=Path,
        default=None,
        help="Override cache directory path",
    )

    return parser


def _build_target_and_deps(
    args: argparse.Namespace,
) -> tuple[CrateSpec, tuple[CrateSpec, ...]]:
    crate_name, root = resolve_crate_entry(args.target, crate_name=args.crate_name)
    user_deps = tuple(parse_dep_spec(raw) for raw in args.dep)
    target = CrateSpec(
        name=crate_name,
        root=root,
        deps=tuple(d.name for d in user_deps),
        features=tuple(args.features),
        edition=args.edition,
        env=parse_env_specs(args.env_vars),
        no_debug_assertions=bool(args.no_debug_assertions),
        no_std=bool(args.no_std),
    )
    return target, user_deps


def _cmd_list(args: argparse.Namespace) -> int:
    target, user_deps = _build_target_and_deps(args)
    env = resolve_environment(
        backend="list",
        rattle_home=args.rattle_home,
        wasm_dir=args.wasm_dir,
        build_cache_dir=args.build_cache_dir,
        release_tag=args.release,
        manifest_path=args.manifest,
        toolchain_cache_dir=args.toolchain_cache_dir,
        source_dir=args.source_dir,
        base_url=args.base_url,
    )
    with (
        ensure_stdlib_artifacts(env, tier="interface") as stdlib,
        tempfile.TemporaryDirectory(prefix="rattle-test-list-") as tmp,
    ):
        suite = build_test_suite(
            env, stdlib, target, user_deps, backend="list", work_dir=Path(tmp)
        )
    to_run, skipped_ignored, filtered_out = filter_test_cases(
        suite.cases,
        filters=args.filters,
        exact=args.exact,
        ignored_only=args.ignored_only,
        include_ignored=args.include_ignored,
    )
    selected_ids = {c.test_id for c in to_run} | {c.test_id for c in skipped_ignored}
    selected = tuple(c for c in suite.cases if c.test_id in selected_ids)
    if args.json:
        payload = {
            "crate_name": target.name,
            "total": len(suite.cases),
            "selected": len(selected),
            "filtered_out": filtered_out,
            "tests": [c.to_dict() for c in selected],
        }
        print(json.dumps(payload, indent=2))
        return 0
    for case in selected:
        suffix = ""
        if case.expected == "ignored":
            suffix = " [ignored]"
        elif case.expected == "panics":
            if case.expected_panic_hex:
                expected = case.expected_panic_bytes.decode("utf-8", errors="replace")
                suffix = f" [should_panic(expected={expected!r})]"
            else:
                suffix = " [should_panic]"
        print(f"{case.test_id}  {case.name}{suffix}")
    print(f"{len(selected)} test(s) listed ({filtered_out} filtered out)")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    if args.jobs < 1:
        raise RTestError("--jobs must be at least 1")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise RTestError("--timeout must be a finite positive number")
    backend: BackendName = args.backend
    if args.seeds is not None and backend != "interpret":
        raise RTestError("--seeds is only supported with --backend interpret")
    seeds = _parse_seeds(args.seeds)

    target, user_deps = _build_target_and_deps(args)
    env = resolve_environment(
        backend=backend,
        rattle_home=args.rattle_home,
        wasm_dir=args.wasm_dir,
        build_cache_dir=args.build_cache_dir,
        release_tag=args.release,
        manifest_path=args.manifest,
        toolchain_cache_dir=args.toolchain_cache_dir,
        source_dir=args.source_dir,
        base_url=args.base_url,
    )

    build_started = time.monotonic()
    tier: CacheTier = backend
    with (
        ensure_stdlib_artifacts(env, tier=tier) as stdlib,
        tempfile.TemporaryDirectory(prefix="rattle-test-run-") as tmp,
    ):
        suite = build_test_suite(
            env,
            stdlib,
            target,
            user_deps,
            backend=backend,
            work_dir=Path(tmp),
        )
        build_duration_s = time.monotonic() - build_started
        report = execute_test_suite(
            suite,
            env,
            filters=args.filters,
            exact=args.exact,
            ignored_only=args.ignored_only,
            include_ignored=args.include_ignored,
            jobs=args.jobs,
            timeout_s=args.timeout,
            seeds=seeds,
            fail_fast=args.fail_fast,
            build_duration_s=build_duration_s,
        )

    if args.junit is not None:
        write_junit_xml(report, args.junit)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        sys.stdout.write(format_text_report(report, show_output=args.show_output))
    return 0 if report.ok else 1


def _cmd_cache(args: argparse.Namespace) -> int:
    if args.cache_command == "path":
        print(default_build_cache_dir(args.build_cache_dir))
        return 0
    if args.cache_command == "clean":
        target = default_build_cache_dir(args.build_cache_dir)
        removed = clean_build_cache(target)
        print(f"cleaned: {target}" if removed else f"already clean: {target}")
        return 0
    if args.cache_command == "warm":
        backend: BackendName = args.backend
        started = time.monotonic()
        env = resolve_environment(
            backend=backend,
            rattle_home=args.rattle_home,
            wasm_dir=args.wasm_dir,
            build_cache_dir=args.build_cache_dir,
            release_tag=args.release,
            manifest_path=args.manifest,
            toolchain_cache_dir=args.toolchain_cache_dir,
            source_dir=args.source_dir,
            base_url=args.base_url,
        )
        with ensure_stdlib_artifacts(env, tier=backend) as stdlib:
            cache_key = stdlib.cache_key
            cache_root = stdlib.cache_root
        elapsed = time.monotonic() - started
        if args.json:
            print(
                json.dumps(
                    {
                        "backend": backend,
                        "cache_key": cache_key,
                        "cache_root": str(cache_root),
                        "duration_s": round(elapsed, 6),
                    },
                    indent=2,
                )
            )
        else:
            print(f"warmed stdlib cache ({backend}) at {cache_root} in {elapsed:.2f}s")
        return 0
    raise RTestError(f"Unknown cache command: {args.cache_command}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handlers = {
        "run": _cmd_run,
        "list": _cmd_list,
        "cache": _cmd_cache,
    }
    try:
        return handlers[args.command](args)
    except RTestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
