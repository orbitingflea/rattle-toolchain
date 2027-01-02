"""Command-line interface for `rattle-prove`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from toolchain.archive import ArchiveError
from toolchain.cache import CacheError, resolve_toolchain_env
from toolchain.manifest import ManifestError, load_manifest

from .checked import inspect_checked_dir
from .crate import (
    discover_crate,
    parse_dep_flag,
    resolve_crate_graph,
)
from .diagnostics import ProveOptions
from .env import ensure_stdlib_interfaces, resolve_prove_env
from .models import STDLIB_ORDER, CrateSpec, ProveError, ProveResult, expand_stdlib_deps
from .runner import run_build, run_check, run_trial


def _default_threads() -> int:
    cpus = os.cpu_count() or 4
    return max(1, min(8, cpus))


def _add_env_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--manifest", type=Path, default=None, help="Path to releases.json"
    )
    parser.add_argument(
        "--release", default=None, help="Release tag from releases.json"
    )
    parser.add_argument(
        "--cache-dir", type=Path, default=None, help="Persistent cache directory"
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=None,
        help="Read release archives from a local directory instead of downloading",
    )
    parser.add_argument("--base-url", default=None, help="Override download base URL")
    parser.add_argument(
        "--rattle-home",
        type=Path,
        default=None,
        help="Path to unpacked rattle compiler root (default: $RATTLE_HOME or cache)",
    )
    parser.add_argument(
        "--checked-dir",
        type=Path,
        default=None,
        help="Path to build/checked directory (default: $RATTLE_CHECKED_DIR or cache)",
    )
    parser.add_argument(
        "--rattle-src",
        type=Path,
        default=None,
        help="Path to anthropics/rattle checkout for logic sources (default: $RATTLE_SRC or sparse cache)",
    )


def _add_crate_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "crate", type=Path, help="Crate directory or root .rt/.rs source file"
    )
    parser.add_argument("--name", default=None, help="Override crate name")
    parser.add_argument(
        "--kind",
        choices=("bin", "lib"),
        default=None,
        help="Crate kind (default: inferred from src/main.* or src/lib.*)",
    )
    parser.add_argument(
        "--dep",
        action="append",
        default=[],
        metavar="NAME=PATH[:DEPS]",
        help="Add a local library crate dependency (repeatable)",
    )
    parser.add_argument(
        "--stdlib",
        default="auto",
        help="Stdlib crates to link: auto, core, std, or comma-separated list",
    )
    parser.add_argument(
        "--dep-stdlib",
        default="auto",
        help="Stdlib mode for --dep crates (default: auto)",
    )
    parser.add_argument(
        "--axiom",
        action="append",
        default=[],
        help="Allow a logic axiom such as Prim.Axiom.lem (repeatable)",
    )
    parser.add_argument(
        "--unproved-module",
        action="append",
        default=[],
        help="Leave a module partially unproved (repeatable)",
    )
    parser.add_argument(
        "--feature",
        action="append",
        default=[],
        help="Enable cfg(feature = NAME) in .rs files (repeatable)",
    )
    parser.add_argument("--edition", default=None, help="Rust dialect edition year")
    parser.add_argument(
        "--no-debug-assertions",
        action="store_true",
        help="Disable debug_assertions in .rs files",
    )
    parser.add_argument(
        "--crate-env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Set env!(KEY) for the target crate (repeatable)",
    )
    parser.add_argument(
        "--sliced", action="store_true", help="Mark target library crate as sliced"
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=_default_threads(),
        help="Prover thread count",
    )
    parser.add_argument(
        "--processor",
        choices=("x86-64-v3", "x86-64-v4+vbmi2+vnni+vpopcntdq"),
        default=None,
        help="Target processor profile for asm fn verification",
    )
    parser.add_argument(
        "--max-type-depth", type=int, default=None, help="Override --max-type-depth"
    )
    parser.add_argument(
        "--timeout", type=float, default=600.0, help="Per-step timeout in seconds"
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rattle-prove",
        description="Standalone Bazel-free formal prover and verified-executable builder for Rattle.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_warm = sub.add_parser(
        "warm",
        help="Fetch compiler, checked proofs, logic sources, and prebuild stdlib interfaces",
    )
    _add_env_args(p_warm)
    p_warm.add_argument(
        "--stdlib",
        default="std",
        help="Stdlib tier to warm: core, std, or comma-separated crates (default: std)",
    )
    p_warm.add_argument(
        "--include-verdict",
        action="store_true",
        help="Also extract checked_linux_logic and stdlib theorems for verdict builds",
    )
    p_warm.add_argument("--json", action="store_true", help="Emit JSON output")

    p_trial = sub.add_parser(
        "trial",
        help="Run fast incremental proof checking (`rattle theorem --trial`) with persistent cache",
    )
    _add_env_args(p_trial)
    _add_crate_args(p_trial)
    p_trial.add_argument(
        "--only", default=None, help="Prove only functions matching PREFIX"
    )
    p_trial.add_argument(
        "--no-callees",
        action="store_true",
        help="With --only, leave callees unproved",
    )
    p_trial.add_argument(
        "--fresh",
        action="store_true",
        help="Clear the persistent trial cache before running",
    )

    p_check = sub.add_parser(
        "check",
        help="Formally verify a crate (contracts, theorem, typing) and its dependencies",
    )
    _add_env_args(p_check)
    _add_crate_args(p_check)
    p_check.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Keep intermediate proof artifacts in this directory",
    )

    p_build = sub.add_parser(
        "build",
        help="Formally verify a binary crate and emit a verified x86-64 Linux executable",
    )
    _add_env_args(p_build)
    _add_crate_args(p_build)
    p_build.add_argument(
        "-o",
        "--output",
        type=Path,
        required=True,
        help="Output path for the verified executable (or MIR with --mir)",
    )
    p_build.add_argument(
        "--work-dir", type=Path, default=None, help="Keep intermediate artifacts"
    )
    p_build.add_argument(
        "--o3", action="store_true", help="Enable verified -O3 optimization"
    )
    p_build.add_argument(
        "--baseline", action="store_true", help="Use the baseline code generator"
    )
    p_build.add_argument(
        "--no-fallback",
        action="store_true",
        help="Fail instead of retrying with reduced optimization",
    )
    p_build.add_argument(
        "--mir", action="store_true", help="Write verified MIR instead of ELF"
    )
    p_build.add_argument(
        "--stack-size", type=int, default=None, help="Verdict --stack-size bytes"
    )
    p_build.add_argument(
        "--table-space",
        type=int,
        default=None,
        help="Verdict --table-space bytes",
    )
    p_build.add_argument(
        "--run",
        action="store_true",
        help="Execute the verified binary after verdict succeeds",
    )
    p_build.add_argument(
        "--run-arg",
        action="append",
        default=[],
        help="Argument passed to the verified binary with --run (repeatable)",
    )

    p_inspect = sub.add_parser(
        "inspect-checked",
        help="Validate internal keys and stdlib/logic coverage of a build/checked archive folder",
    )
    _add_env_args(p_inspect)
    p_inspect.add_argument(
        "--no-verify-keys",
        action="store_true",
        help="Skip verifying each tar's internal `key` member against its filename",
    )
    p_inspect.add_argument("--json", action="store_true", help="Emit JSON output")

    return parser


def _parse_env_vars(raw_items: Sequence[str]) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for item in raw_items:
        if "=" not in item:
            raise ProveError(f"Invalid --crate-env {item!r}: expected KEY=VALUE")
        key, value = item.split("=", 1)
        pairs.append((key, value))
    return tuple(pairs)


def _resolve_graph_from_args(args: argparse.Namespace) -> tuple[CrateSpec, ...]:
    dep_specs: list[CrateSpec] = []
    direct_dep_names: list[str] = []
    for raw_dep in args.dep:
        dep_name, dep_path, dep_deps = parse_dep_flag(raw_dep)
        direct_dep_names.append(dep_name)
        dep_specs.append(
            discover_crate(
                dep_path,
                name=dep_name,
                kind="lib",
                deps=dep_deps,
                stdlib=args.dep_stdlib,
                axioms=args.axiom,
            )
        )

    target = discover_crate(
        args.crate,
        name=args.name,
        kind=args.kind,
        deps=direct_dep_names,
        stdlib=args.stdlib,
        axioms=args.axiom,
        unproved_modules=args.unproved_module,
        features=args.feature,
        edition=args.edition,
        debug_assertions=not args.no_debug_assertions,
        env_vars=_parse_env_vars(args.crate_env),
        sliced=args.sliced,
    )
    return resolve_crate_graph(target, dep_specs)


def _options_from_args(args: argparse.Namespace) -> ProveOptions:
    if args.threads < 1:
        raise ProveError("--threads must be >= 1")
    return ProveOptions(
        threads=args.threads,
        processor=args.processor,
        max_type_depth=args.max_type_depth,
        o3=getattr(args, "o3", False),
        baseline=getattr(args, "baseline", False),
        no_fallback=getattr(args, "no_fallback", False),
        writes_mir=getattr(args, "mir", False),
        stack_size=getattr(args, "stack_size", None),
        table_space=getattr(args, "table_space", None),
        timeout_s=args.timeout,
    )


def _emit_prove_result(result: ProveResult, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.ok else 1

    for step in result.steps:
        status = "OK" if step.ok else "FAIL"
        print(f"[{status:4s}] {step.crate}:{step.step} ({step.duration_s:.2f}s)")
        if not step.ok:
            if step.stderr.strip():
                sys.stderr.write(step.stderr.rstrip() + "\n")
            elif step.stdout.strip():
                sys.stderr.write(step.stdout.rstrip() + "\n")
    if result.open_goals:
        print(f"Open proof goals: {len(result.open_goals)}")
    if result.axioms:
        print("Axioms used:")
        for line in result.axioms:
            print(f"  {line}")
    if result.binary_path is not None and result.ok:
        print(
            f"Verified output: {result.binary_path} ({result.binary_size} bytes, sha256={result.binary_sha256})"
        )
    if result.run_returncode is not None:
        if result.run_stdout:
            sys.stdout.write(result.run_stdout)
        if result.run_stderr:
            sys.stderr.write(result.run_stderr)
    return 0 if result.ok else 1


def _cmd_warm(args: argparse.Namespace) -> int:
    env = resolve_prove_env(
        manifest_path=args.manifest,
        release_tag=args.release,
        cache_dir=args.cache_dir,
        source_dir=args.source_dir,
        base_url=args.base_url,
        rattle_home=args.rattle_home,
        checked_dir=args.checked_dir,
        rattle_src=args.rattle_src,
    )
    requested = [tok.strip() for tok in args.stdlib.split(",") if tok.strip()]
    if not requested:
        requested = ["std"]
    closure = expand_stdlib_deps(tuple(requested))
    ifaces = ensure_stdlib_interfaces(env, closure)
    logic = env.resolve_logic(linux=False)
    for crate in closure:
        env.checked_store.stdlib_contracts(crate)
    linux_logic_dir: Path | None = None
    if args.include_verdict:
        linux_logic_dir = env.resolve_logic(linux=True).checked_dir
        for crate in closure:
            env.checked_store.stdlib_theorem(crate)

    payload = {
        "ok": True,
        "release": env.release_tag,
        "rattle_bin": str(env.rattle_bin),
        "rattle_src": str(env.rattle_src_root),
        "checked_logic": str(logic.checked_dir),
        "checked_linux_logic": str(linux_logic_dir) if linux_logic_dir else None,
        "stdlib": list(closure),
        "stdlib_interfaces": {
            crate: {"rti": str(rti), "rtc": str(rtc)}
            for crate, (rti, rtc) in ifaces.items()
        },
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Warmed rattle-prove cache for {env.release_tag}")
        print(f"  compiler:      {env.rattle_bin}")
        print(f"  logic sources: {env.rattle_src_root}")
        print(f"  checked logic: {logic.checked_dir}")
        print(f"  stdlib ready:  {', '.join(closure)}")
    return 0


def _cmd_inspect_checked(args: argparse.Namespace) -> int:
    checked_dir = args.checked_dir or (
        Path(os.environ["RATTLE_CHECKED_DIR"])
        if os.environ.get("RATTLE_CHECKED_DIR")
        else None
    )
    if checked_dir is None:
        effective_release = (
            args.release or os.environ.get("RATTLE_TOOLCHAIN_RELEASE") or None
        )
        try:
            manifest = load_manifest(args.manifest)
            release = manifest.get_release(effective_release)
            resolved_env, _ = resolve_toolchain_env(
                manifest,
                release,
                ("checked",),
                cache_dir=args.cache_dir,
                source_dir=args.source_dir,
                base_url=args.base_url,
            )
        except (ManifestError, CacheError, ArchiveError) as exc:
            raise ProveError(str(exc)) from exc
        checked_dir = Path(resolved_env["RATTLE_CHECKED_DIR"])

    report = inspect_checked_dir(checked_dir, verify_keys=not args.no_verify_keys)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "OK" if report.ok else "FAIL"
        print(
            f"[{status}] {report.checked_dir}: {report.tar_count} archives, "
            f"{report.total_bytes} bytes"
        )
        print(
            f"  logic: checked_logic={'yes' if report.has_checked_logic else 'no'}, "
            f"checked_linux_logic={'yes' if report.has_checked_linux_logic else 'no'}"
        )
        for crate in STDLIB_ORDER:
            kinds = ", ".join(report.stdlib_coverage.get(crate, ())) or "none"
            print(f"  stdlib/{crate:6s}: {kinds}")
        for err in report.errors:
            print(f"  error: {err}")
        for missing in report.missing_required:
            print(f"  missing: {missing}")
    return 0 if report.ok else 1


def _cmd_prove(args: argparse.Namespace) -> int:
    env = resolve_prove_env(
        manifest_path=args.manifest,
        release_tag=args.release,
        cache_dir=args.cache_dir,
        source_dir=args.source_dir,
        base_url=args.base_url,
        rattle_home=args.rattle_home,
        checked_dir=args.checked_dir,
        rattle_src=args.rattle_src,
    )
    graph = _resolve_graph_from_args(args)
    options = _options_from_args(args)

    if args.command == "trial":
        result = run_trial(
            env,
            graph,
            options=options,
            only_prefix=args.only,
            no_callees=args.no_callees,
            fresh=args.fresh,
        )
    elif args.command == "check":
        result = run_check(env, graph, options=options, work_dir=args.work_dir)
    else:
        result = run_build(
            env,
            graph,
            args.output,
            options=options,
            work_dir=args.work_dir,
            run_after=args.run,
            run_args=args.run_arg,
        )
    return _emit_prove_result(result, as_json=args.json)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handlers = {
        "warm": _cmd_warm,
        "trial": _cmd_prove,
        "check": _cmd_prove,
        "build": _cmd_prove,
        "inspect-checked": _cmd_inspect_checked,
    }
    try:
        return handlers[args.command](args)
    except ProveError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
