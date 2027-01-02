"""Cached multi-backend runner and differential parity verifier for Rattle."""

from __future__ import annotations

from xrun.diff import DiffReport, Discrepancy, compare_results, format_diff_report
from xrun.env import ToolchainError, ToolchainPaths, require_wasm, resolve_toolchain
from xrun.graph import (
    STDLIB_CRATES,
    STDLIB_DEPS,
    CrateOptions,
    CrateSpec,
    infer_crate_name,
    parse_dep_spec,
    resolve_crate_graph,
)
from xrun.models import (
    CompileFailure,
    MissingCapability,
    OutcomeKind,
    RunResult,
    TestEntry,
    parse_interpreter_outcome,
)
from xrun.native import (
    build_native,
    list_tests,
    parse_test_list_line,
    run_interpret,
    run_interpret_seeds,
    run_native,
)
from xrun.stdlib import StdlibArtifacts, StdlibProfile, ensure_stdlib, use_stdlib
from xrun.wasm import build_wasm, run_wasm

__all__ = [
    "STDLIB_CRATES",
    "STDLIB_DEPS",
    "CompileFailure",
    "CrateOptions",
    "CrateSpec",
    "DiffReport",
    "Discrepancy",
    "MissingCapability",
    "OutcomeKind",
    "RunResult",
    "StdlibArtifacts",
    "StdlibProfile",
    "TestEntry",
    "ToolchainError",
    "ToolchainPaths",
    "build_native",
    "build_wasm",
    "compare_results",
    "ensure_stdlib",
    "format_diff_report",
    "infer_crate_name",
    "list_tests",
    "parse_dep_spec",
    "parse_interpreter_outcome",
    "parse_test_list_line",
    "require_wasm",
    "resolve_crate_graph",
    "resolve_toolchain",
    "run_interpret",
    "run_interpret_seeds",
    "run_native",
    "run_wasm",
    "use_stdlib",
]
