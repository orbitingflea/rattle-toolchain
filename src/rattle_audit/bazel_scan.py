from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from rattle_audit.model import Category, Finding, Severity
from rattle_audit.starlark_eval import (
    PROOF_KEYWORDS,
    call_name,
    collect_immutable_consts,
    collect_rule_taint,
    eval_expr_rules,
    eval_simple,
    eval_srcs_expr,
    kw_map,
    parse_load_stmt,
)

_RATTLE_MACRO_SENTINEL = "<rattle_macro>"


@dataclass(frozen=True, slots=True)
class CrateTarget:
    """One rattle_library or rattle_binary declaration in a BUILD file."""

    name: str
    rule: str
    line: int
    col: int
    proved: bool


@dataclass(frozen=True, slots=True)
class TestCrateRef:
    """A crate reference extracted from a rattle_test declaration."""

    package: str | None
    name: str


@dataclass(frozen=True, slots=True)
class BazelScanResult:
    """Findings and target metadata extracted from one BUILD or .bzl file."""

    findings: tuple[Finding, ...]
    crates: tuple[CrateTarget, ...]
    tested_crates: tuple[TestCrateRef, ...]
    rattle_src_files: frozenset[Path] = frozenset()
    has_rattle_targets: bool = False
    has_dynamic_rattle_srcs: bool = False
    has_unknown_bzl_load: bool = False
    rattle_macros: frozenset[str] = frozenset()


@dataclass(slots=True)
class _ScanState:
    display_path: str
    pkg_dir: Path
    lines: list[str]
    findings: list[Finding]
    crates: list[CrateTarget]
    tested_crates: list[TestCrateRef]
    rattle_src_files: set[Path]
    has_rattle_targets: bool
    has_dynamic_rattle_srcs: bool


def _line_snippet(lines: list[str], line: int) -> str:
    return lines[line - 1].strip() if 1 <= line <= len(lines) else ""


def _add_finding(
    state: _ScanState,
    *,
    rule: str,
    category: Category,
    line: int,
    col: int,
    subject: str,
    message: str,
) -> None:
    state.findings.append(
        Finding(
            rule=rule,
            severity=Severity.ERROR,
            category=category,
            path=state.display_path,
            line=line,
            col=col,
            subject=subject,
            message=message,
            snippet=_line_snippet(state.lines, line),
        )
    )


def _parse_crate_ref(ref: str) -> TestCrateRef:
    cleaned = ref.strip()
    if cleaned.startswith("//"):
        body = cleaned[2:]
        if ":" in body:
            pkg, name = body.split(":", 1)
            return TestCrateRef(package=pkg, name=name)
        return TestCrateRef(package=body, name=body.rsplit("/", 1)[-1])
    if cleaned.startswith(":"):
        return TestCrateRef(package=None, name=cleaned[1:])
    if ":" in cleaned:
        pkg, name = cleaned.split(":", 1)
        return TestCrateRef(package=pkg or None, name=name)
    return TestCrateRef(package=None, name=cleaned)


def _target_name(
    call: ast.Call, keywords: dict[str, ast.keyword], consts: Mapping[str, object]
) -> str | None:
    if "name" in keywords:
        ok, val = eval_simple(keywords["name"].value, consts)
        if ok and isinstance(val, str):
            return val
    if call.args:
        ok, val = eval_simple(call.args[0], consts)
        if ok and isinstance(val, str):
            return val
    return None


def _is_falsy_proved(val: object) -> bool:
    return val is False or (type(val) is int and val == 0)


def _is_truthy_or_default_proved(val: object) -> bool:
    return val is True or val is None or (type(val) is int and val == 1)


def _default_src_files(pkg_dir: Path) -> set[Path]:
    src_dir = pkg_dir / "src"
    if not src_dir.is_dir():
        return set()
    return {p.resolve() for p in src_dir.rglob("*") if p.is_file()}


def _record_target_srcs(
    state: _ScanState,
    keywords: dict[str, ast.keyword],
    consts: Mapping[str, object],
    filegroups: Mapping[str, tuple[bool, frozenset[Path]]],
) -> None:
    for root_attr in ("root", "crate_root"):
        if root_attr not in keywords:
            continue
        ok, root_val = eval_simple(keywords[root_attr].value, consts)
        if ok and isinstance(root_val, str):
            cleaned = root_val[1:] if root_val.startswith(":") else root_val
            state.rattle_src_files.add((state.pkg_dir / cleaned).resolve())
        else:
            state.has_dynamic_rattle_srcs = True
    if "srcs" not in keywords:
        state.rattle_src_files.update(_default_src_files(state.pkg_dir))
        return
    ok, files = eval_srcs_expr(keywords["srcs"].value, consts, state.pkg_dir, filegroups)
    if ok:
        state.rattle_src_files.update(files)
    else:
        state.has_dynamic_rattle_srcs = True


def _collect_filegroups(
    tree: ast.Module, consts: Mapping[str, object], pkg_dir: Path
) -> dict[str, tuple[bool, frozenset[Path]]]:
    groups: dict[str, tuple[bool, frozenset[Path]]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or call_name(node.func) != "filegroup":
            continue
        keywords, _ = kw_map(node)
        name = _target_name(node, keywords, consts)
        if name is None or "srcs" not in keywords:
            continue
        ok, files = eval_srcs_expr(keywords["srcs"].value, consts, pkg_dir, {})
        groups[name] = (ok, frozenset(files))
    return groups


def _resolve_load_path(label: str, pkg_dir: Path, ws_root: Path) -> Path | None:
    if label.startswith("@"):
        return None
    if label.startswith("//"):
        body = label[2:]
        if ":" in body:
            pkg, fname = body.split(":", 1)
            return (ws_root / pkg / fname).resolve() if pkg else (ws_root / fname).resolve()
        return (ws_root / body).resolve()
    if label.startswith(":"):
        return (pkg_dir / label[1:]).resolve()
    if ":" in label:
        pkg, fname = label.split(":", 1)
        return (pkg_dir / pkg / fname).resolve() if pkg else (pkg_dir / fname).resolve()
    return (pkg_dir / label).resolve()


def _resolve_loaded_macros(
    tree: ast.Module,
    pkg_dir: Path,
    ws_root: Path | None,
    bzl_macros_by_path: Mapping[Path, frozenset[str]],
) -> tuple[dict[str, frozenset[str]], bool]:
    extra_aliases: dict[str, frozenset[str]] = {}
    has_unknown_load = False
    for stmt in tree.body:
        parsed = parse_load_stmt(stmt)
        if parsed is None:
            continue
        label, imports = parsed
        if label.startswith("@rattle//") or label.startswith("@rules_"):
            continue
        resolved = _resolve_load_path(label, pkg_dir, ws_root or pkg_dir)
        if resolved is None or resolved not in bzl_macros_by_path:
            has_unknown_load = True
            continue
        exported_macros = bzl_macros_by_path[resolved]
        for local_name, exported in imports.items():
            if exported in exported_macros:
                extra_aliases[local_name] = frozenset({_RATTLE_MACRO_SENTINEL})
    return (extra_aliases, has_unknown_load)


def _inspect_call(
    state: _ScanState,
    node: ast.Call,
    is_bzl: bool,
    consts: Mapping[str, object],
    rule_taint: Mapping[str, frozenset[str]],
    filegroups: Mapping[str, tuple[bool, frozenset[Path]]],
) -> None:
    rules = eval_expr_rules(node.func, rule_taint)
    keywords, has_kwargs = kw_map(node)
    has_proof_kw = bool(set(keywords) & PROOF_KEYWORDS)
    if not rules and not has_proof_kw:
        return

    real_rules = rules - {_RATTLE_MACRO_SENTINEL}
    is_macro_call = _RATTLE_MACRO_SENTINEL in rules
    rule_label = (
        sorted(real_rules)[0] if len(real_rules) == 1 else (call_name(node.func) or "<rule>")
    )
    resolved_name = _target_name(node, keywords, consts)
    name = resolved_name or "<dynamic>"
    call_line = node.lineno
    call_col = node.col_offset + 1

    if "rattle_join" in real_rules:
        _add_finding(
            state,
            rule="bazel.rattle_join",
            category=Category.SOUNDNESS_ESCAPE,
            line=call_line,
            col=call_col,
            subject=name,
            message=(
                f"Target `{name}` uses `rattle_join`, whose output is not covered "
                "by any Rattle verdict."
            ),
        )
        if real_rules == frozenset({"rattle_join"}) and not is_macro_call:
            return

    if has_kwargs:
        _add_finding(
            state,
            rule="bazel.dynamic_proof_arg",
            category=Category.SOUNDNESS_ESCAPE,
            line=call_line,
            col=call_col,
            subject=f"{name}:**kwargs",
            message=(
                f"Target `{name}` passes `**kwargs` to `{rule_label}`, which can hide "
                "`proved`, `axioms`, or `unproved` arguments from static audit."
            ),
        )

    max_pos = 2 if real_rules == frozenset({"rattle_test"}) else 1
    if real_rules and len(node.args) > max_pos:
        _add_finding(
            state,
            rule="bazel.dynamic_proof_arg",
            category=Category.SOUNDNESS_ESCAPE,
            line=call_line,
            col=call_col,
            subject=f"{name}:positional_args",
            message=(
                f"Target `{name}` passes positional arguments to `{rule_label}`, "
                "which can hide `cc_deps`, `axioms`, or proof attributes from static audit."
            ),
        )

    proved_value = True
    if "proved" in keywords:
        kw = keywords["proved"]
        ok, val = eval_simple(kw.value, consts)
        if ok and _is_falsy_proved(val):
            proved_value = False
            _add_finding(
                state,
                rule="bazel.proved_false",
                category=Category.SOUNDNESS_ESCAPE,
                line=kw.lineno,
                col=kw.col_offset + 1,
                subject=name,
                message=(
                    f"Target `{name}` sets `proved = False`; Rattle provides no "
                    "memory-safety or contract guarantees without proofs."
                ),
            )
        elif not ok or not _is_truthy_or_default_proved(val):
            _add_finding(
                state,
                rule="bazel.dynamic_proof_arg",
                category=Category.SOUNDNESS_ESCAPE,
                line=kw.lineno,
                col=kw.col_offset + 1,
                subject=f"{name}:proved",
                message=(
                    f"Target `{name}` sets `proved` to a non-True expression "
                    "that cannot be statically verified as True."
                ),
            )

    if not is_bzl and rules:
        if (real_rules & {"rattle_library", "rattle_binary"}) or is_macro_call:
            state.has_rattle_targets = True
            _record_target_srcs(state, keywords, consts, filegroups)
            if (real_rules & {"rattle_library", "rattle_binary"}) and resolved_name is not None:
                state.crates.append(
                    CrateTarget(
                        name=resolved_name,
                        rule=rule_label,
                        line=call_line,
                        col=call_col,
                        proved=proved_value,
                    )
                )
        if "rattle_test" in real_rules:
            state.has_rattle_targets = True
            if "srcs" in keywords or "root" in keywords or "crate_root" in keywords:
                _record_target_srcs(state, keywords, consts, filegroups)
            crate_kw = keywords.get("crate")
            if crate_kw is not None:
                ok, val = eval_simple(crate_kw.value, consts)
                if ok and isinstance(val, str):
                    state.tested_crates.append(_parse_crate_ref(val))
            elif len(node.args) >= 2:
                ok, val = eval_simple(node.args[1], consts)
                if ok and isinstance(val, str):
                    state.tested_crates.append(_parse_crate_ref(val))

    for attr_name in ("unproved", "unproved_tests"):
        if attr_name not in keywords:
            continue
        kw = keywords[attr_name]
        ok, val = eval_simple(kw.value, consts)
        if ok and isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    _add_finding(
                        state,
                        rule="bazel.unproved_module",
                        category=Category.SOUNDNESS_ESCAPE,
                        line=kw.lineno,
                        col=kw.col_offset + 1,
                        subject=f"{name}:{item}",
                        message=f"Target `{name}` excludes module `{item}` via `{attr_name}`.",
                    )
        elif not ok:
            _add_finding(
                state,
                rule="bazel.dynamic_proof_arg",
                category=Category.SOUNDNESS_ESCAPE,
                line=kw.lineno,
                col=kw.col_offset + 1,
                subject=f"{name}:{attr_name}",
                message=(
                    f"Target `{name}` passes a non-constant `{attr_name}` list "
                    "that cannot be statically audited."
                ),
            )

    if "axioms" in keywords:
        kw = keywords["axioms"]
        ok, val = eval_simple(kw.value, consts)
        if ok and isinstance(val, list):
            for item in val:
                if not isinstance(item, str):
                    continue
                is_logic = "." in item
                msg = (
                    f"Target `{name}` opts into logic axiom `{item}`."
                    if is_logic
                    else f"Target `{name}` assumes foreign contract `{item}` as an axiom."
                )
                _add_finding(
                    state,
                    rule="bazel.logic_axiom" if is_logic else "bazel.foreign_axiom",
                    category=Category.TRUST_BOUNDARY,
                    line=kw.lineno,
                    col=kw.col_offset + 1,
                    subject=item,
                    message=msg,
                )
        elif not ok:
            _add_finding(
                state,
                rule="bazel.dynamic_proof_arg",
                category=Category.TRUST_BOUNDARY,
                line=kw.lineno,
                col=kw.col_offset + 1,
                subject=f"{name}:axioms",
                message=(
                    f"Target `{name}` passes a non-constant `axioms` list "
                    "that cannot be statically audited."
                ),
            )

    if rules:
        for dep_attr in ("cc_deps", "rust_deps"):
            if dep_attr not in keywords:
                continue
            kw = keywords[dep_attr]
            ok, val = eval_simple(kw.value, consts)
            if ok and val is None:
                continue
            _add_finding(
                state,
                rule="bazel.foreign_deps",
                category=Category.TRUST_BOUNDARY,
                line=kw.lineno,
                col=kw.col_offset + 1,
                subject=f"{name}:{dep_attr}",
                message=(
                    f"Target `{name}` declares `{dep_attr}`, linking foreign code "
                    "(even an empty list links libc) so verdicts cover only MIR."
                ),
            )


def scan_bazel_file(
    path: Path,
    display_path: str,
    *,
    ws_root: Path | None = None,
    bzl_macros_by_path: Mapping[Path, frozenset[str]] | None = None,
) -> BazelScanResult:
    """Parse a Starlark BUILD or .bzl file and extract Rattle soundness escapes and targets."""
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=display_path)
    except SyntaxError as exc:
        return BazelScanResult(
            findings=(
                Finding(
                    rule="bazel.parse_error",
                    severity=Severity.ERROR,
                    category=Category.CONFIG,
                    path=display_path,
                    line=exc.lineno or 1,
                    col=exc.offset or 1,
                    subject=display_path,
                    message=f"Could not parse Starlark file: {exc.msg}",
                    snippet=_line_snippet(lines, exc.lineno or 1),
                ),
            ),
            crates=(),
            tested_crates=(),
        )

    pkg_dir = path.parent.resolve()
    extra_aliases, has_unknown_load = _resolve_loaded_macros(
        tree, pkg_dir, ws_root, bzl_macros_by_path or {}
    )
    rule_taint, rattle_macros = collect_rule_taint(tree, extra_aliases)
    consts = collect_immutable_consts(tree, rule_taint)
    is_bzl = path.name.endswith(".bzl")
    filegroups = {} if is_bzl else _collect_filegroups(tree, consts, pkg_dir)

    state = _ScanState(
        display_path=display_path,
        pkg_dir=pkg_dir,
        lines=lines,
        findings=[],
        crates=[],
        tested_crates=[],
        rattle_src_files=set(),
        has_rattle_targets=False,
        has_dynamic_rattle_srcs=False,
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            _inspect_call(state, node, is_bzl, consts, rule_taint, filegroups)

    return BazelScanResult(
        findings=tuple(state.findings),
        crates=tuple(state.crates),
        tested_crates=tuple(state.tested_crates),
        rattle_src_files=frozenset(state.rattle_src_files),
        has_rattle_targets=state.has_rattle_targets,
        has_dynamic_rattle_srcs=state.has_dynamic_rattle_srcs,
        has_unknown_bzl_load=has_unknown_load,
        rattle_macros=rattle_macros,
    )
