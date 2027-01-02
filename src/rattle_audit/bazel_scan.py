from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from rattle_audit.model import Category, Finding, Severity
from rattle_audit.starlark_eval import (
    PROOF_KEYWORDS,
    call_name,
    eval_rule_set,
    eval_simple,
    eval_srcs_expr,
    kw_map,
    walk_starlark_module,
)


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
    has_dynamic_rattle_srcs: bool = False


@dataclass(slots=True)
class _ScanState:
    display_path: str
    pkg_dir: Path
    lines: list[str]
    findings: list[Finding]
    crates: list[CrateTarget]
    tested_crates: list[TestCrateRef]
    rattle_src_files: set[Path]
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
    call: ast.Call, keywords: dict[str, ast.keyword], env: dict[str, object]
) -> str | None:
    if "name" in keywords:
        ok, val = eval_simple(keywords["name"].value, env)
        if ok and isinstance(val, str):
            return val
    if call.args:
        ok, val = eval_simple(call.args[0], env)
        if ok and isinstance(val, str):
            return val
    return None


def _is_falsy_proved(val: object) -> bool:
    return val is False or (type(val) is int and val == 0)


def _is_truthy_or_default_proved(val: object) -> bool:
    return val is True or val is None or (type(val) is int and val == 1)


def _record_target_srcs(
    state: _ScanState, keywords: dict[str, ast.keyword], env: dict[str, object]
) -> None:
    if "crate_root" in keywords:
        ok, root_val = eval_simple(keywords["crate_root"].value, env)
        if ok and isinstance(root_val, str):
            state.rattle_src_files.add((state.pkg_dir / root_val).resolve())
        else:
            state.has_dynamic_rattle_srcs = True
    if "srcs" not in keywords:
        state.has_dynamic_rattle_srcs = True
        return
    ok, files = eval_srcs_expr(keywords["srcs"].value, env, state.pkg_dir)
    if ok:
        state.rattle_src_files.update(files)
    else:
        state.has_dynamic_rattle_srcs = True


def _inspect_call(
    state: _ScanState,
    node: ast.Call,
    is_bzl: bool,
    env: dict[str, object],
    rule_aliases: dict[str, frozenset[str]],
) -> None:
    rules = eval_rule_set(node.func, rule_aliases)
    keywords, has_kwargs = kw_map(node)
    has_proof_kw = bool(set(keywords) & PROOF_KEYWORDS)
    if not rules and not has_proof_kw:
        return

    rule_label = sorted(rules)[0] if len(rules) == 1 else (call_name(node.func) or "<rule>")
    resolved_name = _target_name(node, keywords, env)
    name = resolved_name or "<dynamic>"
    call_line = node.lineno
    call_col = node.col_offset + 1

    if "rattle_join" in rules:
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
        if rules == frozenset({"rattle_join"}):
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

    max_pos = 2 if rules == frozenset({"rattle_test"}) else 1
    if rules and len(node.args) > max_pos:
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
        ok, val = eval_simple(kw.value, env)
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
        if rules & {"rattle_library", "rattle_binary"}:
            _record_target_srcs(state, keywords, env)
            if resolved_name is not None:
                state.crates.append(
                    CrateTarget(
                        name=resolved_name,
                        rule=rule_label,
                        line=call_line,
                        col=call_col,
                        proved=proved_value,
                    )
                )
        if "rattle_test" in rules:
            if "srcs" in keywords or "crate_root" in keywords:
                _record_target_srcs(state, keywords, env)
            crate_kw = keywords.get("crate")
            if crate_kw is not None:
                ok, val = eval_simple(crate_kw.value, env)
                if ok and isinstance(val, str):
                    state.tested_crates.append(_parse_crate_ref(val))
            elif len(node.args) >= 2:
                ok, val = eval_simple(node.args[1], env)
                if ok and isinstance(val, str):
                    state.tested_crates.append(_parse_crate_ref(val))

    for attr_name in ("unproved", "unproved_tests"):
        if attr_name not in keywords:
            continue
        kw = keywords[attr_name]
        ok, val = eval_simple(kw.value, env)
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
        ok, val = eval_simple(kw.value, env)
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
            ok, val = eval_simple(kw.value, env)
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


def scan_bazel_file(path: Path, display_path: str) -> BazelScanResult:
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

    state = _ScanState(
        display_path=display_path,
        pkg_dir=path.parent.resolve(),
        lines=lines,
        findings=[],
        crates=[],
        tested_crates=[],
        rattle_src_files=set(),
        has_dynamic_rattle_srcs=False,
    )
    walk_starlark_module(
        tree,
        path.name.endswith(".bzl"),
        lambda node, is_bzl, env, aliases: _inspect_call(state, node, is_bzl, env, aliases),
    )

    return BazelScanResult(
        findings=tuple(state.findings),
        crates=tuple(state.crates),
        tested_crates=tuple(state.tested_crates),
        rattle_src_files=frozenset(state.rattle_src_files),
        has_dynamic_rattle_srcs=state.has_dynamic_rattle_srcs,
    )
