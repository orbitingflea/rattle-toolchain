from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from rattle_audit.model import Category, Finding, Severity

_PROVED_RULES = frozenset({"rattle_library", "rattle_binary", "rattle_test"})
_LOGIC_RULES = frozenset({"rattle_logic", "checked_logic"})


@dataclass(frozen=True, slots=True)
class CrateTarget:
    """One rattle_library or rattle_binary declaration in a BUILD file."""

    name: str
    rule: str
    line: int
    col: int
    proved: bool


@dataclass(frozen=True, slots=True)
class BazelScanResult:
    """Findings and target metadata extracted from one BUILD file."""

    findings: tuple[Finding, ...]
    crates: tuple[CrateTarget, ...]
    tested_crates: frozenset[str]


def _line_snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _call_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _eval_simple(node: ast.expr, env: dict[str, object]) -> tuple[bool, object]:
    if isinstance(node, ast.Constant):
        return (True, node.value)
    if isinstance(node, ast.Name):
        if node.id in env:
            return (True, env[node.id])
        return (False, None)
    if isinstance(node, (ast.List, ast.Tuple)):
        items: list[object] = []
        for elt in node.elts:
            ok, val = _eval_simple(elt, env)
            if not ok:
                return (False, None)
            items.append(val)
        return (True, items)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ok_l, left = _eval_simple(node.left, env)
        ok_r, right = _eval_simple(node.right, env)
        if ok_l and ok_r:
            if isinstance(left, list) and isinstance(right, list):
                return (True, [*left, *right])
            if isinstance(left, str) and isinstance(right, str):
                return (True, left + right)
        return (False, None)
    return (False, None)


def _normalize_crate_ref(ref: str) -> str:
    if ":" in ref:
        return ref.rsplit(":", 1)[1]
    return ref.rsplit("/", 1)[-1]


def _kw_map(call: ast.Call) -> dict[str, ast.keyword]:
    return {kw.arg: kw for kw in call.keywords if kw.arg is not None}


def _target_name(call: ast.Call, keywords: dict[str, ast.keyword], env: dict[str, object]) -> str:
    if "name" in keywords:
        ok, val = _eval_simple(keywords["name"].value, env)
        if ok and isinstance(val, str):
            return val
    if call.args:
        ok, val = _eval_simple(call.args[0], env)
        if ok and isinstance(val, str):
            return val
    return "<unnamed>"


def scan_bazel_file(path: Path, display_path: str) -> BazelScanResult:
    """Parse a Starlark BUILD file and extract Rattle soundness escapes and targets."""
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=display_path)
    except SyntaxError as exc:
        line = exc.lineno or 1
        col = exc.offset or 1
        return BazelScanResult(
            findings=(
                Finding(
                    rule="bazel.parse_error",
                    severity=Severity.ERROR,
                    category=Category.CONFIG,
                    path=display_path,
                    line=line,
                    col=col,
                    subject=display_path,
                    message=f"Could not parse BUILD file: {exc.msg}",
                    snippet=_line_snippet(lines, line),
                ),
            ),
            crates=(),
            tested_crates=frozenset(),
        )

    env: dict[str, object] = {}
    rule_aliases: dict[str, str] = {}
    findings: list[Finding] = []
    crates: list[CrateTarget] = []
    tested_crates: set[str] = set()

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name):
                ok, val = _eval_simple(stmt.value, env)
                if ok:
                    env[target.id] = val
        elif (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and _call_name(stmt.value.func) == "load"
        ):
            for kw in stmt.value.keywords:
                if (
                    kw.arg is not None
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                ):
                    rule_aliases[kw.arg] = kw.value.value

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        raw_rule = _call_name(node.func)
        if raw_rule is None:
            continue
        rule = rule_aliases.get(raw_rule, raw_rule)

        keywords = _kw_map(node)
        name = _target_name(node, keywords, env)
        call_line = node.lineno
        call_col = node.col_offset + 1

        if rule == "rattle_join":
            findings.append(
                Finding(
                    rule="bazel.rattle_join",
                    severity=Severity.ERROR,
                    category=Category.SOUNDNESS_ESCAPE,
                    path=display_path,
                    line=call_line,
                    col=call_col,
                    subject=name,
                    message=(
                        f"Target `{name}` uses `rattle_join`, whose output is not covered "
                        "by any Rattle verdict."
                    ),
                    snippet=_line_snippet(lines, call_line),
                )
            )
            continue

        if rule not in _PROVED_RULES and rule not in _LOGIC_RULES:
            continue

        proved_value = True
        if "proved" in keywords:
            kw = keywords["proved"]
            kw_line = kw.lineno
            kw_col = kw.col_offset + 1
            ok, val = _eval_simple(kw.value, env)
            if ok and val is False:
                proved_value = False
                findings.append(
                    Finding(
                        rule="bazel.proved_false",
                        severity=Severity.ERROR,
                        category=Category.SOUNDNESS_ESCAPE,
                        path=display_path,
                        line=kw_line,
                        col=kw_col,
                        subject=name,
                        message=(
                            f"Target `{name}` sets `proved = False`; Rattle provides no "
                            "memory-safety or contract guarantees without proofs."
                        ),
                        snippet=_line_snippet(lines, kw_line),
                    )
                )
            elif not ok:
                findings.append(
                    Finding(
                        rule="bazel.dynamic_proof_arg",
                        severity=Severity.ERROR,
                        category=Category.SOUNDNESS_ESCAPE,
                        path=display_path,
                        line=kw_line,
                        col=kw_col,
                        subject=f"{name}:proved",
                        message=(
                            f"Target `{name}` sets `proved` to a non-constant expression "
                            "that cannot be statically verified as True."
                        ),
                        snippet=_line_snippet(lines, kw_line),
                    )
                )

        if rule in ("rattle_library", "rattle_binary"):
            crates.append(
                CrateTarget(name=name, rule=rule, line=call_line, col=call_col, proved=proved_value)
            )
        elif rule == "rattle_test":
            crate_kw = keywords.get("crate")
            if crate_kw is not None:
                ok, val = _eval_simple(crate_kw.value, env)
                if ok and isinstance(val, str):
                    tested_crates.add(_normalize_crate_ref(val))
            elif len(node.args) >= 2:
                ok, val = _eval_simple(node.args[1], env)
                if ok and isinstance(val, str):
                    tested_crates.add(_normalize_crate_ref(val))

        for attr_name in ("unproved", "unproved_tests"):
            if attr_name not in keywords:
                continue
            kw = keywords[attr_name]
            kw_line = kw.lineno
            kw_col = kw.col_offset + 1
            ok, val = _eval_simple(kw.value, env)
            if ok and isinstance(val, list):
                for item in val:
                    if isinstance(item, str):
                        findings.append(
                            Finding(
                                rule="bazel.unproved_module",
                                severity=Severity.ERROR,
                                category=Category.SOUNDNESS_ESCAPE,
                                path=display_path,
                                line=kw_line,
                                col=kw_col,
                                subject=f"{name}:{item}",
                                message=(
                                    f"Target `{name}` excludes module `{item}` via `{attr_name}`."
                                ),
                                snippet=_line_snippet(lines, kw_line),
                            )
                        )
            elif not ok:
                findings.append(
                    Finding(
                        rule="bazel.dynamic_proof_arg",
                        severity=Severity.ERROR,
                        category=Category.SOUNDNESS_ESCAPE,
                        path=display_path,
                        line=kw_line,
                        col=kw_col,
                        subject=f"{name}:{attr_name}",
                        message=(
                            f"Target `{name}` passes a non-constant `{attr_name}` list "
                            "that cannot be statically audited."
                        ),
                        snippet=_line_snippet(lines, kw_line),
                    )
                )

        if "axioms" in keywords:
            kw = keywords["axioms"]
            kw_line = kw.lineno
            kw_col = kw.col_offset + 1
            ok, val = _eval_simple(kw.value, env)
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
                    findings.append(
                        Finding(
                            rule="bazel.logic_axiom" if is_logic else "bazel.foreign_axiom",
                            severity=Severity.ERROR,
                            category=Category.TRUST_BOUNDARY,
                            path=display_path,
                            line=kw_line,
                            col=kw_col,
                            subject=item,
                            message=msg,
                            snippet=_line_snippet(lines, kw_line),
                        )
                    )
            elif not ok:
                findings.append(
                    Finding(
                        rule="bazel.dynamic_proof_arg",
                        severity=Severity.ERROR,
                        category=Category.TRUST_BOUNDARY,
                        path=display_path,
                        line=kw_line,
                        col=kw_col,
                        subject=f"{name}:axioms",
                        message=(
                            f"Target `{name}` passes a non-constant `axioms` list "
                            "that cannot be statically audited."
                        ),
                        snippet=_line_snippet(lines, kw_line),
                    )
                )

        for dep_attr in ("cc_deps", "rust_deps"):
            if dep_attr not in keywords:
                continue
            kw = keywords[dep_attr]
            kw_line = kw.lineno
            kw_col = kw.col_offset + 1
            ok, val = _eval_simple(kw.value, env)
            if ok and val is None:
                continue
            findings.append(
                Finding(
                    rule="bazel.foreign_deps",
                    severity=Severity.ERROR,
                    category=Category.TRUST_BOUNDARY,
                    path=display_path,
                    line=kw_line,
                    col=kw_col,
                    subject=f"{name}:{dep_attr}",
                    message=(
                        f"Target `{name}` declares `{dep_attr}`, linking foreign code "
                        "(even an empty list links libc) so verdicts cover only MIR."
                    ),
                    snippet=_line_snippet(lines, kw_line),
                )
            )

    return BazelScanResult(
        findings=tuple(findings),
        crates=tuple(crates),
        tested_crates=frozenset(tested_crates),
    )
