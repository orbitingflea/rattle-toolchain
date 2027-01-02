from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from rattle_audit.model import Category, Finding, Severity

_PROVED_RULES = frozenset({"rattle_library", "rattle_binary", "rattle_test"})
_LOGIC_RULES = frozenset({"rattle_logic", "checked_logic"})
_ALL_RATTLE_RULES = _PROVED_RULES | _LOGIC_RULES | frozenset({"rattle_join"})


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


def _parse_crate_ref(ref: str) -> TestCrateRef:
    cleaned = ref.strip()
    if cleaned.startswith("//"):
        body = cleaned[2:]
        if ":" in body:
            pkg, name = body.split(":", 1)
            return TestCrateRef(package=pkg, name=name)
        name = body.rsplit("/", 1)[-1]
        return TestCrateRef(package=body, name=name)
    if cleaned.startswith(":"):
        return TestCrateRef(package=None, name=cleaned[1:])
    if ":" in cleaned:
        pkg, name = cleaned.split(":", 1)
        return TestCrateRef(package=pkg or None, name=name)
    return TestCrateRef(package=None, name=cleaned)


def _kw_map(call: ast.Call) -> tuple[dict[str, ast.keyword], bool]:
    mapping: dict[str, ast.keyword] = {}
    has_kwargs = False
    for kw in call.keywords:
        if kw.arg is None:
            has_kwargs = True
        else:
            mapping[kw.arg] = kw
    return (mapping, has_kwargs)


def _target_name(
    call: ast.Call, keywords: dict[str, ast.keyword], env: dict[str, object]
) -> str | None:
    if "name" in keywords:
        ok, val = _eval_simple(keywords["name"].value, env)
        if ok and isinstance(val, str):
            return val
    if call.args:
        ok, val = _eval_simple(call.args[0], env)
        if ok and isinstance(val, str):
            return val
    return None


def _is_falsy_proved(val: object) -> bool:
    return val is False or (type(val) is int and val == 0)


def _is_truthy_or_default_proved(val: object) -> bool:
    return val is True or val is None or (type(val) is int and val == 1)


@dataclass(slots=True)
class _WalkContext:
    display_path: str
    lines: list[str]
    findings: list[Finding]
    crates: list[CrateTarget]
    tested_crates: list[TestCrateRef]


def _inspect_call(
    node: ast.Call,
    ctx: _WalkContext,
    is_bzl: bool,
    env: dict[str, object],
    rule_aliases: dict[str, str],
) -> None:
    raw_rule = _call_name(node.func)
    if raw_rule is None:
        return
    rule = rule_aliases.get(raw_rule, raw_rule)
    if rule not in _ALL_RATTLE_RULES:
        return

    keywords, has_kwargs = _kw_map(node)
    resolved_name = _target_name(node, keywords, env)
    name = resolved_name or "<dynamic>"
    call_line = node.lineno
    call_col = node.col_offset + 1

    if rule == "rattle_join":
        ctx.findings.append(
            Finding(
                rule="bazel.rattle_join",
                severity=Severity.ERROR,
                category=Category.SOUNDNESS_ESCAPE,
                path=ctx.display_path,
                line=call_line,
                col=call_col,
                subject=name,
                message=(
                    f"Target `{name}` uses `rattle_join`, whose output is not covered "
                    "by any Rattle verdict."
                ),
                snippet=_line_snippet(ctx.lines, call_line),
            )
        )
        return

    if has_kwargs:
        ctx.findings.append(
            Finding(
                rule="bazel.dynamic_proof_arg",
                severity=Severity.ERROR,
                category=Category.SOUNDNESS_ESCAPE,
                path=ctx.display_path,
                line=call_line,
                col=call_col,
                subject=f"{name}:**kwargs",
                message=(
                    f"Target `{name}` passes `**kwargs` to `{rule}`, which can hide "
                    "`proved`, `axioms`, or `unproved` arguments from static audit."
                ),
                snippet=_line_snippet(ctx.lines, call_line),
            )
        )

    proved_value = True
    if "proved" in keywords:
        kw = keywords["proved"]
        kw_line = kw.lineno
        kw_col = kw.col_offset + 1
        ok, val = _eval_simple(kw.value, env)
        if ok and _is_falsy_proved(val):
            proved_value = False
            ctx.findings.append(
                Finding(
                    rule="bazel.proved_false",
                    severity=Severity.ERROR,
                    category=Category.SOUNDNESS_ESCAPE,
                    path=ctx.display_path,
                    line=kw_line,
                    col=kw_col,
                    subject=name,
                    message=(
                        f"Target `{name}` sets `proved = False`; Rattle provides no "
                        "memory-safety or contract guarantees without proofs."
                    ),
                    snippet=_line_snippet(ctx.lines, kw_line),
                )
            )
        elif not ok or not _is_truthy_or_default_proved(val):
            ctx.findings.append(
                Finding(
                    rule="bazel.dynamic_proof_arg",
                    severity=Severity.ERROR,
                    category=Category.SOUNDNESS_ESCAPE,
                    path=ctx.display_path,
                    line=kw_line,
                    col=kw_col,
                    subject=f"{name}:proved",
                    message=(
                        f"Target `{name}` sets `proved` to a non-True expression "
                        "that cannot be statically verified as True."
                    ),
                    snippet=_line_snippet(ctx.lines, kw_line),
                )
            )

    if not is_bzl:
        if rule in ("rattle_library", "rattle_binary") and resolved_name is not None:
            ctx.crates.append(
                CrateTarget(
                    name=resolved_name,
                    rule=rule,
                    line=call_line,
                    col=call_col,
                    proved=proved_value,
                )
            )
        elif rule == "rattle_test":
            crate_kw = keywords.get("crate")
            if crate_kw is not None:
                ok, val = _eval_simple(crate_kw.value, env)
                if ok and isinstance(val, str):
                    ctx.tested_crates.append(_parse_crate_ref(val))
            elif len(node.args) >= 2:
                ok, val = _eval_simple(node.args[1], env)
                if ok and isinstance(val, str):
                    ctx.tested_crates.append(_parse_crate_ref(val))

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
                    ctx.findings.append(
                        Finding(
                            rule="bazel.unproved_module",
                            severity=Severity.ERROR,
                            category=Category.SOUNDNESS_ESCAPE,
                            path=ctx.display_path,
                            line=kw_line,
                            col=kw_col,
                            subject=f"{name}:{item}",
                            message=(
                                f"Target `{name}` excludes module `{item}` via `{attr_name}`."
                            ),
                            snippet=_line_snippet(ctx.lines, kw_line),
                        )
                    )
        elif not ok:
            ctx.findings.append(
                Finding(
                    rule="bazel.dynamic_proof_arg",
                    severity=Severity.ERROR,
                    category=Category.SOUNDNESS_ESCAPE,
                    path=ctx.display_path,
                    line=kw_line,
                    col=kw_col,
                    subject=f"{name}:{attr_name}",
                    message=(
                        f"Target `{name}` passes a non-constant `{attr_name}` list "
                        "that cannot be statically audited."
                    ),
                    snippet=_line_snippet(ctx.lines, kw_line),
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
                ctx.findings.append(
                    Finding(
                        rule="bazel.logic_axiom" if is_logic else "bazel.foreign_axiom",
                        severity=Severity.ERROR,
                        category=Category.TRUST_BOUNDARY,
                        path=ctx.display_path,
                        line=kw_line,
                        col=kw_col,
                        subject=item,
                        message=msg,
                        snippet=_line_snippet(ctx.lines, kw_line),
                    )
                )
        elif not ok:
            ctx.findings.append(
                Finding(
                    rule="bazel.dynamic_proof_arg",
                    severity=Severity.ERROR,
                    category=Category.TRUST_BOUNDARY,
                    path=ctx.display_path,
                    line=kw_line,
                    col=kw_col,
                    subject=f"{name}:axioms",
                    message=(
                        f"Target `{name}` passes a non-constant `axioms` list "
                        "that cannot be statically audited."
                    ),
                    snippet=_line_snippet(ctx.lines, kw_line),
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
        ctx.findings.append(
            Finding(
                rule="bazel.foreign_deps",
                severity=Severity.ERROR,
                category=Category.TRUST_BOUNDARY,
                path=ctx.display_path,
                line=kw_line,
                col=kw_col,
                subject=f"{name}:{dep_attr}",
                message=(
                    f"Target `{name}` declares `{dep_attr}`, linking foreign code "
                    "(even an empty list links libc) so verdicts cover only MIR."
                ),
                snippet=_line_snippet(ctx.lines, kw_line),
            )
        )


def _walk_expr_calls(
    expr: ast.AST,
    ctx: _WalkContext,
    is_bzl: bool,
    env: dict[str, object],
    rule_aliases: dict[str, str],
) -> None:
    for node in ast.walk(expr):
        if isinstance(node, ast.Call):
            _inspect_call(node, ctx, is_bzl, env, rule_aliases)


def _walk_stmts(
    stmts: list[ast.stmt],
    ctx: _WalkContext,
    is_bzl: bool,
    env: dict[str, object],
    rule_aliases: dict[str, str],
) -> None:
    for stmt in stmts:
        if isinstance(stmt, ast.Assign):
            _walk_expr_calls(stmt.value, ctx, is_bzl, env, rule_aliases)
            if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                var_name = stmt.targets[0].id
                if isinstance(stmt.value, ast.Name):
                    canonical = rule_aliases.get(stmt.value.id, stmt.value.id)
                    if canonical in _ALL_RATTLE_RULES:
                        rule_aliases[var_name] = canonical
                        env.pop(var_name, None)
                        continue
                ok, val = _eval_simple(stmt.value, env)
                rule_aliases.pop(var_name, None)
                if ok:
                    env[var_name] = val
                else:
                    env.pop(var_name, None)
            else:
                for target in stmt.targets:
                    for name_node in ast.walk(target):
                        if isinstance(name_node, ast.Name):
                            env.pop(name_node.id, None)
                            rule_aliases.pop(name_node.id, None)
            continue

        if isinstance(stmt, ast.AugAssign):
            _walk_expr_calls(stmt.value, ctx, is_bzl, env, rule_aliases)
            if isinstance(stmt.target, ast.Name):
                var_name = stmt.target.id
                if isinstance(stmt.op, ast.Add) and var_name in env:
                    ok, rhs = _eval_simple(stmt.value, env)
                    cur = env[var_name]
                    if ok and isinstance(cur, list) and isinstance(rhs, list):
                        env[var_name] = [*cur, *rhs]
                    elif ok and isinstance(cur, str) and isinstance(rhs, str):
                        env[var_name] = cur + rhs
                    else:
                        env.pop(var_name, None)
                else:
                    env.pop(var_name, None)
            continue

        if (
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
            continue

        if isinstance(stmt, ast.FunctionDef):
            local_env = dict(env)
            for arg in stmt.args.args:
                local_env.pop(arg.arg, None)
            _walk_stmts(stmt.body, ctx, True, local_env, dict(rule_aliases))
            continue

        if isinstance(stmt, ast.If):
            _walk_expr_calls(stmt.test, ctx, is_bzl, env, rule_aliases)
            then_env = dict(env)
            else_env = dict(env)
            _walk_stmts(stmt.body, ctx, is_bzl, then_env, dict(rule_aliases))
            _walk_stmts(stmt.orelse, ctx, is_bzl, else_env, dict(rule_aliases))
            for key in list(env):
                if then_env.get(key) != else_env.get(key):
                    env.pop(key, None)
            continue

        if isinstance(stmt, ast.For):
            _walk_expr_calls(stmt.iter, ctx, is_bzl, env, rule_aliases)
            loop_env = dict(env)
            for name_node in ast.walk(stmt.target):
                if isinstance(name_node, ast.Name):
                    loop_env.pop(name_node.id, None)
            _walk_stmts(stmt.body, ctx, is_bzl, loop_env, dict(rule_aliases))
            for key in list(env):
                if loop_env.get(key) != env.get(key):
                    env.pop(key, None)
            continue

        _walk_expr_calls(stmt, ctx, is_bzl, env, rule_aliases)


def scan_bazel_file(path: Path, display_path: str) -> BazelScanResult:
    """Parse a Starlark BUILD or .bzl file and extract Rattle soundness escapes and targets."""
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
                    message=f"Could not parse Starlark file: {exc.msg}",
                    snippet=_line_snippet(lines, line),
                ),
            ),
            crates=(),
            tested_crates=(),
        )

    ctx = _WalkContext(
        display_path=display_path, lines=lines, findings=[], crates=[], tested_crates=[]
    )
    _walk_stmts(tree.body, ctx, path.name.endswith(".bzl"), {}, {})

    return BazelScanResult(
        findings=tuple(ctx.findings),
        crates=tuple(ctx.crates),
        tested_crates=tuple(ctx.tested_crates),
    )
