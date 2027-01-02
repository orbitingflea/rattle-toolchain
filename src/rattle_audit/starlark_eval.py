from __future__ import annotations

import ast
from collections.abc import Callable
from fnmatch import fnmatchcase
from pathlib import Path

PROVED_RULES = frozenset({"rattle_library", "rattle_binary", "rattle_test"})
LOGIC_RULES = frozenset({"rattle_logic", "checked_logic"})
ALL_RATTLE_RULES = PROVED_RULES | LOGIC_RULES | frozenset({"rattle_join"})
PROOF_KEYWORDS = frozenset({"proved", "unproved", "unproved_tests", "axioms"})

_LIST_MUTATING_METHODS = frozenset(
    {"append", "clear", "extend", "insert", "pop", "remove", "reverse", "sort"}
)
_PURE_CALLS = frozenset(
    {
        "all",
        "any",
        "bool",
        "dict",
        "dir",
        "enumerate",
        "exports_files",
        "fail",
        "glob",
        "int",
        "len",
        "list",
        "max",
        "min",
        "print",
        "range",
        "repr",
        "reversed",
        "select",
        "set",
        "sorted",
        "str",
        "tuple",
        "zip",
    }
)

CallCallback = Callable[
    [ast.Call, bool, dict[str, object], dict[str, frozenset[str]]],
    None,
]


def call_name(node: ast.expr) -> str | None:
    """Return the bare identifier or attribute name of a call target."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def kw_map(call: ast.Call) -> tuple[dict[str, ast.keyword], bool]:
    """Return keyword arguments mapped by name and whether **kwargs is present."""
    mapping: dict[str, ast.keyword] = {}
    has_kwargs = False
    for kw in call.keywords:
        if kw.arg is None:
            has_kwargs = True
        else:
            mapping[kw.arg] = kw
    return (mapping, has_kwargs)


def eval_simple(node: ast.expr, env: dict[str, object]) -> tuple[bool, object]:
    """Evaluate a pure Starlark constant, variable reference, list/tuple, or + concatenation."""
    if isinstance(node, ast.Constant):
        return (True, node.value)
    if isinstance(node, ast.Name):
        return (True, env[node.id]) if node.id in env else (False, None)
    if isinstance(node, (ast.List, ast.Tuple)):
        items: list[object] = []
        for elt in node.elts:
            ok, val = eval_simple(elt, env)
            if not ok:
                return (False, None)
            items.append(val)
        return (True, items)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ok_l, left = eval_simple(node.left, env)
        ok_r, right = eval_simple(node.right, env)
        if ok_l and ok_r:
            if isinstance(left, list) and isinstance(right, list):
                return (True, [*left, *right])
            if isinstance(left, str) and isinstance(right, str):
                return (True, left + right)
    return (False, None)


def eval_rule_set(node: ast.expr, rule_aliases: dict[str, frozenset[str]]) -> frozenset[str]:
    """Resolve the set of Rattle rules an expression may evaluate to."""
    if isinstance(node, ast.Name):
        if node.id in rule_aliases:
            return rule_aliases[node.id]
        return frozenset({node.id}) if node.id in ALL_RATTLE_RULES else frozenset()
    if isinstance(node, ast.Attribute):
        return frozenset({node.attr}) if node.attr in ALL_RATTLE_RULES else frozenset()
    if isinstance(node, ast.IfExp):
        return eval_rule_set(node.body, rule_aliases) | eval_rule_set(node.orelse, rule_aliases)
    return frozenset()


def _eval_str_list(node: ast.expr, env: dict[str, object]) -> list[str] | None:
    ok, val = eval_simple(node, env)
    if ok and isinstance(val, list) and all(isinstance(x, str) for x in val):
        return [str(x) for x in val]
    return None


def eval_srcs_expr(node: ast.expr, env: dict[str, object], pkg_dir: Path) -> tuple[bool, set[Path]]:
    """Resolve a static Starlark srcs expression (file list, glob, or concatenation)."""
    direct = _eval_str_list(node, env)
    if direct is not None:
        return (True, {(pkg_dir / item).resolve() for item in direct})
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ok_l, left = eval_srcs_expr(node.left, env, pkg_dir)
        ok_r, right = eval_srcs_expr(node.right, env, pkg_dir)
        return (True, left | right) if (ok_l and ok_r) else (False, set())
    if isinstance(node, ast.Call) and call_name(node.func) == "glob":
        kw, has_kw = kw_map(node)
        if has_kw:
            return (False, set())
        inc_node = node.args[0] if node.args else (kw["include"].value if "include" in kw else None)
        inc_patterns = _eval_str_list(inc_node, env) if inc_node is not None else None
        if inc_patterns is None:
            return (False, set())
        exc_node = (
            node.args[1]
            if len(node.args) >= 2
            else (kw["exclude"].value if "exclude" in kw else None)
        )
        exc_patterns = _eval_str_list(exc_node, env) if exc_node is not None else []
        if exc_patterns is None:
            return (False, set())
        matched: set[Path] = set()
        for pat in inc_patterns:
            for candidate in pkg_dir.glob(pat):
                if not candidate.is_file():
                    continue
                rel_posix = candidate.relative_to(pkg_dir).as_posix()
                if not any(fnmatchcase(rel_posix, exc) for exc in exc_patterns):
                    matched.add(candidate.resolve())
        return (True, matched)
    return (False, set())


def _bound_names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _all_arg_names(args: ast.arguments) -> list[str]:
    names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def _clone_val(val: object, memo: dict[int, list[object]]) -> object:
    if isinstance(val, list):
        obj_id = id(val)
        if obj_id not in memo:
            memo[obj_id] = [_clone_val(item, memo) for item in val]
        return memo[obj_id]
    return val


def _clone_env(env: dict[str, object]) -> dict[str, object]:
    memo: dict[int, list[object]] = {}
    return {k: _clone_val(v, memo) for k, v in env.items()}


def _invalidate_object(env: dict[str, object], target_obj: object) -> None:
    for key in [k for k, v in env.items() if v is target_obj]:
        env.pop(key, None)


def _invalidate_name(env: dict[str, object], name: str) -> None:
    if name not in env:
        return
    cur = env[name]
    if isinstance(cur, list):
        _invalidate_object(env, cur)
    else:
        env.pop(name, None)


def _apply_call_side_effects(
    node: ast.Call,
    env: dict[str, object],
    rule_aliases: dict[str, frozenset[str]],
) -> None:
    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
        var_name = node.func.value.id
        method = node.func.attr
        cur = env.get(var_name)
        if isinstance(cur, list):
            if method == "append" and len(node.args) == 1 and not node.keywords:
                ok, val = eval_simple(node.args[0], env)
                cur.append(val) if ok else _invalidate_object(env, cur)
            elif method == "extend" and len(node.args) == 1 and not node.keywords:
                ok, val = eval_simple(node.args[0], env)
                cur.extend(val) if (ok and isinstance(val, list)) else _invalidate_object(env, cur)
            elif method in _LIST_MUTATING_METHODS:
                _invalidate_object(env, cur)
        return

    if call_name(node.func) in _PURE_CALLS or eval_rule_set(node.func, rule_aliases):
        return
    for arg in (*node.args, *(kw.value for kw in node.keywords)):
        if isinstance(arg, ast.Name) and isinstance(env.get(arg.id), list):
            _invalidate_object(env, env[arg.id])


def _collect_written_names(
    stmts: list[ast.stmt], rule_aliases: dict[str, frozenset[str]]
) -> set[str]:
    written: set[str] = set()
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.Lambda)):
            continue
        if isinstance(node, (ast.Assign, ast.Delete)):
            for target in node.targets:
                written.update(_bound_names(target))
        elif isinstance(node, (ast.AugAssign, ast.For)):
            written.update(_bound_names(node.target))
        elif isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.attr in _LIST_MUTATING_METHODS
            ):
                written.add(node.func.value.id)
            elif (
                call_name(node.func) not in _PURE_CALLS
                and call_name(node.func) not in ALL_RATTLE_RULES
                and not eval_rule_set(node.func, rule_aliases)
            ):
                for arg in (*node.args, *(kw.value for kw in node.keywords)):
                    if isinstance(arg, ast.Name):
                        written.add(arg.id)
        stack.extend(ast.iter_child_nodes(node))
    return written


def _record_load_aliases(call: ast.Call, rule_aliases: dict[str, frozenset[str]]) -> None:
    for kw in call.keywords:
        if (
            kw.arg is not None
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
            and kw.value.value in ALL_RATTLE_RULES
        ):
            rule_aliases[kw.arg] = frozenset({kw.value.value})


def _collect_fn_rule_params(tree: ast.Module) -> dict[str, dict[str, frozenset[str]]]:
    aliases: dict[str, frozenset[str]] = {}
    local_defs: dict[str, list[str]] = {}
    fn_bodies: dict[str, list[ast.stmt]] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and call_name(stmt.value.func) == "load"
        ):
            _record_load_aliases(stmt.value, aliases)
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            if isinstance(stmt.targets[0], ast.Name):
                rset = eval_rule_set(stmt.value, aliases)
                if rset:
                    aliases[stmt.targets[0].id] = rset
        elif isinstance(stmt, ast.FunctionDef):
            local_defs[stmt.name] = [a.arg for a in (*stmt.args.posonlyargs, *stmt.args.args)]
            fn_bodies[stmt.name] = stmt.body

    bindings: dict[str, dict[str, frozenset[str]]] = {}
    if not local_defs:
        return bindings

    def _scan_calls(nodes: list[ast.stmt], scope: dict[str, frozenset[str]]) -> bool:
        changed = False
        for stmt in nodes:
            for node in ast.walk(stmt):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                    continue
                fn_name = node.func.id
                pos_params = local_defs.get(fn_name)
                if pos_params is None:
                    continue
                pairs: list[tuple[str, ast.expr]] = [
                    (pos_params[i], arg) for i, arg in enumerate(node.args) if i < len(pos_params)
                ]
                pairs.extend((kw.arg, kw.value) for kw in node.keywords if kw.arg is not None)
                for param, expr in pairs:
                    rset = eval_rule_set(expr, scope)
                    if not rset:
                        continue
                    fn_map = bindings.setdefault(fn_name, {})
                    prev = fn_map.get(param, frozenset())
                    if not rset.issubset(prev):
                        fn_map[param] = prev | rset
                        changed = True
        return changed

    changed = True
    while changed:
        changed = _scan_calls(tree.body, aliases)
        for fn_name, body in fn_bodies.items():
            if _scan_calls(body, {**aliases, **bindings.get(fn_name, {})}):
                changed = True
    return bindings


def _walk_expr(
    node: ast.AST,
    is_bzl: bool,
    env: dict[str, object],
    rule_aliases: dict[str, frozenset[str]],
    on_call: CallCallback,
) -> None:
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        comp_env = _clone_env(env)
        comp_aliases = dict(rule_aliases)
        for gen in node.generators:
            _walk_expr(gen.iter, is_bzl, comp_env, comp_aliases, on_call)
            for name in _bound_names(gen.target):
                comp_env.pop(name, None)
                comp_aliases.pop(name, None)
            for cond in gen.ifs:
                _walk_expr(cond, is_bzl, comp_env, comp_aliases, on_call)
        body_nodes = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        for sub in body_nodes:
            _walk_expr(sub, is_bzl, comp_env, comp_aliases, on_call)
        return

    if isinstance(node, ast.Lambda):
        lam_env = _clone_env(env)
        lam_aliases = dict(rule_aliases)
        for arg_name in _all_arg_names(node.args):
            lam_env.pop(arg_name, None)
            lam_aliases.pop(arg_name, None)
        _walk_expr(node.body, is_bzl, lam_env, lam_aliases, on_call)
        return

    if isinstance(node, ast.Call):
        _walk_expr(node.func, is_bzl, env, rule_aliases, on_call)
        for arg in (*node.args, *(kw.value for kw in node.keywords)):
            _walk_expr(arg, is_bzl, env, rule_aliases, on_call)
        _apply_call_side_effects(node, env, rule_aliases)
        on_call(node, is_bzl, env, rule_aliases)
        return

    for child in ast.iter_child_nodes(node):
        _walk_expr(child, is_bzl, env, rule_aliases, on_call)


def _walk_stmts(
    stmts: list[ast.stmt],
    is_bzl: bool,
    env: dict[str, object],
    rule_aliases: dict[str, frozenset[str]],
    fn_rule_params: dict[str, dict[str, frozenset[str]]],
    on_call: CallCallback,
) -> None:
    for stmt in stmts:
        if isinstance(stmt, ast.Assign):
            _walk_expr(stmt.value, is_bzl, env, rule_aliases, on_call)
            if len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                var_name = stmt.targets[0].id
                rset = eval_rule_set(stmt.value, rule_aliases)
                if rset:
                    rule_aliases[var_name] = rset
                    env.pop(var_name, None)
                    continue
                rule_aliases.pop(var_name, None)
                if isinstance(stmt.value, ast.Name) and stmt.value.id in env:
                    env[var_name] = env[stmt.value.id]
                    continue
                ok, val = eval_simple(stmt.value, env)
                if ok:
                    env[var_name] = val
                else:
                    env.pop(var_name, None)
            else:
                for target in stmt.targets:
                    for name in _bound_names(target):
                        _invalidate_name(env, name)
                        rule_aliases.pop(name, None)
            continue

        if isinstance(stmt, ast.AugAssign):
            _walk_expr(stmt.value, is_bzl, env, rule_aliases, on_call)
            if isinstance(stmt.target, ast.Name):
                var_name = stmt.target.id
                if isinstance(stmt.op, ast.Add) and var_name in env:
                    ok, rhs = eval_simple(stmt.value, env)
                    cur = env[var_name]
                    if isinstance(cur, list):
                        cur.extend(rhs) if (ok and isinstance(rhs, list)) else _invalidate_object(
                            env, cur
                        )
                    elif isinstance(cur, str) and ok and isinstance(rhs, str):
                        env[var_name] = cur + rhs
                    else:
                        env.pop(var_name, None)
                else:
                    _invalidate_name(env, var_name)
            else:
                for name in _bound_names(stmt.target):
                    _invalidate_name(env, name)
            continue

        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                for name in _bound_names(target):
                    _invalidate_name(env, name)
                    rule_aliases.pop(name, None)
            continue

        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and call_name(stmt.value.func) == "load"
        ):
            _record_load_aliases(stmt.value, rule_aliases)
            continue

        if isinstance(stmt, ast.FunctionDef):
            for default in (
                *stmt.args.defaults,
                *(d for d in stmt.args.kw_defaults if d is not None),
            ):
                _walk_expr(default, is_bzl, env, rule_aliases, on_call)
            local_env = _clone_env(env)
            local_aliases = dict(rule_aliases)
            param_rules = fn_rule_params.get(stmt.name, {})
            for arg_name in _all_arg_names(stmt.args):
                local_env.pop(arg_name, None)
                if arg_name in param_rules:
                    local_aliases[arg_name] = param_rules[arg_name]
                else:
                    local_aliases.pop(arg_name, None)
            _walk_stmts(stmt.body, True, local_env, local_aliases, fn_rule_params, on_call)
            continue

        if isinstance(stmt, ast.If):
            _walk_expr(stmt.test, is_bzl, env, rule_aliases, on_call)
            then_env, else_env = _clone_env(env), _clone_env(env)
            then_aliases, else_aliases = dict(rule_aliases), dict(rule_aliases)
            _walk_stmts(stmt.body, is_bzl, then_env, then_aliases, fn_rule_params, on_call)
            _walk_stmts(stmt.orelse, is_bzl, else_env, else_aliases, fn_rule_params, on_call)
            memo: dict[int, list[object]] = {}
            merged_env = {
                k: _clone_val(then_env[k], memo)
                for k in set(then_env) & set(else_env)
                if then_env[k] == else_env[k]
            }
            env.clear()
            env.update(merged_env)
            merged_aliases = {
                k: then_aliases.get(k, frozenset()) | else_aliases.get(k, frozenset())
                for k in set(then_aliases) | set(else_aliases)
            }
            rule_aliases.clear()
            rule_aliases.update({k: v for k, v in merged_aliases.items() if v})
            continue

        if isinstance(stmt, ast.For):
            _walk_expr(stmt.iter, is_bzl, env, rule_aliases, on_call)
            target_names = _bound_names(stmt.target)
            for name in target_names | _collect_written_names(stmt.body, rule_aliases):
                _invalidate_name(env, name)
            loop_env = _clone_env(env)
            loop_aliases = {k: v for k, v in rule_aliases.items() if k not in target_names}
            _walk_stmts(stmt.body, is_bzl, loop_env, loop_aliases, fn_rule_params, on_call)
            for key, rset in loop_aliases.items():
                if key not in target_names and rset:
                    rule_aliases[key] = rule_aliases.get(key, frozenset()) | rset
            continue

        _walk_expr(stmt, is_bzl, env, rule_aliases, on_call)


def walk_starlark_module(tree: ast.Module, is_bzl: bool, on_call: CallCallback) -> None:
    """Evaluate a Starlark AST in statement order, invoking on_call for each call expression."""
    fn_rule_params = _collect_fn_rule_params(tree)
    _walk_stmts(tree.body, is_bzl, {}, {}, fn_rule_params, on_call)
