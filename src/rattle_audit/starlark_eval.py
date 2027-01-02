from __future__ import annotations

import ast
from collections.abc import Mapping
from fnmatch import fnmatchcase
from pathlib import Path

PROVED_RULES = frozenset({"rattle_library", "rattle_binary", "rattle_test"})
LOGIC_RULES = frozenset({"rattle_logic", "checked_logic"})
ALL_RATTLE_RULES = PROVED_RULES | LOGIC_RULES | frozenset({"rattle_join"})
PROOF_KEYWORDS = frozenset({"proved", "unproved", "unproved_tests", "axioms"})

_SAFE_READ_CALLS = frozenset({"len", "list", "sorted", "tuple"})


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


def _bound_names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _all_arg_names(args: ast.arguments) -> list[str]:
    names = [a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)]
    if args.vararg is not None:
        names.append(args.vararg.arg)
    if args.kwarg is not None:
        names.append(args.kwarg.arg)
    return names


def eval_simple(node: ast.expr, consts: Mapping[str, object]) -> tuple[bool, object]:
    """Evaluate a pure Starlark constant, immutable binding, list/tuple, or + concatenation."""
    if isinstance(node, ast.Constant):
        return (True, node.value)
    if isinstance(node, ast.Name):
        return (True, consts[node.id]) if node.id in consts else (False, None)
    if isinstance(node, (ast.List, ast.Tuple)):
        items: list[object] = []
        for elt in node.elts:
            ok, val = eval_simple(elt, consts)
            if not ok:
                return (False, None)
            items.append(val)
        return (True, items)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ok_l, left = eval_simple(node.left, consts)
        ok_r, right = eval_simple(node.right, consts)
        if ok_l and ok_r:
            if isinstance(left, list) and isinstance(right, list):
                return (True, [*left, *right])
            if isinstance(left, str) and isinstance(right, str):
                return (True, left + right)
    return (False, None)


def collect_immutable_consts(
    tree: ast.Module, rule_taint: Mapping[str, frozenset[str]]
) -> dict[str, object]:
    """Collect module-level bindings provably never mutated, reassigned, shadowed, or aliased."""
    top_assigns: dict[str, ast.expr] = {}
    assign_counts: dict[str, int] = {}
    disqualified: set[str] = set()

    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            name = stmt.targets[0].id
            assign_counts[name] = assign_counts.get(name, 0) + 1
            top_assigns[name] = stmt.value

    top_assign_nodes = {
        stmt
        for stmt in tree.body
        if isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
    }

    for name, count in assign_counts.items():
        if count > 1:
            disqualified.add(name)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if node not in top_assign_nodes:
                for target in node.targets:
                    disqualified.update(_bound_names(target))
        elif isinstance(node, (ast.AugAssign, ast.For)):
            disqualified.update(_bound_names(node.target))
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                disqualified.update(_bound_names(target))
        elif isinstance(node, ast.comprehension):
            disqualified.update(_bound_names(node.target))
        elif isinstance(node, ast.FunctionDef):
            disqualified.add(node.name)
            disqualified.update(_all_arg_names(node.args))
        elif isinstance(node, ast.Lambda):
            disqualified.update(_all_arg_names(node.args))

    list_unsafe: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            list_unsafe.add(node.value.id)
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for elt in node.elts:
                if isinstance(elt, ast.Name):
                    list_unsafe.add(elt.id)
        elif isinstance(node, ast.Dict):
            for val in node.values:
                if isinstance(val, ast.Name):
                    list_unsafe.add(val.id)
        elif isinstance(node, (ast.Assign, ast.Return)):
            if isinstance(node.value, ast.Name):
                list_unsafe.add(node.value.id)
        elif isinstance(node, ast.IfExp):
            for branch in (node.body, node.orelse):
                if isinstance(branch, ast.Name):
                    list_unsafe.add(branch.id)
        elif isinstance(node, ast.Call):
            callee = call_name(node.func)
            is_safe_call = (
                callee in _SAFE_READ_CALLS
                or callee in ALL_RATTLE_RULES
                or bool(eval_expr_rules(node.func, rule_taint))
            )
            if not is_safe_call:
                for arg in (*node.args, *(kw.value for kw in node.keywords)):
                    if isinstance(arg, ast.Name):
                        list_unsafe.add(arg.id)

    consts: dict[str, object] = {}
    for stmt in tree.body:
        if stmt not in top_assign_nodes:
            continue
        assert isinstance(stmt, ast.Assign)
        target = stmt.targets[0]
        assert isinstance(target, ast.Name)
        name = target.id
        if name in disqualified:
            continue
        ok, val = eval_simple(stmt.value, consts)
        if not ok:
            continue
        if isinstance(val, list) and name in list_unsafe:
            continue
        consts[name] = val
    return consts


def eval_expr_rules(node: ast.expr, rule_taint: Mapping[str, frozenset[str]]) -> frozenset[str]:
    """Resolve the set of Rattle rules an expression may evaluate to."""
    if isinstance(node, ast.Name):
        if node.id in rule_taint:
            return rule_taint[node.id]
        return frozenset({node.id}) if node.id in ALL_RATTLE_RULES else frozenset()
    if isinstance(node, ast.Attribute):
        return frozenset({node.attr}) if node.attr in ALL_RATTLE_RULES else frozenset()
    if isinstance(node, ast.IfExp):
        return eval_expr_rules(node.body, rule_taint) | eval_expr_rules(node.orelse, rule_taint)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        acc: set[str] = set()
        for elt in node.elts:
            acc.update(eval_expr_rules(elt, rule_taint))
        return frozenset(acc)
    if isinstance(node, ast.Dict):
        acc_d: set[str] = set()
        for val in node.values:
            acc_d.update(eval_expr_rules(val, rule_taint))
        return frozenset(acc_d)
    if isinstance(node, ast.Subscript):
        return eval_expr_rules(node.value, rule_taint)
    return frozenset()


def parse_load_stmt(stmt: ast.stmt) -> tuple[str, dict[str, str]] | None:
    """Extract (module_label, {local_alias: exported_symbol}) from a Starlark load() statement."""
    if not (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Call)
        and call_name(stmt.value.func) == "load"
    ):
        return None
    call = stmt.value
    if not call.args or not isinstance(call.args[0], ast.Constant):
        return None
    label = call.args[0].value
    if not isinstance(label, str):
        return None
    imports: dict[str, str] = {}
    for arg in call.args[1:]:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            imports[arg.value] = arg.value
    for kw in call.keywords:
        if (
            kw.arg is not None
            and isinstance(kw.value, ast.Constant)
            and isinstance(kw.value.value, str)
        ):
            imports[kw.arg] = kw.value.value
    return (label, imports)


def collect_rule_taint(
    tree: ast.Module,
    extra_rule_aliases: Mapping[str, frozenset[str]] | None = None,
) -> tuple[dict[str, frozenset[str]], frozenset[str]]:
    """Propagate Rattle rule references across loads, variables, defaults, loops, and helpers."""
    taint: dict[str, set[str]] = {k: set(v) for k, v in (extra_rule_aliases or {}).items() if v}
    local_defs: dict[str, list[str]] = {}
    fn_nodes: list[ast.FunctionDef] = []

    for stmt in tree.body:
        parsed_load = parse_load_stmt(stmt)
        if parsed_load is not None:
            _, imports = parsed_load
            for local_name, exported in imports.items():
                if exported in ALL_RATTLE_RULES:
                    taint.setdefault(local_name, set()).add(exported)
        elif isinstance(stmt, ast.FunctionDef):
            local_defs[stmt.name] = [a.arg for a in (*stmt.args.posonlyargs, *stmt.args.args)]
            fn_nodes.append(stmt)

    def _add(name: str, rules: frozenset[str]) -> bool:
        if not rules:
            return False
        cur = taint.setdefault(name, set())
        if rules.issubset(cur):
            return False
        cur.update(rules)
        return True

    changed = True
    while changed:
        changed = False
        frozen = {k: frozenset(v) for k, v in taint.items()}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                rules = eval_expr_rules(node.value, frozen)
                if rules:
                    for target in node.targets:
                        for name in _bound_names(target):
                            changed |= _add(name, rules)
            elif isinstance(node, (ast.For, ast.comprehension)):
                rules = eval_expr_rules(node.iter, frozen)
                if rules:
                    for name in _bound_names(node.target):
                        changed |= _add(name, rules)
            elif isinstance(node, ast.FunctionDef):
                pos_args = [*node.args.posonlyargs, *node.args.args]
                offset = len(pos_args) - len(node.args.defaults)
                for idx, default in enumerate(node.args.defaults):
                    changed |= _add(pos_args[offset + idx].arg, eval_expr_rules(default, frozen))
                for kw_arg, default in zip(
                    node.args.kwonlyargs, node.args.kw_defaults, strict=True
                ):
                    if default is not None:
                        changed |= _add(kw_arg.arg, eval_expr_rules(default, frozen))
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                pos_params = local_defs.get(node.func.id)
                if pos_params is None:
                    continue
                for idx, arg in enumerate(node.args):
                    if idx < len(pos_params):
                        changed |= _add(pos_params[idx], eval_expr_rules(arg, frozen))
                for kw in node.keywords:
                    if kw.arg is not None:
                        changed |= _add(kw.arg, eval_expr_rules(kw.value, frozen))

    final_taint = {k: frozenset(v) for k, v in taint.items()}
    rattle_macros: set[str] = set()
    macro_changed = True
    while macro_changed:
        macro_changed = False
        for fn in fn_nodes:
            if fn.name in rattle_macros:
                continue
            for node in ast.walk(fn):
                if not isinstance(node, ast.Call):
                    continue
                if eval_expr_rules(node.func, final_taint) or (
                    isinstance(node.func, ast.Name) and node.func.id in rattle_macros
                ):
                    rattle_macros.add(fn.name)
                    macro_changed = True
                    break

    return (final_taint, frozenset(rattle_macros))


def _eval_str_list(node: ast.expr, consts: Mapping[str, object]) -> list[str] | None:
    ok, val = eval_simple(node, consts)
    if ok and isinstance(val, list) and all(isinstance(x, str) for x in val):
        return [str(x) for x in val]
    return None


def eval_srcs_expr(
    node: ast.expr,
    consts: Mapping[str, object],
    pkg_dir: Path,
    filegroups: Mapping[str, tuple[bool, frozenset[Path]]],
) -> tuple[bool, set[Path]]:
    """Resolve a static Starlark srcs expression (file list, labels, filegroups, or glob)."""
    direct = _eval_str_list(node, consts)
    if direct is not None:
        resolved: set[Path] = set()
        for item in direct:
            if item.startswith(":"):
                local = item[1:]
                if local in filegroups:
                    fg_ok, fg_files = filegroups[local]
                    if not fg_ok:
                        return (False, set())
                    resolved.update(fg_files)
                elif (pkg_dir / local).is_file():
                    resolved.add((pkg_dir / local).resolve())
                else:
                    return (False, set())
            elif item.startswith("//") or item.startswith("@"):
                return (False, set())
            else:
                resolved.add((pkg_dir / item).resolve())
        return (True, resolved)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ok_l, left = eval_srcs_expr(node.left, consts, pkg_dir, filegroups)
        ok_r, right = eval_srcs_expr(node.right, consts, pkg_dir, filegroups)
        return (True, left | right) if (ok_l and ok_r) else (False, set())

    if isinstance(node, ast.Call) and call_name(node.func) == "glob":
        kw, has_kw = kw_map(node)
        if has_kw:
            return (False, set())
        inc_node = node.args[0] if node.args else (kw["include"].value if "include" in kw else None)
        inc_patterns = _eval_str_list(inc_node, consts) if inc_node is not None else None
        if inc_patterns is None:
            return (False, set())
        exc_node = (
            node.args[1]
            if len(node.args) >= 2
            else (kw["exclude"].value if "exclude" in kw else None)
        )
        exc_patterns = _eval_str_list(exc_node, consts) if exc_node is not None else []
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
