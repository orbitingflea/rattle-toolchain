from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

_RATTLE_RULES = frozenset(
    {
        "rattle_library",
        "rattle_binary",
        "rattle_test",
        "rattle_logic",
        "checked_logic",
        "rattle_join",
    }
)
_VERDICT_FOREIGN_RE = re.compile(r"^axiom\s+([^,\s]+),\s*of the symbol\s+`([^`]+)`$")
_VERDICT_LOGIC_RE = re.compile(r"^axiom\s+([^,\s]+)(?:,\s*in\s+.+)?$")
_VERDICT_HEADER_RE = re.compile(
    r"^(?:foreign|logic)\s+axioms\s*:?$|^no\s+axioms\.?$|^\(none\)$", re.I
)
_RT_COMMENT_RE = re.compile(
    r"//[^\n]*"
    r"|/\*"
    r'|r(#*)"[\s\S]*?"\1'
    r'|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])'"
)
_RT_EXTERN_RE = re.compile(
    r'r(#*)"[\s\S]*?"\1'
    r'|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])'"
    r'|\bextern\s*(?:"([^"]*)"\s*)?\{'
)
_ANTT_AXIOM_RE = re.compile(r"^\s*axiom\s+(?:pub\s+)?([^\s:({[]+)")
_ANTT_PRIM_REF_RE = re.compile(r"\bPrim\.Axiom\.([^\s:({[\])},;\"`]+)")
_ANTT_PRIM_FROM_RE = re.compile(
    r"^\s*(?:pub\s+)?from\s+Prim\.Axiom(?:\s+(use)(?:\s+(.*))?)?\s*$"
)
_ANTT_PRIM_USE_RE = re.compile(
    r"^\s*(?:pub\s+)?use\s+Prim\.Axiom(?:\.(.*)|\s+as\s+\S+)?\s*$"
)
_ANTT_USE_CONT_RE = re.compile(r"^use(?:\s+(.*))?$")
_ANTT_AS_CONT_RE = re.compile(r"^as(?:\s|$)")
_ANTT_AS_END_RE = re.compile(r"(?:^|\s)as$")
_ANTT_AS_SPLIT_RE = re.compile(r"\s+as\s+")
_PRIM_STATEMENTS = frozenset({"Lem", "Ac", "PropResizing"})


@dataclass(frozen=True, slots=True)
class Finding:
    """One soundness escape or trust-boundary diagnostic."""

    rule: str
    severity: str
    path: str
    line: int
    subject: str
    message: str
    allowed_by: str | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "subject": self.subject,
            "message": self.message,
        }
        if self.allowed_by is not None:
            data["allowed_by"] = self.allowed_by
        return data


def _err(rule: str, path: str, line: int, subject: str, msg: str) -> Finding:
    return Finding(rule, "error", path, line, subject, msg)


def scan_verdict_axioms(path: Path, display: str) -> list[Finding]:
    """Parse a compiler-generated `.verdict.axioms` file."""
    findings: list[Finding] = []
    saw_entry = False
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _VERDICT_HEADER_RE.match(line):
            saw_entry = False
            continue
        if raw_line[0].isspace() and saw_entry:
            continue
        if m := _VERDICT_FOREIGN_RE.match(line):
            saw_entry = True
            item, sym = m.group(1), m.group(2)
            msg = f"Foreign axiom `{item}` (`{sym}`)."
            findings.append(_err("verdict.foreign_axiom", display, lineno, item, msg))
        elif m := _VERDICT_LOGIC_RE.match(line):
            saw_entry = True
            item = m.group(1)
            findings.append(
                _err(
                    "verdict.logic_axiom",
                    display,
                    lineno,
                    item,
                    f"Logic axiom `{item}`.",
                )
            )
        else:
            findings.append(
                _err(
                    "verdict.parse_error",
                    display,
                    lineno,
                    display,
                    "Unrecognized verdict line.",
                )
            )
    return findings


def _lit(node: ast.expr) -> tuple[bool, object]:
    try:
        return (True, ast.literal_eval(node))
    except (ValueError, TypeError):
        return (False, None)


def scan_bazel(path: Path, display: str) -> list[Finding]:
    """Audit direct Rattle rule calls in a Bazel BUILD file using literal AST checks."""
    try:
        tree = ast.parse(
            path.read_text(encoding="utf-8", errors="replace"), filename=display
        )
    except SyntaxError as exc:
        msg = f"Could not parse BUILD file: {exc.msg}"
        return [_err("bazel.parse_error", display, exc.lineno or 1, display, msg)]

    aliases: dict[str, str] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Name)
            and stmt.value.func.id == "load"
        ):
            for kw in stmt.value.keywords:
                if (
                    kw.arg
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                    and kw.value.value in _RATTLE_RULES
                ):
                    aliases[kw.arg] = kw.value.value

    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        rule = aliases.get(node.func.id, node.func.id)
        if rule not in _RATTLE_RULES:
            continue
        kws = {kw.arg: kw for kw in node.keywords if kw.arg is not None}
        ok_name, raw_name = _lit(kws["name"].value) if "name" in kws else (False, None)
        name = raw_name if (ok_name and isinstance(raw_name, str)) else "<dynamic>"

        if rule == "rattle_join":
            msg = f"Target `{name}` uses `rattle_join`."
            findings.append(_err("bazel.rattle_join", display, node.lineno, name, msg))
            continue
        if any(kw.arg is None for kw in node.keywords):
            msg = f"Target `{name}` passes `**kwargs` to `{rule}`."
            findings.append(
                _err(
                    "bazel.dynamic_proof_arg",
                    display,
                    node.lineno,
                    f"{name}:**kwargs",
                    msg,
                )
            )

        if "proved" in kws:
            kw = kws["proved"]
            ok, val = _lit(kw.value)
            if ok and (val is False or (type(val) is int and val == 0)):
                msg = f"Target `{name}` sets `proved = False`."
                findings.append(
                    _err("bazel.proved_false", display, kw.lineno, name, msg)
                )
            elif not ok or not (
                val is True or val is None or (type(val) is int and val == 1)
            ):
                msg = f"Target `{name}` has non-literal `proved`."
                findings.append(
                    _err(
                        "bazel.dynamic_proof_arg",
                        display,
                        kw.lineno,
                        f"{name}:proved",
                        msg,
                    )
                )

        for attr, rule_id in (
            ("unproved", "bazel.unproved_module"),
            ("unproved_tests", "bazel.unproved_tests"),
        ):
            if attr not in kws:
                continue
            kw = kws[attr]
            ok, val = _lit(kw.value)
            if ok and val is None:
                continue
            if ok and isinstance(val, list) and all(isinstance(x, str) for x in val):
                for item in val:
                    msg = f"Target `{name}` excludes `{item}` via `{attr}`."
                    findings.append(
                        _err(rule_id, display, kw.lineno, f"{name}:{item}", msg)
                    )
            else:
                msg = f"Target `{name}` has non-literal `{attr}`."
                findings.append(
                    _err(
                        "bazel.dynamic_proof_arg",
                        display,
                        kw.lineno,
                        f"{name}:{attr}",
                        msg,
                    )
                )

        if "axioms" in kws:
            kw = kws["axioms"]
            ok, val = _lit(kw.value)
            if ok and val is None:
                pass
            elif ok and isinstance(val, list) and all(isinstance(x, str) for x in val):
                for item in val:
                    rid = "bazel.logic_axiom" if "." in item else "bazel.foreign_axiom"
                    msg = f"Target `{name}` declares axiom `{item}`."
                    findings.append(_err(rid, display, kw.lineno, item, msg))
            else:
                msg = f"Target `{name}` has non-literal `axioms`."
                findings.append(
                    _err(
                        "bazel.dynamic_proof_arg",
                        display,
                        kw.lineno,
                        f"{name}:axioms",
                        msg,
                    )
                )

        for dep in ("cc_deps", "rust_deps"):
            if dep in kws:
                ok, val = _lit(kws[dep].value)
                if not (ok and val is None):
                    msg = f"Target `{name}` declares `{dep}`."
                    findings.append(
                        _err(
                            "bazel.foreign_deps",
                            display,
                            kws[dep].lineno,
                            f"{name}:{dep}",
                            msg,
                        )
                    )

    return findings


def _skip_nested_block(text: str, start: int, open_tok: str, close_tok: str) -> int:
    i, n, depth = start, len(text), 1
    while i < n and depth > 0:
        if text.startswith(open_tok, i):
            depth += 1
            i += 2
        elif text.startswith(close_tok, i):
            depth -= 1
            i += 2
        else:
            i += 1
    return i


def _strip_rt_comments(text: str) -> str:
    out: list[str] = []
    pos = 0
    while match := _RT_COMMENT_RE.search(text, pos):
        out.append(text[pos : match.start()])
        tok = match.group(0)
        if tok.startswith("//"):
            out.append(" ")
            pos = match.end()
        elif tok == "/*":
            end = _skip_nested_block(text, match.end(), "/*", "*/")
            newlines = text.count("\n", match.start(), end)
            out.append("\n" * newlines if newlines else " ")
            pos = end
        else:
            out.append(tok)
            pos = match.end()
    out.append(text[pos:])
    return "".join(out)


def scan_rattle_rt(path: Path, display: str) -> list[Finding]:
    """Scan a `.rt` file for foreign `extern` blocks."""
    text = _strip_rt_comments(path.read_text(encoding="utf-8", errors="replace"))
    findings: list[Finding] = []
    for match in _RT_EXTERN_RE.finditer(text):
        if not match.group(0).startswith("extern"):
            continue
        abi = match.group(2)
        if abi != "Rattle":
            lineno = text.count("\n", 0, match.start()) + 1
            label = abi or "default"
            msg = f'Foreign `extern "{label}"` block.'
            findings.append(_err("rattle.foreign_extern", display, lineno, label, msg))
    return findings


def _strip_antt_comments(text: str) -> str:
    out: list[str] = []
    i, n, depth = 0, len(text), 0
    while i < n:
        if depth == 0 and text[i] == '"':
            out.append('"')
            i += 1
            while i < n:
                ch = text[i]
                if ch == "\\" and i + 1 < n:
                    out.append(text[i : i + 2])
                    i += 2
                elif ch == '"':
                    out.append('"')
                    i += 1
                    break
                else:
                    out.append(ch)
                    i += 1
        elif depth == 0 and text.startswith("--", i):
            end = text.find("\n", i)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
        elif text.startswith("{-", i):
            depth += 1
            out.append("  ")
            i += 2
        elif depth > 0 and text.startswith("-}", i):
            depth -= 1
            out.append("  ")
            i += 2
        elif depth > 0:
            out.append("\n" if text[i] == "\n" else " ")
            i += 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _next_nonblank_index(lines: list[str], start: int) -> int | None:
    idx = start
    while idx < len(lines) and not lines[idx].strip():
        idx += 1
    return idx if idx < len(lines) else None


def _prim_import_tail_is_safe(lines: list[str], start_idx: int, raw_tail: str) -> bool:
    idx = start_idx
    tail = raw_tail.strip()
    if not tail:
        next_idx = _next_nonblank_index(lines, idx + 1)
        if next_idx is None:
            return False
        idx = next_idx
        tail = lines[idx].strip()

    if "{" in tail:
        if not tail.startswith("{"):
            return False
        parts = [tail]
        while "}" not in parts[-1]:
            idx += 1
            if idx >= len(lines):
                return False
            parts.append(lines[idx].strip())
        combined = " ".join(parts)
        inner, after = combined[1:].split("}", 1)
        if after.strip() or "{" in inner:
            return False
        items = [part.strip() for part in inner.split(",")]
        if items and not items[-1]:
            items.pop()
    else:
        parts = [tail]
        while True:
            cur = parts[-1]
            next_idx = _next_nonblank_index(lines, idx + 1)
            if cur.endswith(",") or _ANTT_AS_END_RE.search(cur):
                if next_idx is None:
                    return False
                idx = next_idx
                parts.append(lines[idx].strip())
            elif next_idx is not None and (
                lines[next_idx].lstrip().startswith(",")
                or _ANTT_AS_CONT_RE.match(lines[next_idx].lstrip())
            ):
                idx = next_idx
                parts.append(lines[idx].strip())
            else:
                break
        combined = " ".join(parts)
        if "{" in combined or "}" in combined:
            return False
        items = [part.strip() for part in combined.split(",")]

    if not items or any(not item for item in items):
        return False
    for item in items:
        split_parts = _ANTT_AS_SPLIT_RE.split(item, maxsplit=1)
        name = split_parts[0].strip()
        if name not in _PRIM_STATEMENTS:
            return False
        if len(split_parts) == 2 and len(split_parts[1].split()) != 1:
            return False
    return True


def scan_antt(path: Path, display: str) -> list[Finding]:
    """Scan an `.antt` file for `axiom`, `Prim.Axiom`, and `{!` holes."""
    stripped = _strip_antt_comments(path.read_text(encoding="utf-8", errors="replace"))
    lines = stripped.splitlines()
    findings: list[Finding] = []
    for idx, code in enumerate(lines):
        lineno = idx + 1
        if m := _ANTT_AXIOM_RE.match(code):
            name = m.group(1)
            findings.append(
                _err(
                    "antt.axiom",
                    display,
                    lineno,
                    name,
                    f"AnTT declares axiom `{name}`.",
                )
            )
        if m := _ANTT_PRIM_FROM_RE.match(code):
            if m.group(1) is not None:
                is_safe = _prim_import_tail_is_safe(lines, idx, m.group(2) or "")
            else:
                next_idx = _next_nonblank_index(lines, idx + 1)
                cont = (
                    _ANTT_USE_CONT_RE.match(lines[next_idx].strip())
                    if next_idx is not None
                    else None
                )
                is_safe = (
                    cont is not None
                    and next_idx is not None
                    and _prim_import_tail_is_safe(lines, next_idx, cont.group(1) or "")
                )
            if not is_safe:
                msg = "Imports classical axiom from `Prim.Axiom`."
                findings.append(
                    _err("antt.prim_axiom", display, lineno, "Prim.Axiom", msg)
                )
        elif m := _ANTT_PRIM_USE_RE.match(code):
            tail = m.group(1)
            if tail is None or not _prim_import_tail_is_safe(lines, idx, tail):
                msg = "Imports classical axiom from `Prim.Axiom`."
                findings.append(
                    _err("antt.prim_axiom", display, lineno, "Prim.Axiom", msg)
                )
        else:
            for m_ref in _ANTT_PRIM_REF_RE.finditer(code):
                member = m_ref.group(1)
                if member in _PRIM_STATEMENTS:
                    continue
                sym = f"Prim.Axiom.{member}"
                findings.append(
                    _err(
                        "antt.prim_axiom",
                        display,
                        lineno,
                        sym,
                        f"Uses classical axiom `{sym}`.",
                    )
                )
        if "{!" in code:
            msg = "Contains an unfilled `{! ... !}` hole."
            findings.append(_err("antt.hole", display, lineno, "{!...!}", msg))
    return findings
