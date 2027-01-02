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
_VERDICT_LOGIC_RE = re.compile(r"^axiom\s+([A-Za-z_][A-Za-z0-9_.'-]*)(?:,\s*in\s+.+)?$")
_VERDICT_HEADER_RE = re.compile(
    r"^(?:foreign|logic)\s+axioms\s*:?$|^no\s+axioms\.?$|^\(none\)$", re.I
)
_RT_SCAN_RE = re.compile(
    r"//[^\n]*"
    r"|/\*"
    r'|r(#*)"[\s\S]*?"\1'
    r'|"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])'"
    r'|\bextern\s*(?:"([^"]*)"\s*)?\{'
    r"|#\s*\[\s*test\s*\]"
)
_ANTT_AXIOM_RE = re.compile(r"^\s*axiom\s+(?:pub\s+)?([A-Za-z_][A-Za-z0-9_']*)\b")
_ANTT_PRIM_REF_RE = re.compile(r"\bPrim\.Axiom\.(lem|ac)\b")
_ANTT_PRIM_IMPORT_RE = re.compile(
    r"^\s*(?:from\s+Prim\.Axiom\s+use(?:\s+(.*))?|use\s+Prim\.Axiom(?:\.(\S+)|\s+as\s+\S+)?)\s*$"
)
_PRIM_STATEMENTS = frozenset({"Lem", "Ac", "PropResizing"})


@dataclass(frozen=True, slots=True)
class Finding:
    """One soundness escape, trust boundary, or test-coverage diagnostic."""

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
    unrecognized: tuple[int, str] | None = None
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or _VERDICT_HEADER_RE.match(line):
            continue
        if m := _VERDICT_FOREIGN_RE.match(line):
            item, sym = m.group(1), m.group(2)
            msg = f"Foreign axiom `{item}` (`{sym}`)."
            findings.append(_err("verdict.foreign_axiom", display, lineno, item, msg))
        elif m := _VERDICT_LOGIC_RE.match(line):
            item = m.group(1)
            findings.append(
                _err("verdict.logic_axiom", display, lineno, item, f"Logic axiom `{item}`.")
            )
        elif line.startswith("axiom "):
            msg = f"Unrecognized verdict axiom line: `{line}`."
            findings.append(_err("verdict.parse_error", display, lineno, display, msg))
        elif unrecognized is None:
            unrecognized = (lineno, line)
    if not findings and unrecognized is not None:
        lineno, bad = unrecognized
        msg = f"Unrecognized verdict line: `{bad}`."
        findings.append(_err("verdict.parse_error", display, lineno, display, msg))
    return findings


def _lit(node: ast.expr) -> tuple[bool, object]:
    try:
        return (True, ast.literal_eval(node))
    except (ValueError, TypeError):
        return (False, None)


def _parse_crate_ref(ref: str) -> tuple[str | None, str]:
    cleaned = ref.strip()
    if cleaned.startswith("@//"):
        cleaned = cleaned[1:]
    if cleaned.startswith("//"):
        body = cleaned[2:]
        if ":" in body:
            pkg, name = body.split(":", 1)
            return (pkg, name)
        return (body, body.rsplit("/", 1)[-1])
    if cleaned.startswith(":"):
        return (None, cleaned[1:])
    if ":" in cleaned:
        pkg, name = cleaned.split(":", 1)
        return (pkg or None, name)
    return (None, cleaned)


def scan_bazel(
    path: Path, display: str
) -> tuple[list[Finding], list[tuple[str, int]], list[tuple[str | None, str]]]:
    """Audit direct Rattle rule calls in a Bazel BUILD file using literal AST checks."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"), filename=display)
    except SyntaxError as exc:
        msg = f"Could not parse BUILD file: {exc.msg}"
        return ([_err("bazel.parse_error", display, exc.lineno or 1, display, msg)], [], [])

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
    crates: list[tuple[str, int]] = []
    tested: list[tuple[str | None, str]] = []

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
                _err("bazel.dynamic_proof_arg", display, node.lineno, f"{name}:**kwargs", msg)
            )
        if rule in ("rattle_library", "rattle_binary") and ok_name and isinstance(raw_name, str):
            crates.append((raw_name, node.lineno))
        if rule == "rattle_test" and "crate" in kws:
            ok_c, val_c = _lit(kws["crate"].value)
            if ok_c and isinstance(val_c, str):
                tested.append(_parse_crate_ref(val_c))

        if "proved" in kws:
            kw = kws["proved"]
            ok, val = _lit(kw.value)
            if ok and (val is False or (type(val) is int and val == 0)):
                msg = f"Target `{name}` sets `proved = False`."
                findings.append(_err("bazel.proved_false", display, kw.lineno, name, msg))
            elif not ok or not (val is True or val is None or (type(val) is int and val == 1)):
                msg = f"Target `{name}` has non-literal `proved`."
                findings.append(
                    _err("bazel.dynamic_proof_arg", display, kw.lineno, f"{name}:proved", msg)
                )

        for attr in ("unproved", "unproved_tests"):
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
                        _err("bazel.unproved_module", display, kw.lineno, f"{name}:{item}", msg)
                    )
            else:
                msg = f"Target `{name}` has non-literal `{attr}`."
                findings.append(
                    _err("bazel.dynamic_proof_arg", display, kw.lineno, f"{name}:{attr}", msg)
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
                    _err("bazel.dynamic_proof_arg", display, kw.lineno, f"{name}:axioms", msg)
                )

        for dep in ("cc_deps", "rust_deps"):
            if dep in kws:
                ok, val = _lit(kws[dep].value)
                if not (ok and val is None):
                    msg = f"Target `{name}` declares `{dep}`."
                    findings.append(
                        _err("bazel.foreign_deps", display, kws[dep].lineno, f"{name}:{dep}", msg)
                    )

    return (findings, crates, tested)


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


def scan_rattle_rt(path: Path, display: str) -> tuple[list[Finding], int | None]:
    """Scan a `.rt` file for foreign `extern` blocks and `#[test]` attributes."""
    text = path.read_text(encoding="utf-8", errors="replace")
    findings: list[Finding] = []
    first_test_line: int | None = None
    pos = 0
    while match := _RT_SCAN_RE.search(text, pos):
        tok = match.group(0)
        if tok == "/*":
            pos = _skip_nested_block(text, match.end(), "/*", "*/")
            continue
        pos = match.end()
        if tok.startswith("extern"):
            abi = match.group(2)
            if abi != "Rattle":
                lineno = text.count("\n", 0, match.start()) + 1
                label = abi or "default"
                msg = f'Foreign `extern "{label}"` block.'
                findings.append(_err("rattle.foreign_extern", display, lineno, label, msg))
        elif tok.startswith("#") and first_test_line is None:
            first_test_line = text.count("\n", 0, match.start()) + 1
    return (findings, first_test_line)


def _strip_antt_blocks(text: str) -> str:
    out: list[str] = []
    i, n, depth = 0, len(text), 0
    while i < n:
        if text.startswith("{-", i):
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


def scan_antt(path: Path, display: str) -> list[Finding]:
    """Scan an `.antt` file for `axiom` declarations, `Prim.Axiom` imports, and `{!` holes."""
    stripped = _strip_antt_blocks(path.read_text(encoding="utf-8", errors="replace"))
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(stripped.splitlines(), 1):
        code = raw_line.split("--", 1)[0]
        if m := _ANTT_AXIOM_RE.match(code):
            name = m.group(1)
            findings.append(
                _err("antt.axiom", display, lineno, name, f"AnTT declares axiom `{name}`.")
            )
        if m := _ANTT_PRIM_IMPORT_RE.match(code):
            tail = (m.group(1) or m.group(2) or "").strip(" {}")
            names = [part.split(" as ", 1)[0].strip() for part in tail.split(",") if part.strip()]
            if not names or any(n not in _PRIM_STATEMENTS for n in names):
                msg = "Imports classical axiom from `Prim.Axiom`."
                findings.append(_err("antt.prim_axiom", display, lineno, "Prim.Axiom", msg))
        else:
            for m_ref in _ANTT_PRIM_REF_RE.finditer(code):
                sym = f"Prim.Axiom.{m_ref.group(1)}"
                findings.append(
                    _err("antt.prim_axiom", display, lineno, sym, f"Uses classical axiom `{sym}`.")
                )
        if "{!" in code:
            msg = "Contains an unfilled `{! ... !}` hole."
            findings.append(_err("antt.hole", display, lineno, "{!...!}", msg))
    return findings
