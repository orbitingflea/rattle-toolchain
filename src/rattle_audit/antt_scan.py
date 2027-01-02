from __future__ import annotations

import re
from pathlib import Path

from rattle_audit.antt_lex import AnttToken, AnttTokKind, lex_antt
from rattle_audit.model import Category, Finding, Severity

_VERDICT_FOREIGN_RE = re.compile(r"^axiom\s+(\S+),\s+of the symbol\s+`([^`]+)`$")
_VERDICT_LOGIC_HEADING = "this verdict is conditional: its proofs may use these axioms"
_VERDICT_FOREIGN_HEADING = (
    "this verdict is conditional: the program's MIR keeps `main`'s contract if these axioms hold"
)
_PRIM_AXIOM_STATEMENTS = frozenset({"Lem", "Ac", "PropResizing", "Lem\u2192PropResizing"})


def _line_snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _is_prim_axiom_qname(text: str) -> bool:
    return (
        text == "Prim.Axiom"
        or text.startswith("Prim.Axiom.")
        or text.endswith(".Prim.Axiom")
        or ".Prim.Axiom." in text
    )


def _collect_use_names(
    tokens: list[AnttToken], start_idx: int, module_name: str, *, braced: bool
) -> tuple[list[tuple[str, AnttToken]], int]:
    names: list[tuple[str, AnttToken]] = []
    n = len(tokens)
    i = start_idx + 1
    expect_item = True
    while i < n:
        tok = tokens[i]
        if braced and tok.kind == AnttTokKind.PUNCT and tok.text == "}":
            return (names, i + 1)
        if tok.kind == AnttTokKind.PUNCT and tok.text == ",":
            expect_item = True
            i += 1
            continue
        if tok.kind in (AnttTokKind.WORD, AnttTokKind.QNAME, AnttTokKind.ESCAPED):
            if tok.text == "as" and not expect_item and i + 1 < n:
                i += 2
                continue
            if not expect_item:
                break
            names.append((f"{module_name}.{tok.text}", tok))
            expect_item = False
            i += 1
            continue
        break
    return (names, i)


def scan_antt_file(path: Path, display_path: str) -> tuple[Finding, ...]:
    """Scan an AnTT (.antt) file for axiom declarations, Prim.Axiom imports, and holes."""
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    tokens = lex_antt(source)
    n = len(tokens)
    findings: list[Finding] = []
    i = 0

    while i < n:
        tok = tokens[i]

        if tok.kind == AnttTokKind.WORD and tok.text == "axiom":
            j = i + 1
            while (
                j < n
                and tokens[j].kind == AnttTokKind.WORD
                and tokens[j].text
                in (
                    "pub",
                    "unfoldable",
                    "abbrev",
                )
            ):
                j += 1
            sym = (
                tokens[j].text
                if j < n and tokens[j].kind in (AnttTokKind.WORD, AnttTokKind.ESCAPED)
                else "<axiom>"
            )
            findings.append(
                Finding(
                    rule="antt.axiom",
                    severity=Severity.ERROR,
                    category=Category.SOUNDNESS_ESCAPE,
                    path=display_path,
                    line=tok.line,
                    col=tok.col,
                    subject=sym,
                    message=f"AnTT `axiom` declaration `{sym}` introduces an unproved assumption.",
                    snippet=_line_snippet(lines, tok.line),
                )
            )
            i += 1
            continue

        if tok.kind == AnttTokKind.QNAME and _is_prim_axiom_qname(tok.text):
            if (
                i >= 1
                and tokens[i - 1].kind == AnttTokKind.WORD
                and tokens[i - 1].text == "from"
                and i + 1 < n
                and tokens[i + 1].kind == AnttTokKind.WORD
                and tokens[i + 1].text == "use"
            ):
                imported, next_i = _collect_use_names(tokens, i + 1, tok.text, braced=False)
                if imported:
                    for full_name, sym_tok in imported:
                        if sym_tok.text in _PRIM_AXIOM_STATEMENTS:
                            continue
                        findings.append(
                            Finding(
                                rule="antt.prim_axiom",
                                severity=Severity.ERROR,
                                category=Category.TRUST_BOUNDARY,
                                path=display_path,
                                line=sym_tok.line,
                                col=sym_tok.col,
                                subject=full_name,
                                message=f"AnTT imports classical axiom `{full_name}`.",
                                snippet=_line_snippet(lines, sym_tok.line),
                            )
                        )
                    i = next_i
                    continue
            if (
                i + 2 < n
                and tokens[i + 1].kind == AnttTokKind.PUNCT
                and tokens[i + 1].text == "."
                and tokens[i + 2].kind == AnttTokKind.PUNCT
                and tokens[i + 2].text == "{"
            ):
                imported, next_i = _collect_use_names(tokens, i + 2, tok.text, braced=True)
                if imported:
                    for full_name, sym_tok in imported:
                        if sym_tok.text in _PRIM_AXIOM_STATEMENTS:
                            continue
                        findings.append(
                            Finding(
                                rule="antt.prim_axiom",
                                severity=Severity.ERROR,
                                category=Category.TRUST_BOUNDARY,
                                path=display_path,
                                line=sym_tok.line,
                                col=sym_tok.col,
                                subject=full_name,
                                message=f"AnTT imports classical axiom `{full_name}`.",
                                snippet=_line_snippet(lines, sym_tok.line),
                            )
                        )
                    i = next_i
                    continue
            if tok.text.rsplit(".", 1)[-1] in _PRIM_AXIOM_STATEMENTS:
                i += 1
                continue
            findings.append(
                Finding(
                    rule="antt.prim_axiom",
                    severity=Severity.ERROR,
                    category=Category.TRUST_BOUNDARY,
                    path=display_path,
                    line=tok.line,
                    col=tok.col,
                    subject=tok.text,
                    message=f"AnTT references `{tok.text}` from `Prim.Axiom`.",
                    snippet=_line_snippet(lines, tok.line),
                )
            )
            i += 1
            continue

        if tok.kind in (AnttTokKind.HOLE, AnttTokKind.NAMED_HOLE, AnttTokKind.HOLE_OPEN):
            label = "{!...!}" if tok.kind == AnttTokKind.HOLE_OPEN else tok.text
            findings.append(
                Finding(
                    rule="antt.hole",
                    severity=Severity.ERROR,
                    category=Category.SOUNDNESS_ESCAPE,
                    path=display_path,
                    line=tok.line,
                    col=tok.col,
                    subject=label,
                    message=f"Unfinished AnTT proof hole `{label}`.",
                    snippet=_line_snippet(lines, tok.line),
                )
            )

        i += 1

    return tuple(findings)


def scan_verdict_axioms_file(path: Path, display_path: str) -> tuple[Finding, ...]:
    """Parse a compiler-generated *.verdict.axioms file into structured trust-boundary findings."""
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    findings: list[Finding] = []
    in_logic_section = False
    expect_logic_entry = False

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped == _VERDICT_LOGIC_HEADING:
            in_logic_section = True
            expect_logic_entry = True
            continue

        if not in_logic_section:
            match = _VERDICT_FOREIGN_RE.match(stripped)
            if match:
                axiom_name, symbol = match.group(1), match.group(2)
                findings.append(
                    Finding(
                        rule="verdict.foreign_axiom",
                        severity=Severity.ERROR,
                        category=Category.TRUST_BOUNDARY,
                        path=display_path,
                        line=idx,
                        col=1,
                        subject=axiom_name,
                        message=(
                            f"Verdict assumes foreign axiom `{axiom_name}` (symbol `{symbol}`)."
                        ),
                        snippet=stripped,
                    )
                )
            continue

        if not stripped:
            expect_logic_entry = True
            continue

        if expect_logic_entry and not raw_line.startswith((" ", "\t")):
            subject = stripped.split(":", 1)[0].strip().split()[0]
            findings.append(
                Finding(
                    rule="verdict.logic_axiom",
                    severity=Severity.ERROR,
                    category=Category.TRUST_BOUNDARY,
                    path=display_path,
                    line=idx,
                    col=1,
                    subject=subject,
                    message=f"Verdict depends on logic axiom `{subject}`.",
                    snippet=stripped,
                )
            )
            expect_logic_entry = False

    if (
        not findings
        and source.strip()
        and _VERDICT_FOREIGN_HEADING not in source
        and _VERDICT_LOGIC_HEADING not in source
    ):
        findings.append(
            Finding(
                rule="verdict.parse_error",
                severity=Severity.WARNING,
                category=Category.CONFIG,
                path=display_path,
                line=1,
                col=1,
                subject=display_path,
                message=(
                    "Non-empty `.verdict.axioms` file did not match any expected "
                    "Rattle verdict format."
                ),
                snippet=_line_snippet(lines, 1),
            )
        )

    return tuple(findings)
