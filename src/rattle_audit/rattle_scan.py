from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from rattle_audit.model import Category, Finding, Severity
from rattle_audit.rattle_lex import RattleToken, RattleTokKind, lex_rattle


@dataclass(frozen=True, slots=True)
class RattleScanResult:
    """Findings and test-presence metadata extracted from one .rt file."""

    findings: tuple[Finding, ...]
    first_test_loc: tuple[int, int] | None


def _line_snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _skip_balanced(tokens: list[RattleToken], start: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    i = start
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok.kind == RattleTokKind.PUNCT and tok.text == open_ch:
            depth += 1
        elif tok.kind == RattleTokKind.PUNCT and tok.text == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _extract_attr_tokens(
    tokens: list[RattleToken], hash_idx: int
) -> tuple[bool, list[RattleToken], int]:
    n = len(tokens)
    i = hash_idx + 1
    is_inner = False
    if i < n and tokens[i].kind == RattleTokKind.PUNCT and tokens[i].text == "!":
        is_inner = True
        i += 1
    if i >= n or tokens[i].kind != RattleTokKind.PUNCT or tokens[i].text != "[":
        return (False, [], hash_idx + 1)
    end = _skip_balanced(tokens, i, "[", "]")
    return (is_inner, tokens[i + 1 : max(i + 1, end - 1)], end)


def _attr_is_test(attr_tokens: list[RattleToken]) -> bool:
    if not attr_tokens:
        return False
    if len(attr_tokens) == 1 and attr_tokens[0].kind == RattleTokKind.IDENT:
        return attr_tokens[0].text == "test"
    return (
        len(attr_tokens) >= 2
        and attr_tokens[0].kind == RattleTokKind.IDENT
        and attr_tokens[0].text == "test"
        and attr_tokens[1].kind == RattleTokKind.PUNCT
        and attr_tokens[1].text == "("
    )


def _attr_is_cfg_test(attr_tokens: list[RattleToken]) -> bool:
    return [tok.text for tok in attr_tokens] == ["cfg", "(", "test", ")"]


def _attr_is_never_panics(attr_tokens: list[RattleToken]) -> bool:
    return len(attr_tokens) == 1 and attr_tokens[0].text == "never_panics"


def _attr_is_rust_dialect(is_inner: bool, attr_tokens: list[RattleToken]) -> bool:
    return is_inner and [tok.text for tok in attr_tokens] == ["dialect", "(", "Rust", ")"]


def _extract_extern_fns(
    tokens: list[RattleToken], brace_idx: int
) -> tuple[list[tuple[str, RattleToken]], int]:
    end = _skip_balanced(tokens, brace_idx, "{", "}")
    declared: list[tuple[str, RattleToken]] = []
    i = brace_idx + 1
    limit = max(brace_idx + 1, end - 1)
    while i < limit:
        tok = tokens[i]
        if tok.kind == RattleTokKind.IDENT and tok.text == "fn" and i + 1 < limit:
            name_tok = tokens[i + 1]
            if name_tok.kind == RattleTokKind.IDENT:
                declared.append((name_tok.text, name_tok))
                i += 2
                continue
        i += 1
    return (declared, end)


def _fn_has_contract(tokens: list[RattleToken], fn_idx: int) -> bool:
    n = len(tokens)
    i = fn_idx + 1
    paren_depth = 0
    bracket_depth = 0
    while i < n:
        tok = tokens[i]
        if tok.kind == RattleTokKind.PUNCT:
            if tok.text == "(":
                paren_depth += 1
            elif tok.text == ")":
                paren_depth = max(0, paren_depth - 1)
            elif tok.text == "[":
                bracket_depth += 1
            elif tok.text == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif paren_depth == 0 and bracket_depth == 0 and tok.text in ("{", ";"):
                return False
        elif (
            paren_depth == 0
            and bracket_depth == 0
            and tok.kind == RattleTokKind.IDENT
            and tok.text in ("requires", "ensures", "invariant", "io")
        ):
            if tok.text == "io":
                prev_is_sep = (
                    i > 0
                    and tokens[i - 1].kind == RattleTokKind.PUNCT
                    and tokens[i - 1].text == "::"
                )
                next_is_sep = (
                    i + 1 < n
                    and tokens[i + 1].kind == RattleTokKind.PUNCT
                    and tokens[i + 1].text == "::"
                )
                if prev_is_sep or next_is_sep:
                    i += 1
                    continue
            return True
        i += 1
    return False


def scan_rattle_file(
    path: Path,
    display_path: str,
    *,
    check_contracts: bool = False,
    check_unsafe_blocks: bool = False,
) -> RattleScanResult:
    """Scan a Rattle (.rt) source file for FFI axioms, dialect/asm escapes, and tests."""
    source = path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    tokens = lex_rattle(source)
    n = len(tokens)

    findings: list[Finding] = []
    first_test_loc: tuple[int, int] | None = None
    i = 0
    brace_depth = 0
    pending_cfg_test = False
    pending_never_panics = False
    cfg_test_depths: list[int] = []

    while i < n:
        tok = tokens[i]

        if tok.kind == RattleTokKind.PUNCT and tok.text == "#":
            is_inner, attr_tokens, next_i = _extract_attr_tokens(tokens, i)
            if _attr_is_rust_dialect(is_inner, attr_tokens):
                findings.append(
                    Finding(
                        rule="rattle.rust_dialect",
                        severity=Severity.INFO,
                        category=Category.VERIFICATION_HYGIENE,
                        path=display_path,
                        line=tok.line,
                        col=tok.col,
                        subject="dialect(Rust)",
                        message="File opts into `#![dialect(Rust)]` instead of plain Rattle.",
                        snippet=_line_snippet(lines, tok.line),
                    )
                )
            elif not is_inner and _attr_is_test(attr_tokens):
                if first_test_loc is None:
                    first_test_loc = (tok.line, tok.col)
            elif not is_inner and _attr_is_cfg_test(attr_tokens):
                pending_cfg_test = True
            elif not is_inner and _attr_is_never_panics(attr_tokens):
                pending_never_panics = True
            i = next_i
            continue

        if tok.kind == RattleTokKind.PUNCT:
            if tok.text == "{":
                brace_depth += 1
                if pending_cfg_test:
                    cfg_test_depths.append(brace_depth)
                    pending_cfg_test = False
            elif tok.text == "}":
                if cfg_test_depths and cfg_test_depths[-1] == brace_depth:
                    cfg_test_depths.pop()
                brace_depth = max(0, brace_depth - 1)
            elif tok.text == ";":
                pending_cfg_test = False
                pending_never_panics = False
            i += 1
            continue

        if tok.kind == RattleTokKind.IDENT and tok.text == "extern":
            start_tok = tok
            if (
                i > 0
                and tokens[i - 1].kind == RattleTokKind.IDENT
                and tokens[i - 1].text == "unsafe"
            ):
                start_tok = tokens[i - 1]
            j = i + 1
            abi = "C"
            if j < n and tokens[j].kind == RattleTokKind.STRING:
                abi = tokens[j].text.strip('"')
                j += 1
            if j < n and tokens[j].kind == RattleTokKind.PUNCT and tokens[j].text == "{":
                declared, end_idx = _extract_extern_fns(tokens, j)
                if abi == "Rattle":
                    pending_cfg_test = False
                    pending_never_panics = False
                    i = end_idx
                    continue
                if declared:
                    for fn_name, fn_tok in declared:
                        findings.append(
                            Finding(
                                rule="rattle.foreign_extern",
                                severity=Severity.ERROR,
                                category=Category.TRUST_BOUNDARY,
                                path=display_path,
                                line=fn_tok.line,
                                col=fn_tok.col,
                                subject=fn_name,
                                message=(
                                    f'Foreign `extern "{abi}"` function `{fn_name}` is taken '
                                    "as an axiom by Rattle's prover."
                                ),
                                snippet=_line_snippet(lines, fn_tok.line),
                            )
                        )
                else:
                    findings.append(
                        Finding(
                            rule="rattle.foreign_extern",
                            severity=Severity.ERROR,
                            category=Category.TRUST_BOUNDARY,
                            path=display_path,
                            line=start_tok.line,
                            col=start_tok.col,
                            subject=f"extern:{abi}",
                            message=f'Foreign `extern "{abi}"` block declares a trust boundary.',
                            snippet=_line_snippet(lines, start_tok.line),
                        )
                    )
                pending_cfg_test = False
                pending_never_panics = False
                i = end_idx
                continue

        if (
            tok.kind == RattleTokKind.IDENT
            and tok.text == "asm"
            and i + 1 < n
            and tokens[i + 1].kind == RattleTokKind.IDENT
            and tokens[i + 1].text == "fn"
        ):
            fn_name = (
                tokens[i + 2].text
                if i + 2 < n and tokens[i + 2].kind == RattleTokKind.IDENT
                else "<asm>"
            )
            findings.append(
                Finding(
                    rule="rattle.asm_fn",
                    severity=Severity.WARNING,
                    category=Category.TRUST_BOUNDARY,
                    path=display_path,
                    line=tok.line,
                    col=tok.col,
                    subject=fn_name,
                    message=(
                        f"`asm fn {fn_name}` contains processor-specific assembly; its "
                        "verdict holds only on matching `--processor` targets."
                    ),
                    snippet=_line_snippet(lines, tok.line),
                )
            )
            pending_never_panics = False
            i += 2
            continue

        if tok.kind == RattleTokKind.IDENT and tok.text == "unsafe":
            next_tok = tokens[i + 1] if i + 1 < n else None
            is_extern = (
                next_tok is not None
                and next_tok.kind == RattleTokKind.IDENT
                and next_tok.text == "extern"
            )
            if (
                check_unsafe_blocks
                and not is_extern
                and next_tok is not None
                and next_tok.text in ("{", "fn", "trait", "impl")
            ):
                findings.append(
                    Finding(
                        rule="rattle.unsafe_block",
                        severity=Severity.INFO,
                        category=Category.VERIFICATION_HYGIENE,
                        path=display_path,
                        line=tok.line,
                        col=tok.col,
                        subject=f"unsafe:{next_tok.text}",
                        message=(
                            "Rattle verifies `unsafe` in AnTT, but safety relies on "
                            "contracts rather than the borrow checker alone."
                        ),
                        snippet=_line_snippet(lines, tok.line),
                    )
                )

        if (
            check_contracts
            and tok.kind == RattleTokKind.IDENT
            and tok.text == "pub"
            and not cfg_test_depths
            and not pending_cfg_test
        ):
            j = i + 1
            if j < n and tokens[j].kind == RattleTokKind.PUNCT and tokens[j].text == "(":
                j = _skip_balanced(tokens, j, "(", ")")
            while j < n and tokens[j].kind == RattleTokKind.IDENT:
                if tokens[j].text in ("const", "async", "unsafe", "safe", "asm"):
                    j += 1
                    continue
                if tokens[j].text == "extern":
                    j += 1
                    if j < n and tokens[j].kind == RattleTokKind.STRING:
                        j += 1
                    continue
                break
            if j < n and tokens[j].kind == RattleTokKind.IDENT and tokens[j].text == "fn":
                name_tok = tokens[j + 1] if j + 1 < n else None
                if (
                    name_tok is not None
                    and name_tok.kind == RattleTokKind.IDENT
                    and name_tok.text != "main"
                    and not pending_never_panics
                    and not _fn_has_contract(tokens, j)
                ):
                    findings.append(
                        Finding(
                            rule="rattle.uncontracted_pub_fn",
                            severity=Severity.WARNING,
                            category=Category.VERIFICATION_HYGIENE,
                            path=display_path,
                            line=name_tok.line,
                            col=name_tok.col,
                            subject=name_tok.text,
                            message=(
                                f"Public function `{name_tok.text}` has no `requires`, "
                                "`ensures`, `io`, or `#[never_panics]` contract."
                            ),
                            snippet=_line_snippet(lines, name_tok.line),
                        )
                    )
                pending_never_panics = False

        if tok.kind == RattleTokKind.IDENT and tok.text == "fn":
            pending_never_panics = False

        i += 1

    return RattleScanResult(findings=tuple(findings), first_test_loc=first_test_loc)
