from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class RattleTokKind(StrEnum):
    IDENT = "ident"
    STRING = "string"
    CHAR = "char"
    LIFETIME = "lifetime"
    PUNCT = "punct"


@dataclass(frozen=True, slots=True)
class RattleToken:
    """One non-comment token from a Rattle (.rt) source file."""

    kind: RattleTokKind
    text: str
    line: int
    col: int


def _is_ident_start(ch: str) -> bool:
    return ch == "_" or ch.isalpha()


def _is_ident_continue(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _try_raw_string(source: str, i: int) -> tuple[int, str] | None:
    n = len(source)
    start = i
    if source[i] in ("b", "c") and i + 1 < n and source[i + 1] == "r":
        i += 2
    elif source[i] == "r":
        i += 1
    else:
        return None

    hashes = 0
    while i < n and source[i] == "#":
        hashes += 1
        i += 1
    if i >= n or source[i] != '"':
        return None
    i += 1

    closing = '"' + ("#" * hashes)
    end = source.find(closing, i)
    if end == -1:
        return (n, source[start:n])
    end += len(closing)
    return (end, source[start:end])


def _scan_quoted(source: str, i: int, quote: str) -> int:
    n = len(source)
    i += 1
    while i < n:
        ch = source[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _scan_char_or_lifetime(source: str, i: int) -> tuple[int, RattleTokKind]:
    n = len(source)
    if i + 1 < n and source[i + 1] == "\\":
        j = i + 2
        while j < n and source[j] != "'" and source[j] != "\n":
            if source[j] == "\\":
                j += 2
                continue
            j += 1
        if j < n and source[j] == "'":
            return (j + 1, RattleTokKind.CHAR)
        return (j, RattleTokKind.CHAR)

    if i + 2 < n and source[i + 1] != "'" and source[i + 1] != "\n" and source[i + 2] == "'":
        return (i + 3, RattleTokKind.CHAR)

    if i + 1 < n and _is_ident_start(source[i + 1]):
        j = i + 2
        while j < n and _is_ident_continue(source[j]):
            j += 1
        return (j, RattleTokKind.LIFETIME)

    return (i + 1, RattleTokKind.PUNCT)


def _advance_pos(text: str, line: int, col: int) -> tuple[int, int]:
    newlines = text.count("\n")
    if newlines == 0:
        return (line, col + len(text))
    last_nl = text.rfind("\n")
    return (line + newlines, len(text) - last_nl)


def lex_rattle(source: str) -> list[RattleToken]:
    """Tokenize Rattle source while discarding line and nested block comments."""
    tokens: list[RattleToken] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    while i < n:
        ch = source[i]

        if ch in " \t\r\n":
            if ch == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            line += 1
            col = 1
            i = nl + 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                    depth += 1
                    j += 2
                elif source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            line, col = _advance_pos(source[i:j], line, col)
            i = j
            continue

        raw = _try_raw_string(source, i)
        if raw is not None:
            end, text = raw
            tokens.append(RattleToken(RattleTokKind.STRING, text, line, col))
            line, col = _advance_pos(text, line, col)
            i = end
            continue

        if ch == "r" and i + 2 < n and source[i + 1] == "#" and _is_ident_start(source[i + 2]):
            j = i + 3
            while j < n and _is_ident_continue(source[j]):
                j += 1
            text = source[i:j]
            tokens.append(RattleToken(RattleTokKind.IDENT, text, line, col))
            col += j - i
            i = j
            continue

        if ch in ("b", "c") and i + 1 < n and source[i + 1] == '"':
            end = _scan_quoted(source, i + 1, '"')
            text = source[i:end]
            tokens.append(RattleToken(RattleTokKind.STRING, text, line, col))
            line, col = _advance_pos(text, line, col)
            i = end
            continue

        if ch == "b" and i + 1 < n and source[i + 1] == "'":
            end, _ = _scan_char_or_lifetime(source, i + 1)
            text = source[i:end]
            tokens.append(RattleToken(RattleTokKind.CHAR, text, line, col))
            line, col = _advance_pos(text, line, col)
            i = end
            continue

        if ch == '"':
            end = _scan_quoted(source, i, '"')
            text = source[i:end]
            tokens.append(RattleToken(RattleTokKind.STRING, text, line, col))
            line, col = _advance_pos(text, line, col)
            i = end
            continue

        if ch == "'":
            end, kind = _scan_char_or_lifetime(source, i)
            text = source[i:end]
            tokens.append(RattleToken(kind, text, line, col))
            line, col = _advance_pos(text, line, col)
            i = end
            continue

        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_continue(source[j]):
                j += 1
            text = source[i:j]
            tokens.append(RattleToken(RattleTokKind.IDENT, text, line, col))
            col += j - i
            i = j
            continue

        if ch == ":" and i + 1 < n and source[i + 1] == ":":
            tokens.append(RattleToken(RattleTokKind.PUNCT, "::", line, col))
            col += 2
            i += 2
            continue

        if ch == "-" and i + 1 < n and source[i + 1] == ">":
            tokens.append(RattleToken(RattleTokKind.PUNCT, "->", line, col))
            col += 2
            i += 2
            continue

        tokens.append(RattleToken(RattleTokKind.PUNCT, ch, line, col))
        col += 1
        i += 1

    return tokens
