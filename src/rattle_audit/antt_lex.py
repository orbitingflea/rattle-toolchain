from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class AnttTokKind(StrEnum):
    WORD = "word"
    QNAME = "qname"
    ESCAPED = "escaped"
    STRING = "string"
    HOLE = "hole"
    NAMED_HOLE = "named_hole"
    HOLE_OPEN = "hole_open"
    HOLE_CLOSE = "hole_close"
    PUNCT = "punct"


@dataclass(frozen=True, slots=True)
class AnttToken:
    """One non-comment token from an AnTT (.antt) spec, lemma, or proof file."""

    kind: AnttTokKind
    text: str
    line: int
    col: int


_DELIMITERS = frozenset('(){}\u2983\u2984.;,@"\u00ab\u00bb')


def _is_run_char(ch: str) -> bool:
    return not ch.isspace() and ch not in _DELIMITERS


def _advance_pos(text: str, line: int, col: int) -> tuple[int, int]:
    newlines = text.count("\n")
    if newlines == 0:
        return (line, col + len(text))
    last_nl = text.rfind("\n")
    return (line + newlines, len(text) - last_nl)


def _is_printed_blank(run: str) -> bool:
    if len(run) <= 1 or not run.startswith("?"):
        return False
    body = run[1:]
    if body.isascii() and body.isdigit():
        return True
    return body.startswith("\u2113") and len(body) > 1 and body[1:].isascii() and body[1:].isdigit()


def lex_antt(source: str) -> list[AnttToken]:
    """Tokenize AnTT source matching upstream antt-elab lexer rules."""
    tokens: list[AnttToken] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    while i < n:
        ch = source[i]

        if ch.isspace():
            if ch == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1
            continue

        if ch == "{" and i + 1 < n and source[i + 1] == "-":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if source[j] == "{" and j + 1 < n and source[j + 1] == "-":
                    depth += 1
                    j += 2
                elif source[j] == "-" and j + 1 < n and source[j + 1] == "}":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            line, col = _advance_pos(source[i:j], line, col)
            i = j
            continue

        if ch == "{" and i + 1 < n and source[i + 1] == "!":
            tokens.append(AnttToken(AnttTokKind.HOLE_OPEN, "{!", line, col))
            col += 2
            i += 2
            continue

        if ch == "!" and i + 1 < n and source[i + 1] == "}":
            tokens.append(AnttToken(AnttTokKind.HOLE_CLOSE, "!}", line, col))
            col += 2
            i += 2
            continue

        if ch == '"':
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == '"':
                    j += 1
                    break
                j += 1
            text = source[i:j]
            tokens.append(AnttToken(AnttTokKind.STRING, text, line, col))
            line, col = _advance_pos(text, line, col)
            i = j
            continue

        if ch == "\u00ab":
            end = source.find("\u00bb", i + 1)
            j = n if end == -1 else end + 1
            text = source[i:j]
            tokens.append(AnttToken(AnttTokKind.ESCAPED, text, line, col))
            line, col = _advance_pos(text, line, col)
            i = j
            continue

        if ch == "-" and i + 1 < n and source[i + 1] == "-":
            nl = source.find("\n", i + 2)
            if nl == -1:
                break
            line += 1
            col = 1
            i = nl + 1
            continue

        if ch in _DELIMITERS:
            tokens.append(AnttToken(AnttTokKind.PUNCT, ch, line, col))
            col += 1
            i += 1
            continue

        start_col = col
        j = i
        while j < n and _is_run_char(source[j]):
            if source[j] == "!" and j + 1 < n and source[j + 1] == "}":
                break
            j += 1

        if (
            j < n
            and source[j] == "."
            and j + 1 < n
            and _is_run_char(source[j + 1])
            and not source[i:j].startswith("?")
        ):
            k = j
            while k < n and source[k] == "." and k + 1 < n and _is_run_char(source[k + 1]):
                k += 1
                while k < n and _is_run_char(source[k]):
                    if source[k] == "!" and k + 1 < n and source[k + 1] == "}":
                        break
                    k += 1
            text = source[i:k]
            tokens.append(AnttToken(AnttTokKind.QNAME, text, line, start_col))
            col += k - i
            i = k
            continue

        text = source[i:j]
        if text == "?":
            kind = AnttTokKind.HOLE
        elif text.startswith("?") and not _is_printed_blank(text):
            kind = AnttTokKind.NAMED_HOLE
        else:
            kind = AnttTokKind.WORD
        tokens.append(AnttToken(kind, text, line, start_col))
        col += j - i
        i = j

    return tokens
