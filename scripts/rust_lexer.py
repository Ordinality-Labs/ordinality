#!/usr/bin/env python3
"""Shared mode-parameterized Rust lexer and item-skipping helpers for static guards.

Provides precompiled regex fast paths with a shared exact character-by-character
fallback for nested block comments (`/* /* ... */ */`) and bracketed attributes
(`#[...]` / `#![...]` containing nested brackets).

Supported guard contracts:
- `check_visibility_ratchet.py`:
  `tokenize_rust(src, skip_inner_attrs=True, emit_attrs=True, emit_strings=False, coalesce_double_colon=True)`
  and `tokenize_rust_structural(src)` (lazy `pub` line numbers).
- `check_wildcard_reexports.py`:
  `tokenize_rust(src, skip_inner_attrs=False, emit_attrs=True, emit_strings=False, coalesce_double_colon=True)`
  (emits `INNER_ATTR` for `#![...]` and `ATTR` for `#[...]`).
- `check_cli_mldsa_cfg.py`:
  `tokenize_rust(src, skip_inner_attrs=False, emit_attrs=False, emit_strings=True, coalesce_double_colon=False)`
  (emits unquoted `STRING` tokens and does not collapse attributes or `::`).
"""

from __future__ import annotations

import re

# Shared Rust lexical pattern fragments.
_WS_PAT = r"(?P<ws>[ \t\r\n]+)"
_LCOMMENT_PAT = r"(?P<lcomment>//[^\n]*)"
_BCOMMENT_PAT = r"(?P<bcomment>/\*[\s\S]*?\*/)"
_RAWSTR_SKIP_PAT = r'(?P<rawstr>[bc]?r(?P<hashes>#*)"[\s\S]*?"(?P=hashes))'
_RAWSTR_CAPTURE_PAT = r'(?P<rawstr>[bc]?r(?P<hashes>#*)"(?P<rawbody>[\s\S]*?)"(?P=hashes))'
_STR_PAT = r'(?P<str>[bc]?"(?:\\[\s\S]|[^"\\])*")'
_CHAR_PAT = r"(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])')"
_INNER_ATTR_SKIP_PAT = r"(?P<iattr>#!\[[^\[\]]*\])"
_INNER_ATTR_EMIT_PAT = r"(?P<inner_attr>#!\[[^\[\]]*\])"
_ATTR_PAT = r"(?P<attr>#\[[^\[\]]*\])"
_IDENT_PAT = r"(?P<ident>[A-Za-z_][A-Za-z0-9_]*)"
_DCOLON_PAT = r"(?P<dcolon>::)"
_ATTR_FALLBACK_PAT = r"(?P<fallback>#!?\[)"
_STR_FALLBACK_PAT = r'(?P<fallback>[bc]?(?:r#*)?")'
_PUNCT_PAT = r"(?P<punct>.)"

_UNESCAPE_RE = re.compile(r"\\([\s\S])")

# Mode 1: Attribute-emitting with inner-attribute skipping (`check_visibility_ratchet.py`).
_FAST_ATTR_SKIP_INNER_RE = re.compile(
    "|".join(
        (
            _WS_PAT,
            _LCOMMENT_PAT,
            _BCOMMENT_PAT,
            _RAWSTR_SKIP_PAT,
            _STR_PAT,
            _CHAR_PAT,
            _INNER_ATTR_SKIP_PAT,
            _ATTR_PAT,
            _IDENT_PAT,
            _DCOLON_PAT,
            _ATTR_FALLBACK_PAT,
            _PUNCT_PAT,
        )
    )
)

# Mode 2: Attribute-emitting with inner attributes emitted as `INNER_ATTR` (`check_wildcard_reexports.py`).
_FAST_ATTR_EMIT_INNER_RE = re.compile(
    "|".join(
        (
            _WS_PAT,
            _LCOMMENT_PAT,
            _BCOMMENT_PAT,
            _RAWSTR_SKIP_PAT,
            _STR_PAT,
            _CHAR_PAT,
            _INNER_ATTR_EMIT_PAT,
            _ATTR_PAT,
            _IDENT_PAT,
            _DCOLON_PAT,
            _ATTR_FALLBACK_PAT,
            _PUNCT_PAT,
        )
    )
)

# Mode 3: String-emitting without attribute collapsing or `::` coalescing (`check_cli_mldsa_cfg.py`).
_FAST_STRING_RE = re.compile(
    "|".join(
        (
            _WS_PAT,
            _LCOMMENT_PAT,
            _BCOMMENT_PAT,
            _RAWSTR_CAPTURE_PAT,
            _STR_PAT,
            _CHAR_PAT,
            _IDENT_PAT,
            _STR_FALLBACK_PAT,
            _PUNCT_PAT,
        )
    )
)

# Structural fast path for `check_visibility_ratchet.py` (`pub`-item collection with lazy `pub` line numbers).
_STRUCTURAL_TOKEN_RE = re.compile(
    "|".join(
        (
            r"//[^\n]*",
            _BCOMMENT_PAT,
            r'[bc]?r(#*)"[\s\S]*?"\1',
            r'[bc]?"(?:\\[\s\S]|[^"\\])*"',
            r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])'",
            r"#!\[[^\[\]]*\]",
            _ATTR_PAT,
            _IDENT_PAT,
            r"(?P<punct>[{}()\[\];,])",
            _ATTR_FALLBACK_PAT,
        )
    )
)

# Lightweight inline-test module scanner regexes for `check_file_size_ratchet.py`.
# Byte/C literal prefixes (`b`/`c`) are skipped as non-matching characters before `"`, `r`, or `'`.
_INLINE_TEST_RAWSTR_PAT = r'r(?P<hashes>#*)"[\s\S]*?"(?P=hashes)'
_INLINE_TEST_STR_PAT = r'"[^"\\]*(?:\\[\s\S][^"\\]*)*"'
_INLINE_TEST_CHAR_PAT = r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\n])|[^\\\n'])'"

_INLINE_TEST_SCAN_RE = re.compile(
    "|".join(
        (
            r"//[^\n]*",
            _BCOMMENT_PAT,
            _INLINE_TEST_RAWSTR_PAT,
            _INLINE_TEST_STR_PAT,
            _INLINE_TEST_CHAR_PAT,
            r"#!\[[^\[\]]*\]",
            _ATTR_PAT,
            _ATTR_FALLBACK_PAT,
        )
    )
)

_INLINE_TEST_HEADER_RE = re.compile(
    "|".join(
        (
            r"[ \t\r\n]+",
            r"//[^\n]*",
            _BCOMMENT_PAT,
            r"#!\[[^\[\]]*\]",
            _ATTR_PAT,
            _IDENT_PAT,
            r"(?P<punct>[(){};])",
            _ATTR_FALLBACK_PAT,
        )
    )
)

_PAREN_SCAN_RE = re.compile(
    "|".join(
        (
            r"//[^\n]*",
            _BCOMMENT_PAT,
            _INLINE_TEST_RAWSTR_PAT,
            _INLINE_TEST_STR_PAT,
            _INLINE_TEST_CHAR_PAT,
            r"#!\[[^\[\]]*\]",
            r"#\[[^\[\]]*\]",
            _ATTR_FALLBACK_PAT,
            r"(?P<delim>[()])",
        )
    )
)

_BRACE_SCAN_RE = re.compile(
    "|".join(
        (
            r"//[^\n]*",
            _BCOMMENT_PAT,
            _INLINE_TEST_RAWSTR_PAT,
            _INLINE_TEST_STR_PAT,
            _INLINE_TEST_CHAR_PAT,
            r"#!\[[^\[\]]*\]",
            r"#\[[^\[\]]*\]",
            _ATTR_FALLBACK_PAT,
            r"(?P<delim>[{}])",
        )
    )
)


def _tokenize_rust_fallback(
    source: str,
    *,
    skip_inner_attrs: bool = False,
    emit_attrs: bool = True,
    emit_strings: bool = False,
    coalesce_double_colon: bool = True,
) -> list[tuple[str, str, int]]:
    """Exact character-by-character fallback for nested comments or bracketed attributes."""
    tokens: list[tuple[str, str, int]] = []
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        # Whitespace
        if ch in " \t\r\n":
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Line comment: // ... \n
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "\n":
                    line += 1
                    i += 1
                elif source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = 0
        if ch == "r":
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and source[i + 1] == "r":
            raw_prefix = 2
        if raw_prefix:
            j = i + raw_prefix
            hashes = 0
            while j < n and source[j] == "#":
                hashes += 1
                j += 1
            if j < n and source[j] == '"':
                start_line = line
                i = j + 1
                end_seq = '"' + ("#" * hashes)
                if emit_strings:
                    buf: list[str] = []
                    while i < n:
                        if source.startswith(end_seq, i):
                            i += len(end_seq)
                            break
                        if source[i] == "\n":
                            line += 1
                        buf.append(source[i])
                        i += 1
                    tokens.append(("STRING", "".join(buf), start_line))
                else:
                    while i < n:
                        if source.startswith(end_seq, i):
                            i += len(end_seq)
                            break
                        if source[i] == "\n":
                            line += 1
                        i += 1
                continue

        # Byte/C string literal or normal string literal
        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            start_line = line
            i += 1 if ch == '"' else 2
            if emit_strings:
                buf = []
                while i < n:
                    c = source[i]
                    if c == "\\":
                        if i + 1 < n:
                            nxt = source[i + 1]
                            if nxt == "\n":
                                line += 1
                            buf.append(nxt)
                            i += 2
                        else:
                            i += 1
                        continue
                    if c == '"':
                        i += 1
                        break
                    if c == "\n":
                        line += 1
                    buf.append(c)
                    i += 1
                tokens.append(("STRING", "".join(buf), start_line))
            else:
                while i < n:
                    if source[i] == "\\":
                        if i + 1 < n and source[i + 1] == "\n":
                            line += 1
                        i += 2
                        continue
                    if source[i] == '"':
                        i += 1
                        break
                    if source[i] == "\n":
                        line += 1
                    i += 1
            continue

        # Byte/char literal (distinguish from lifetimes like `'a` or `'static`)
        if ch == "'" or (ch == "b" and i + 1 < n and source[i + 1] == "'"):
            start = i + (1 if ch == "'" else 2)
            if start < n:
                if source[start] == "\\":
                    j = start + 2
                    while j < n and source[j] not in ("'", "\n"):
                        j += 1
                    if j < n and source[j] == "'":
                        i = j + 1
                        continue
                elif start + 1 < n and source[start] != "\n" and source[start + 1] == "'":
                    i = start + 2
                    continue

        # Inner attribute `#![...]`
        if (skip_inner_attrs or emit_attrs) and ch == "#" and i + 2 < n and source[i + 1] == "!" and source[i + 2] == "[":
            attr_line = line
            i += 3
            depth = 1
            if skip_inner_attrs:
                while i < n and depth > 0:
                    if source[i] == "\n":
                        line += 1
                    elif source[i] == "[":
                        depth += 1
                    elif source[i] == "]":
                        depth -= 1
                    i += 1
            else:
                buf = []
                while i < n and depth > 0:
                    c = source[i]
                    if c == "\n":
                        line += 1
                    if c == "[":
                        depth += 1
                        buf.append(c)
                    elif c == "]":
                        depth -= 1
                        if depth > 0:
                            buf.append(c)
                    else:
                        buf.append(c)
                    i += 1
                tokens.append(("INNER_ATTR", "".join(buf).strip(), attr_line))
            continue

        # Outer attribute `#[...]`
        if emit_attrs and ch == "#" and i + 1 < n and source[i + 1] == "[":
            attr_line = line
            i += 2
            depth = 1
            buf = []
            while i < n and depth > 0:
                c = source[i]
                if c == "\n":
                    line += 1
                if c == "[":
                    depth += 1
                    buf.append(c)
                elif c == "]":
                    depth -= 1
                    if depth > 0:
                        buf.append(c)
                else:
                    buf.append(c)
                i += 1
            tokens.append(("ATTR", "".join(buf).strip(), attr_line))
            continue

        # Identifiers / keywords
        if ch.isalpha() or ch == "_":
            start_line = line
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(("IDENT", source[i:j], start_line))
            i = j
            continue

        # Double-colon punctuation
        if coalesce_double_colon and ch == ":" and i + 1 < n and source[i + 1] == ":":
            tokens.append(("PUNCT", "::", line))
            i += 2
            continue

        tokens.append(("PUNCT", ch, line))
        i += 1

    return tokens


def tokenize_rust(
    source: str,
    *,
    skip_inner_attrs: bool = False,
    emit_attrs: bool = True,
    emit_strings: bool = False,
    coalesce_double_colon: bool = True,
) -> list[tuple[str, str, int]]:
    """Tokenize Rust source using precompiled regex fast paths with exact fallback.

    Returns a list of `(kind, value, lineno)` tuples.
    """
    if emit_attrs and not emit_strings and coalesce_double_colon:
        pattern = _FAST_ATTR_SKIP_INNER_RE if skip_inner_attrs else _FAST_ATTR_EMIT_INNER_RE
        tokens: list[tuple[str, str, int]] = []
        append = tokens.append
        line = 1
        for match in pattern.finditer(source):
            kind = match.lastgroup
            if kind == "ident":
                append(("IDENT", match.group(0), line))
            elif kind == "punct":
                append(("PUNCT", match.group(0), line))
            elif kind == "dcolon":
                append(("PUNCT", "::", line))
            elif kind == "ws":
                text = match.group(0)
                if "\n" in text:
                    line += text.count("\n")
            elif kind == "inner_attr":
                text = match.group(0)
                append(("INNER_ATTR", text[3:-1].strip(), line))
                if "\n" in text:
                    line += text.count("\n")
            elif kind == "attr":
                text = match.group(0)
                append(("ATTR", text[2:-1].strip(), line))
                if "\n" in text:
                    line += text.count("\n")
            elif kind == "bcomment":
                text = match.group(0)
                if "/*" in text[2:]:
                    return _tokenize_rust_fallback(
                        source,
                        skip_inner_attrs=skip_inner_attrs,
                        emit_attrs=emit_attrs,
                        emit_strings=emit_strings,
                        coalesce_double_colon=coalesce_double_colon,
                    )
                if "\n" in text:
                    line += text.count("\n")
            elif kind == "fallback":
                return _tokenize_rust_fallback(
                    source,
                    skip_inner_attrs=skip_inner_attrs,
                    emit_attrs=emit_attrs,
                    emit_strings=emit_strings,
                    coalesce_double_colon=coalesce_double_colon,
                )
            elif kind == "lcomment" or kind == "char":
                continue
            else:
                text = match.group(0)
                if "\n" in text:
                    line += text.count("\n")
        return tokens

    if not skip_inner_attrs and not emit_attrs and emit_strings and not coalesce_double_colon:
        tokens = []
        append = tokens.append
        line = 1
        for match in _FAST_STRING_RE.finditer(source):
            kind = match.lastgroup
            if kind == "ident":
                append(("IDENT", match.group(0), line))
            elif kind == "punct":
                append(("PUNCT", match.group(0), line))
            elif kind == "ws":
                text = match.group(0)
                if "\n" in text:
                    line += text.count("\n")
            elif kind == "str":
                text = match.group(0)
                inner = text[1:-1] if text[0] == '"' else text[2:-1]
                value = _UNESCAPE_RE.sub(r"\1", inner) if "\\" in inner else inner
                append(("STRING", value, line))
                if "\n" in inner:
                    line += inner.count("\n")
            elif kind == "rawstr":
                body = match.group("rawbody")
                append(("STRING", body, line))
                if "\n" in body:
                    line += body.count("\n")
            elif kind == "bcomment":
                text = match.group(0)
                if "/*" in text[2:]:
                    return _tokenize_rust_fallback(
                        source,
                        skip_inner_attrs=False,
                        emit_attrs=False,
                        emit_strings=True,
                        coalesce_double_colon=False,
                    )
                if "\n" in text:
                    line += text.count("\n")
            elif kind == "fallback":
                return _tokenize_rust_fallback(
                    source,
                    skip_inner_attrs=False,
                    emit_attrs=False,
                    emit_strings=True,
                    coalesce_double_colon=False,
                )
            elif kind == "lcomment" or kind == "char":
                continue
        return tokens

    return _tokenize_rust_fallback(
        source,
        skip_inner_attrs=skip_inner_attrs,
        emit_attrs=emit_attrs,
        emit_strings=emit_strings,
        coalesce_double_colon=coalesce_double_colon,
    )


def tokenize_rust_structural(source: str) -> list[tuple[str, str, int]]:
    """Tokenize only structural tokens needed for `pub`-item collection with lazy `pub` line numbers."""
    tokens: list[tuple[str, str, int]] = []
    append = tokens.append
    for match in _STRUCTURAL_TOKEN_RE.finditer(source):
        kind = match.lastgroup
        if kind is None:
            continue
        if kind == "ident":
            text = match.group(0)
            append(("IDENT", text, source.count("\n", 0, match.start()) + 1 if text == "pub" else 0))
        elif kind == "punct":
            append(("PUNCT", match.group(0), 0))
        elif kind == "attr":
            append(("ATTR", match.group(0)[2:-1].strip(), 0))
        elif kind == "bcomment":
            if "/*" in match.group(0)[2:]:
                return _tokenize_rust_fallback(
                    source,
                    skip_inner_attrs=True,
                    emit_attrs=True,
                    emit_strings=False,
                    coalesce_double_colon=True,
                )
        elif kind == "fallback":
            return _tokenize_rust_fallback(
                source,
                skip_inner_attrs=True,
                emit_attrs=True,
                emit_strings=False,
                coalesce_double_colon=True,
            )
    return tokens


def _find_inline_test_module_spans_from_tokens(
    tokens: list[tuple[str, str, int]],
    test_cfg_re: re.Pattern[str],
) -> list[tuple[int, int]]:
    """Locate inclusive `(start_line, end_line)` spans for inline test modules from tokens."""
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(tokens)
    while i < n:
        if tokens[i][0] == "ATTR":
            test_attr_line: int | None = None
            while i < n and tokens[i][0] == "ATTR":
                if test_attr_line is None and test_cfg_re.match(tokens[i][1]):
                    test_attr_line = tokens[i][2]
                i += 1
            if test_attr_line is not None and i < n:
                j = i
                if tokens[j][0] == "IDENT" and tokens[j][1] == "pub":
                    j += 1
                    if j < n and tokens[j][0] == "PUNCT" and tokens[j][1] == "(":
                        j = skip_balanced(tokens, j, "(", ")")
                if (
                    j + 2 < n
                    and tokens[j][0] == "IDENT"
                    and tokens[j][1] == "mod"
                    and tokens[j + 1][0] == "IDENT"
                    and tokens[j + 2][0] == "PUNCT"
                    and tokens[j + 2][1] == "{"
                ):
                    end_idx = skip_balanced(tokens, j + 2, "{", "}")
                    end_line = tokens[end_idx - 1][2]
                    spans.append((test_attr_line, end_line))
                    i = end_idx
                    continue
            continue
        i += 1
    return spans


def _next_inline_test_header_token(
    source: str,
    pos: int,
) -> tuple[str, str, int, int] | None:
    """Return the next header token `(kind, text, start, end)` at `pos`, or None."""
    n = len(source)
    while pos < n:
        match = _INLINE_TEST_HEADER_RE.match(source, pos)
        if match is None:
            return None
        end = match.end()
        kind = match.lastgroup
        if kind is None:
            pos = end
            continue
        if kind == "bcomment":
            if "/*" in match.group(0)[2:]:
                return ("fallback", "", match.start(), end)
            pos = end
            continue
        return (kind, match.group(0), match.start(), end)
    return None


def _scan_balanced_delim(
    source: str,
    pos: int,
    pattern: re.Pattern[str],
    open_ch: str,
) -> tuple[int, int] | None:
    """Scan past a balanced delimiter pair starting after `open_ch`.

    Returns `(close_start, close_end)` or `None` if fallback is required
    (nested block comment, bracketed attribute fallback, or unclosed delimiter).
    """
    depth = 1
    while True:
        match = pattern.search(source, pos)
        if match is None:
            return None
        pos = match.end()
        kind = match.lastgroup
        if kind == "delim":
            if source[match.start()] == open_ch:
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    return (match.start(), pos)
        elif kind == "bcomment":
            if "/*" in match.group(0)[2:]:
                return None
        elif kind == "fallback":
            return None


def find_inline_test_module_spans(
    source: str,
    test_cfg_re: re.Pattern[str],
) -> list[tuple[int, int]]:
    """Locate inclusive `(start_line, end_line)` spans for inline `#[cfg(test)] mod <name> { ... }` blocks.

    Uses a lightweight regex scan that skips comments, strings, raw strings, char literals,
    and inner attributes in C without building a full token list, falling back to
    `_tokenize_rust_fallback` on nested block comments, bracketed attributes, or unclosed delimiters.
    """
    def _fallback() -> list[tuple[int, int]]:
        tokens = _tokenize_rust_fallback(
            source,
            skip_inner_attrs=True,
            emit_attrs=True,
            emit_strings=False,
            coalesce_double_colon=True,
        )
        return _find_inline_test_module_spans_from_tokens(tokens, test_cfg_re)

    spans: list[tuple[int, int]] = []
    pos = 0
    n = len(source)
    while pos < n:
        match = _INLINE_TEST_SCAN_RE.search(source, pos)
        if match is None:
            break
        pos = match.end()
        kind = match.lastgroup
        if kind == "bcomment":
            if "/*" in match.group(0)[2:]:
                return _fallback()
            continue
        if kind == "fallback":
            return _fallback()
        if kind != "attr":
            continue

        attr_body = match.group(0)[2:-1].strip()
        if not test_cfg_re.match(attr_body):
            continue

        test_attr_start = match.start()
        after_attrs_pos = pos

        # Consume any immediately following outer attributes.
        tok = _next_inline_test_header_token(source, pos)
        while tok is not None and tok[0] == "attr":
            after_attrs_pos = tok[3]
            tok = _next_inline_test_header_token(source, after_attrs_pos)

        if tok is None:
            pos = after_attrs_pos
            continue
        if tok[0] == "fallback":
            return _fallback()

        # Optional `pub` or `pub(...)`.
        if tok[0] == "ident" and tok[1] == "pub":
            tok = _next_inline_test_header_token(source, tok[3])
            if tok is None:
                pos = after_attrs_pos
                continue
            if tok[0] == "fallback":
                return _fallback()
            if tok[0] == "punct" and tok[1] == "(":
                paren_span = _scan_balanced_delim(source, tok[3], _PAREN_SCAN_RE, "(")
                if paren_span is None:
                    return _fallback()
                tok = _next_inline_test_header_token(source, paren_span[1])
                if tok is None:
                    pos = after_attrs_pos
                    continue
                if tok[0] == "fallback":
                    return _fallback()

        # Expect `mod <ident> {`.
        if tok[0] != "ident" or tok[1] != "mod":
            pos = after_attrs_pos
            continue
        tok = _next_inline_test_header_token(source, tok[3])
        if tok is None:
            pos = after_attrs_pos
            continue
        if tok[0] == "fallback":
            return _fallback()
        if tok[0] != "ident":
            pos = after_attrs_pos
            continue
        tok = _next_inline_test_header_token(source, tok[3])
        if tok is None:
            pos = after_attrs_pos
            continue
        if tok[0] == "fallback":
            return _fallback()
        if tok[0] != "punct" or tok[1] != "{":
            pos = after_attrs_pos
            continue

        brace_span = _scan_balanced_delim(source, tok[3], _BRACE_SCAN_RE, "{")
        if brace_span is None:
            return _fallback()

        start_line = source.count("\n", 0, test_attr_start) + 1
        end_line = start_line + source.count("\n", test_attr_start, brace_span[0])
        spans.append((start_line, end_line))
        pos = brace_span[1]

    return spans


def skip_balanced(
    tokens: list[tuple[str, str, int]], idx: int, open_ch: str, close_ch: str
) -> int:
    """Advance past a balanced delimiter pair starting at `idx`."""
    depth = 1
    idx += 1
    n = len(tokens)
    while idx < n and depth > 0:
        tok = tokens[idx]
        if tok[0] == "PUNCT":
            v = tok[1]
            if v == open_ch:
                depth += 1
            elif v == close_ch:
                depth -= 1
        idx += 1
    return idx


def skip_item(tokens: list[tuple[str, str, int]], idx: int) -> int:
    """Skip one Rust item (either `;`-terminated or `{...}`-bodied)."""
    n = len(tokens)
    while idx < n and tokens[idx][0] == "ATTR":
        idx += 1
    while idx < n:
        kind, val, _ = tokens[idx]
        if kind == "PUNCT":
            if val == ";":
                return idx + 1
            if val == "{":
                return skip_balanced(tokens, idx, "{", "}")
            if val == "(":
                idx = skip_balanced(tokens, idx, "(", ")")
                continue
            if val == "[":
                idx = skip_balanced(tokens, idx, "[", "]")
                continue
        idx += 1
    return idx
