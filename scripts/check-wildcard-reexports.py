#!/usr/bin/env python3
"""Verify that production Rust source files contain no wildcard `pub use ...::*`
re-exports.

Usage:
    python3 scripts/check-wildcard-reexports.py [path ...]

Defaults to scanning `crates/*/src` relative to the Ordinality repository root.
Test-only files (`tests.rs` or files under a `tests/` directory) and items
gated by `#[cfg(test)]` are skipped. Clippy's `clippy::wildcard_imports` lint
ignores `pub use` globs, so this script closes that static-check gap.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST_CFG_RE = re.compile(r"^cfg\s*\(\s*(?:test|all\s*\(\s*test\b)")
_LINE_WS = r"\s*(?:(?://[^\n]*)\s*)*"
# Conservative pre-filter: matches `pub [ ( ... ) ] use` across whitespace and
# line comments, or any block/line comment inside or immediately after `pub` /
# `pub(...)` (delegating full tokenization to tokenize_rust). Starts with
# literal `pub` (no leading `\b`) so Python's C regex engine uses fast prefix
# scanning.
PUB_USE_CANDIDATE_RE = re.compile(
    rf"pub\b{_LINE_WS}(?:"
    rf"(?:\([^)]*\){_LINE_WS})?(?:use\b|/\*)"
    rf"|\([^)]*(?:/\*|//)"
    rf")"
)


def has_wildcard_reexport_candidate(source: str) -> bool:
    """Return True if raw Rust source could contain a wildcard `pub use` re-export."""
    if "*" not in source or "pub" not in source or "use" not in source:
        return False
    for match in PUB_USE_CANDIDATE_RE.finditer(source):
        if not match.group(0).endswith("use"):
            return True
        semi = source.find(";", match.end())
        stmt = source[match.end() :] if semi == -1 else source[match.end() : semi]
        if (
            "*" in stmt
            or "/*" in stmt
            or "//" in stmt
            or '"' in stmt
            or "'" in stmt
        ):
            return True
    return False


def is_test_source(path: Path) -> bool:
    """Return True if the path is a dedicated Rust test file or under tests/."""
    if path.name == "tests.rs":
        return True
    try:
        rel_parts = path.resolve().relative_to(ROOT).parts
    except ValueError:
        rel_parts = path.parts
    return "tests" in rel_parts


def iter_rust_files(targets: list[Path]) -> list[Path]:
    """Collect production Rust files from CLI targets or default crate src dirs."""
    files: list[Path] = []
    explicit_targets = bool(targets)
    if not targets:
        crates_dir = ROOT / "crates"
        if crates_dir.is_dir():
            targets = sorted(
                src_dir
                for crate_dir in crates_dir.iterdir()
                if crate_dir.is_dir()
                for src_dir in (crate_dir / "src",)
                if src_dir.is_dir()
            )

    for target in targets:
        if target.is_file():
            if target.suffix == ".rs" and (explicit_targets or not is_test_source(target)):
                files.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*.rs")):
                if child.is_file() and not is_test_source(child):
                    files.append(child)
    return files


def tokenize_rust(source: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source while skipping comments and string/char literals.

    Returns a list of `(kind, value, lineno)` tuples where `kind` is one of:
    `IDENT`, `PUNCT`, or `ATTR` (for outer `#[...]` attributes).
    """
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

        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comment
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
                i = j + 1
                end_seq = '"' + ("#" * hashes)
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
            i += 1 if ch == '"' else 2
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

        # Outer attribute `#[...]`
        if ch == "#" and i + 1 < n and source[i + 1] == "[":
            attr_line = line
            i += 2
            depth = 1
            buf: list[str] = []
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
        if ch == ":" and i + 1 < n and source[i + 1] == ":":
            tokens.append(("PUNCT", "::", line))
            i += 2
            continue

        tokens.append(("PUNCT", ch, line))
        i += 1

    return tokens


def skip_balanced(tokens: list[tuple[str, str, int]], idx: int, open_ch: str, close_ch: str) -> int:
    """Advance past a balanced delimiter pair starting at `idx`."""
    depth = 1
    idx += 1
    while idx < len(tokens) and depth > 0:
        if tokens[idx][0] == "PUNCT":
            if tokens[idx][1] == open_ch:
                depth += 1
            elif tokens[idx][1] == close_ch:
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


def check_file(path: Path) -> list[str]:
    """Return a list of error strings for wildcard `pub use` statements in `path`."""
    try:
        rel = path.resolve().relative_to(ROOT)
    except ValueError:
        rel = path

    source = path.read_text(encoding="utf-8")
    if not has_wildcard_reexport_candidate(source):
        return []
    tokens = tokenize_rust(source)
    errors: list[str] = []

    i = 0
    n = len(tokens)
    while i < n:
        kind, val, lineno = tokens[i]

        # Skip any item annotated with `#[cfg(test)]`
        if kind == "ATTR" and TEST_CFG_RE.match(val):
            i = skip_item(tokens, i + 1)
            continue

        if kind == "IDENT" and val == "pub":
            j = i + 1
            # Optional visibility restriction: pub(crate), pub(super), pub(in ...)
            if j < n and tokens[j] == ("PUNCT", "(", tokens[j][2]):
                j = skip_balanced(tokens, j, "(", ")")
            if j < n and tokens[j][0] == "IDENT" and tokens[j][1] == "use":
                use_line = lineno
                k = j + 1
                has_wildcard = False
                stmt_parts: list[str] = []
                while k < n and not (tokens[k][0] == "PUNCT" and tokens[k][1] == ";"):
                    if (
                        tokens[k][0] == "PUNCT"
                        and tokens[k][1] == "*"
                        and k > j + 1
                        and tokens[k - 1][0] == "PUNCT"
                        and tokens[k - 1][1] == "::"
                    ):
                        has_wildcard = True
                    stmt_parts.append(tokens[k][1])
                    k += 1
                if has_wildcard:
                    snippet = " ".join(stmt_parts).replace(" :: ", "::")
                    errors.append(
                        f"{rel}:{use_line}: wildcard re-export `pub use {snippet};` is "
                        "disallowed in production code (use explicit named re-exports "
                        "or a direct module alias)"
                    )
                i = k + 1
                continue

        i += 1

    return errors


def main(argv: list[str]) -> int:
    targets = [Path(arg) for arg in argv]
    files = iter_rust_files(targets)

    all_errors: list[str] = []
    for path in files:
        all_errors.extend(check_file(path))

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"Wildcard re-export check passed (0 wildcard `pub use` statements "
        f"across {len(files)} Rust source files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
