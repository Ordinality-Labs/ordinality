#!/usr/bin/env python3
"""Verify Rust wildcard import hygiene across production and test targets.

Usage:
    python3 scripts/check-wildcard-reexports.py [path ...]

Defaults to scanning `crates/` and `sidecars/` relative to the Ordinality repository root.
- Production source outside `#[cfg(test)]` / `#![cfg(test)]`: disallows all
  wildcard `use ...::*` and `pub use ...::*` imports.
- Test targets (`tests/`, `tests.rs`, `*_tests.rs`, and `#[cfg(test)]` /
  `#![cfg(test)]` items): disallows all wildcard `use` / `pub use` imports
  except `use super::*;` and `use proptest::prelude::*;`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from scripts.rust_lexer import (
    skip_balanced,
    skip_item,
    tokenize_rust as _shared_tokenize_rust,
)

ROOT = Path(__file__).resolve().parents[1]
RECEIPT_SCHEMA_VERSION = 1
TEST_CFG_RE = re.compile(r"^cfg\s*\(\s*(?:test|all\s*\(\s*test\b)")
TEST_ALLOWED_WILDCARDS = frozenset({"super::*", "proptest::prelude::*"})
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
# Conservative glob pre-filter: matches `::` followed by optional whitespace /
# line comments and either `*` or `/*` (delegating block comments to
# tokenize_rust). Starts with literal `::` for fast prefix scanning.
GLOB_CANDIDATE_RE = re.compile(rf"::{_LINE_WS}(?:\*|/\*)")
STANDALONE_ALLOWLISTED_USE_RE = re.compile(
    r"^use[ \t]+(?:super|proptest::prelude)::\*;$"
)


def _write_receipt(receipt_path: Path, payload: dict[str, object]) -> None:
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = receipt_path.with_name(f".{receipt_path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, receipt_path)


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


def has_wildcard_candidate(source: str, *, in_test: bool) -> bool:
    """Return True if raw Rust source could contain a disallowed wildcard import."""
    if "*" not in source or "use" not in source or "::" not in source:
        return False
    if has_wildcard_reexport_candidate(source):
        return True
    for match in GLOB_CANDIDATE_RE.finditer(source):
        if not in_test:
            return True
        matched = match.group(0)
        if matched.endswith("/*") or "\n" in matched:
            return True
        line_start = source.rfind("\n", 0, match.start()) + 1
        line_end = source.find("\n", match.end())
        line = source[line_start : len(source) if line_end == -1 else line_end].strip()
        if not STANDALONE_ALLOWLISTED_USE_RE.match(line):
            return True
    return False


def _rel_to_root(path: Path) -> Path:
    try:
        return path.relative_to(ROOT)
    except ValueError:
        try:
            return path.resolve().relative_to(ROOT)
        except ValueError:
            return path


def is_test_source(path: Path, rel: Path | None = None) -> bool:
    """Return True if the path is a dedicated Rust test file or under tests/."""
    if path.name == "tests.rs" or path.name.endswith("_tests.rs"):
        return True
    rel_parts = (rel if rel is not None else _rel_to_root(path)).parts
    return "tests" in rel_parts


def iter_rust_files(targets: list[Path]) -> list[Path]:
    """Collect Rust files from CLI targets or default `crates/` and `sidecars/` trees."""
    files: list[Path] = []
    if not targets:
        targets = [
            root_dir
            for root_dir in (ROOT / "crates", ROOT / "sidecars")
            if root_dir.is_dir()
        ]

    for target in targets:
        if target.is_file():
            if target.suffix == ".rs":
                files.append(target)
        elif target.is_dir():
            for child in sorted(target.rglob("*.rs")):
                if "target" in child.relative_to(target).parts:
                    continue
                if child.is_file():
                    files.append(child)
    return files


def tokenize_rust(source: str) -> list[tuple[str, str, int]]:
    """Tokenize Rust source while skipping comments and string/char literals.

    Returns a list of `(kind, value, lineno)` tuples where `kind` is one of:
    `IDENT`, `PUNCT`, `ATTR` (for outer `#[...]` attributes), or `INNER_ATTR`
    (for inner `#![...]` attributes).
    """
    return _shared_tokenize_rust(
        source,
        skip_inner_attrs=False,
        emit_attrs=True,
        emit_strings=False,
        coalesce_double_colon=True,
    )


def _scan_tokens(
    tokens: list[tuple[str, str, int]],
    rel: Path,
    *,
    in_test: bool,
) -> list[str]:
    """Scan a token slice for disallowed wildcard imports."""
    errors: list[str] = []
    i = 0
    n = len(tokens)
    brace_depth = 0
    while i < n:
        kind, val, lineno = tokens[i]

        # Inner `#![cfg(test)]` at top level of the current scope switches the
        # remainder of that scope to test rules.
        if not in_test and kind == "INNER_ATTR" and TEST_CFG_RE.match(val):
            if brace_depth == 0:
                in_test = True
            i += 1
            continue

        # Inspect `{ #![cfg(test)] ... }` module blocks in test context.
        if not in_test and kind == "PUNCT" and val == "{":
            j = i + 1
            has_inner_test_cfg = False
            while j < n and tokens[j][0] == "INNER_ATTR":
                if TEST_CFG_RE.match(tokens[j][1]):
                    has_inner_test_cfg = True
                j += 1
            if has_inner_test_cfg:
                block_end = skip_balanced(tokens, i, "{", "}")
                errors.extend(
                    _scan_tokens(tokens[i + 1 : block_end - 1], rel, in_test=True)
                )
                i = block_end
                continue
            brace_depth += 1
            i += 1
            continue

        if kind == "PUNCT" and val == "}" and brace_depth > 0:
            brace_depth -= 1
            i += 1
            continue

        # Inspect `#[cfg(test)]` items in test context instead of skipping them.
        if not in_test and kind == "ATTR" and TEST_CFG_RE.match(val):
            item_start = i + 1
            item_end = skip_item(tokens, item_start)
            errors.extend(_scan_tokens(tokens[item_start:item_end], rel, in_test=True))
            i = item_end
            continue

        is_pub = False
        use_idx = -1
        use_line = lineno

        if kind == "IDENT" and val == "pub":
            j = i + 1
            # Optional visibility restriction: pub(crate), pub(super), pub(in ...)
            if j < n and tokens[j] == ("PUNCT", "(", tokens[j][2]):
                j = skip_balanced(tokens, j, "(", ")")
            if j < n and tokens[j][0] == "IDENT" and tokens[j][1] == "use":
                is_pub = True
                use_idx = j
        elif kind == "IDENT" and val == "use":
            # Avoid false positives on `::use` (not valid Rust, defensive check).
            if i == 0 or not (tokens[i - 1][0] == "PUNCT" and tokens[i - 1][1] == "::"):
                use_idx = i

        if use_idx >= 0:
            k = use_idx + 1
            has_wildcard = False
            stmt_parts: list[str] = []
            while k < n and not (tokens[k][0] == "PUNCT" and tokens[k][1] == ";"):
                if (
                    tokens[k][0] == "PUNCT"
                    and tokens[k][1] == "*"
                    and k > use_idx + 1
                    and tokens[k - 1][0] == "PUNCT"
                    and tokens[k - 1][1] == "::"
                ):
                    has_wildcard = True
                stmt_parts.append(tokens[k][1])
                k += 1
            if has_wildcard:
                snippet = " ".join(stmt_parts).replace(" :: ", "::")
                if not in_test:
                    if is_pub:
                        errors.append(
                            f"{rel}:{use_line}: wildcard re-export `pub use {snippet};` is "
                            "disallowed in production code (use explicit named re-exports "
                            "or a direct module alias)"
                        )
                    else:
                        errors.append(
                            f"{rel}:{use_line}: wildcard import `use {snippet};` is "
                            "disallowed in production code (use explicit named imports)"
                        )
                elif is_pub or snippet not in TEST_ALLOWED_WILDCARDS:
                    prefix = "pub " if is_pub else ""
                    errors.append(
                        f"{rel}:{use_line}: wildcard import `{prefix}use {snippet};` is "
                        "disallowed in test code (only `use super::*;` and "
                        "`use proptest::prelude::*;` are allowlisted; use explicit named imports)"
                    )
            i = k + 1
            continue

        i += 1

    return errors


def check_file(path: Path) -> list[str]:
    """Return a list of error strings for disallowed wildcard imports in `path`."""
    rel = _rel_to_root(path)

    source = path.read_text(encoding="utf-8")
    in_test = is_test_source(path, rel)
    if not has_wildcard_candidate(source, in_test=in_test):
        return []
    tokens = tokenize_rust(source)
    return _scan_tokens(tokens, rel, in_test=in_test)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify Rust wildcard import hygiene across production and test targets."
    )
    parser.add_argument(
        "--receipt-path",
        type=Path,
        default=None,
        help="Write a JSON pass receipt after a clean full-repo scan.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional files or directories to scan (defaults to crates/ and sidecars/).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    parsed = _parse_args(argv)
    receipt_path: Path | None = parsed.receipt_path
    if receipt_path is not None:
        if parsed.paths:
            print(
                "ERROR: --receipt-path cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        if receipt_path.exists():
            receipt_path.unlink()

    targets = [Path(arg) for arg in parsed.paths]
    files = iter_rust_files(targets)

    all_errors: list[str] = []
    for path in files:
        all_errors.extend(check_file(path))

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if receipt_path is not None:
        _write_receipt(
            receipt_path,
            {
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "status": "ok",
                "workspace_root": str(ROOT),
                "scanned_file_count": len(files),
            },
        )

    print(
        f"Wildcard import check passed (0 disallowed wildcard imports "
        f"across {len(files)} Rust source files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
