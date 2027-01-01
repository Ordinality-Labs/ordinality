#!/usr/bin/env python3
"""Verify Rust wildcard import hygiene across production and test targets.

Usage:
    python3 scripts/check-wildcard-reexports.py [path ...]
    python3 scripts/check-wildcard-reexports.py --check-slack
    python3 scripts/check-wildcard-reexports.py --tighten-baseline
    python3 scripts/check-wildcard-reexports.py --write-baseline

Defaults to scanning `crates/` and `sidecars/` relative to the Ordinality
repository root.
- Production source outside `#[cfg(test)]` / `#![cfg(test)]`: disallows all
  wildcard `use ...::*` and `pub use ...::*` imports.
- Test targets (`tests/`, `tests.rs`, `*_tests.rs`, and `#[cfg(test)]` /
  `#![cfg(test)]` items): disallows all wildcard `pub use` imports and all
  wildcard `use` imports except `use super::*;` and `use proptest::prelude::*;`,
  which are capped per file by `scripts/wildcard-ratchet-baseline.json`
  (unbaselined files have a budget of 0).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

try:
    from scripts.guard_git import read_commit_blob, read_commit_blobs_batch, resolve_comparison_ref
    from scripts.rust_lexer import skip_balanced, skip_item, tokenize_rust as _shared_tokenize_rust
except ModuleNotFoundError:
    from guard_git import read_commit_blob, read_commit_blobs_batch, resolve_comparison_ref
    from rust_lexer import skip_balanced, skip_item, tokenize_rust as _shared_tokenize_rust

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "scripts" / "wildcard-ratchet-baseline.json"
DEFAULT_SCAN_ROOTS = ("crates", "sidecars")
SKIP_DIRS = frozenset({".git", "target", "__pycache__", ".venv", "venv", "node_modules"})
TS_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
TS_JS_SKIP_DIRS = SKIP_DIRS | frozenset({"out", "out-test", "dist", "build", "coverage", ".opencode", ".pi", "prototypes"})
TS_JS_STRIP_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|`(?:\\.|[^`\\])*`|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
)
TS_JS_WILDCARD_EXPORT_RE = re.compile(
    r"\bexport\s+(?:type\s+)?\*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s+from\b"
)
RECEIPT_SCHEMA_VERSION = 1
BASELINE_SCHEMA_VERSION = 1
TEST_CFG_RE = re.compile(r"^cfg\s*\(\s*(?:test|all\s*\(\s*test\b)")
TEST_ALLOWED_WILDCARDS = frozenset({"super::*", "proptest::prelude::*"})
TIGHTEN_HINT = (
    "Run 'python3 scripts/check-wildcard-reexports.py --tighten-baseline' "
    "to lower caps and prune stale baseline entries."
)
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


@dataclass
class FileScanResult:
    errors: list[str] = field(default_factory=list)
    test_wildcards: list[tuple[int, str]] = field(default_factory=list)

    @property
    def test_wildcard_count(self) -> int:
        return len(self.test_wildcards)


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


def has_wildcard_candidate(source: str, *, in_test: bool = False) -> bool:
    """Return True if raw Rust source could contain any wildcard import or re-export."""
    _ = in_test
    if "*" not in source or "use" not in source or "::" not in source:
        return False
    if has_wildcard_reexport_candidate(source):
        return True
    return GLOB_CANDIDATE_RE.search(source) is not None


def _rel_to_root(path: Path, root: Path | None = None) -> Path:
    base = ROOT if root is None else root
    try:
        return path.relative_to(base)
    except ValueError:
        try:
            return path.resolve().relative_to(base.resolve())
        except ValueError:
            return path


def _try_rel_posix(path: Path, root: Path) -> str | None:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        try:
            return path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return None


def is_test_source(path: Path, rel: Path | None = None) -> bool:
    """Return True if the path is a dedicated Rust test file or under tests/."""
    if path.name == "tests.rs" or path.name.endswith("_tests.rs"):
        return True
    rel_parts = (rel if rel is not None else _rel_to_root(path)).parts
    return "tests" in rel_parts


def iter_rust_files(targets: list[Path], *, root: Path | None = None) -> list[Path]:
    """Collect Rust files from CLI targets or default `crates/` and `sidecars/` trees."""
    base_root = ROOT if root is None else root
    resolved_targets: list[Path] = []
    if not targets:
        for top in DEFAULT_SCAN_ROOTS:
            scan_dir = base_root / top
            if scan_dir.is_dir():
                resolved_targets.append(scan_dir)
    else:
        for target in targets:
            if target.is_absolute() or target.exists():
                resolved_targets.append(target)
            else:
                rooted = base_root / target
                if rooted.exists():
                    resolved_targets.append(rooted)

    files: list[Path] = []
    seen: set[Path] = set()
    for target in resolved_targets:
        if target.is_file():
            if target.suffix == ".rs":
                key = target.resolve()
                if key not in seen:
                    seen.add(key)
                    files.append(target)
        elif target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                dir_path = Path(dirpath)
                for name in sorted(filenames):
                    if not name.endswith(".rs"):
                        continue
                    child = dir_path / name
                    if child.is_file():
                        key = child.resolve()
                        if key not in seen:
                            seen.add(key)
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
    test_wildcards: list[tuple[int, str]] | None = None,
) -> list[str]:
    """Scan a token slice for disallowed wildcard imports and collect allowlisted test wildcards."""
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
                    _scan_tokens(
                        tokens[i + 1 : block_end - 1],
                        rel,
                        in_test=True,
                        test_wildcards=test_wildcards,
                    )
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
            errors.extend(
                _scan_tokens(
                    tokens[item_start:item_end],
                    rel,
                    in_test=True,
                    test_wildcards=test_wildcards,
                )
            )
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
                elif test_wildcards is not None:
                    test_wildcards.append((use_line, snippet))
            i = k + 1
            continue

        i += 1

    return errors


def scan_source(source: str, rel: Path, *, in_test: bool) -> FileScanResult:
    """Scan Rust `source` for disallowed wildcard imports and allowlisted test wildcard imports."""
    if not has_wildcard_candidate(source, in_test=in_test):
        return FileScanResult()
    tokens = tokenize_rust(source)
    test_wildcards: list[tuple[int, str]] = []
    errors = _scan_tokens(tokens, rel, in_test=in_test, test_wildcards=test_wildcards)
    return FileScanResult(errors=errors, test_wildcards=test_wildcards)


def iter_ts_js_files(targets: list[Path], *, root: Path | None = None) -> list[Path]:
    """Collect searchable TypeScript/JavaScript files from CLI targets or the repo tree."""
    base_root = ROOT if root is None else root
    resolved_targets: list[Path] = [base_root] if not targets else [
        t if (t.is_absolute() or t.exists()) else (base_root / t)
        for t in targets
        if t.is_absolute() or t.exists() or (base_root / t).exists()
    ]
    files: list[Path] = []
    seen: set[Path] = set()
    for target in resolved_targets:
        if target.is_file():
            if target.suffix in TS_JS_EXTENSIONS:
                key = target.resolve()
                if key not in seen:
                    seen.add(key)
                    files.append(target)
        elif target.is_dir():
            for dirpath, dirnames, filenames in os.walk(target):
                dirnames[:] = sorted(d for d in dirnames if d not in TS_JS_SKIP_DIRS)
                dir_path = Path(dirpath)
                for name in sorted(filenames):
                    child = dir_path / name
                    if child.suffix in TS_JS_EXTENSIONS and child.is_file():
                        key = child.resolve()
                        if key not in seen:
                            seen.add(key)
                            files.append(child)
    return files


def scan_ts_js_file(path: Path, *, root: Path | None = None) -> list[str]:
    """Scan a TypeScript/JavaScript file for disallowed `export *` wildcard re-exports."""
    source = path.read_text(encoding="utf-8", errors="ignore")
    if "*" not in source or "export" not in source:
        return []
    stripped = TS_JS_STRIP_RE.sub(lambda m: "\n" * m.group(0).count("\n"), source)
    rel = _rel_to_root(path, root)
    errors: list[str] = []
    for match in TS_JS_WILDCARD_EXPORT_RE.finditer(stripped):
        lineno = stripped.count("\n", 0, match.start()) + 1
        errors.append(
            f"{rel}:{lineno}: wildcard re-export `export *` is disallowed in TypeScript/JavaScript "
            "(use explicit named `export` or `export type` declarations)"
        )
    return errors


def scan_file(path: Path, *, root: Path | None = None) -> FileScanResult:
    """Scan `path` for disallowed wildcard imports and allowlisted test wildcard imports."""
    rel = _rel_to_root(path, root)
    source = path.read_text(encoding="utf-8")
    return scan_source(source, rel, in_test=is_test_source(path, rel))


def check_file(path: Path) -> list[str]:
    """Return a list of error strings for disallowed wildcard imports in `path`."""
    if path.suffix in TS_JS_EXTENSIONS:
        return scan_ts_js_file(path)
    return scan_file(path).errors


def _parse_baseline(data: bytes, path: Path) -> dict[str, int]:
    """Parse per-file test wildcard ratchet baseline JSON bytes."""
    raw = json.loads(data)
    if not isinstance(raw, dict):
        raise ValueError(f"Baseline {path} must be a JSON object")
    files_raw = raw.get("files")
    if not isinstance(files_raw, dict):
        raise ValueError(f"Baseline {path} 'files' must be a JSON object")
    parsed: dict[str, int] = {}
    for rel, count in files_raw.items():
        if (
            not isinstance(rel, str)
            or not rel
            or not isinstance(count, int)
            or isinstance(count, bool)
            or count < 0
        ):
            raise ValueError(f"Invalid baseline entry in {path}: {rel!r}: {count!r}")
        parsed[rel] = count
    return parsed


def load_baseline(path: Path) -> dict[str, int]:
    """Load the per-file test wildcard ratchet baseline JSON."""
    return _parse_baseline(path.read_bytes(), path)


def _ratchet_caps(
    root: Path,
    baseline_path: Path,
    base_ref: str,
    baseline: dict[str, int],
    candidate_paths: set[str],
    *,
    explicit_base_ref: bool = True,
) -> tuple[dict[str, int], list[str]]:
    """Compute effective wildcard caps against `base_ref` and reject cap increases."""
    baseline_rel = baseline_path.relative_to(root).as_posix()
    prior_data = read_commit_blob(root, base_ref, baseline_rel)
    if prior_data is None:
        if explicit_base_ref:
            raise ValueError(f"Baseline {baseline_rel} not found at {base_ref}")
        return baseline.copy(), []
    prior = _parse_baseline(prior_data, baseline_path)
    cap_violations: list[str] = []
    for rel, cap in sorted(baseline.items()):
        if rel not in prior:
            cap_violations.append(
                f"{rel}: new wildcard baseline entry (cap {cap}) cannot be added relative to {base_ref}"
            )
        elif cap > prior[rel]:
            cap_violations.append(
                f"{rel}: wildcard baseline cap increased from {prior[rel]} to {cap} relative to {base_ref}"
            )
    effective = baseline.copy()
    compare_paths = sorted(rel for rel in candidate_paths if rel in baseline and rel in prior)
    if compare_paths:
        blobs = read_commit_blobs_batch(root, [(base_ref, rel) for rel in compare_paths])
        for rel in compare_paths:
            raw = blobs.get((base_ref, rel))
            if raw is None:
                base_count = 0
            else:
                source = raw.decode("utf-8", errors="surrogateescape")
                rel_path = Path(rel)
                base_count = scan_source(
                    source, rel_path, in_test=is_test_source(rel_path, rel_path)
                ).test_wildcard_count
            effective[rel] = min(effective[rel], base_count)
    return effective, cap_violations


def _save_baseline(baseline_path: Path, files: dict[str, int]) -> None:
    payload = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "files": dict(sorted(files.items())),
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def write_baseline(root: Path, baseline_path: Path) -> int:
    """Regenerate the baseline JSON from current test wildcard counts across crates/ and sidecars/."""
    entries: dict[str, int] = {}
    for path in iter_rust_files([], root=root):
        scan = scan_file(path, root=root)
        if scan.test_wildcard_count > 0:
            rel_posix = _try_rel_posix(path, root)
            if rel_posix is not None:
                entries[rel_posix] = scan.test_wildcard_count
    _save_baseline(baseline_path, entries)
    total_imports = sum(entries.values())
    print(
        f"Wrote wildcard ratchet baseline to {baseline_path} "
        f"({len(entries)} files; {total_imports} test wildcard imports)."
    )
    return 0


def tighten_baseline(root: Path, baseline_path: Path) -> int:
    """Lower existing baseline caps and prune stale/missing entries without ever raising caps or adding files."""
    existing = load_baseline(baseline_path)
    current_counts: dict[str, int] = {}
    for path in iter_rust_files([], root=root):
        rel_posix = _try_rel_posix(path, root)
        if rel_posix is not None:
            current_counts[rel_posix] = scan_file(path, root=root).test_wildcard_count

    updated: dict[str, int] = {}
    removed = 0
    lowered = 0
    slack_removed = 0
    for rel, cap in sorted(existing.items()):
        if rel not in current_counts:
            removed += 1
            continue
        actual = current_counts[rel]
        if actual <= 0:
            removed += 1
            slack_removed += cap
            continue
        new_cap = min(cap, actual)
        if new_cap < cap:
            lowered += 1
            slack_removed += cap - new_cap
        updated[rel] = new_cap

    _save_baseline(baseline_path, updated)
    print(
        f"Tightened wildcard ratchet baseline at {baseline_path}: "
        f"removed {removed} stale/missing entry(s), lowered {lowered} cap(s) "
        f"(-{slack_removed} slack wildcard import(s)); {len(updated)} file entries remain."
    )
    return 0


def _is_ci_env() -> bool:
    for var in ("CI", "GITHUB_ACTIONS"):
        val = os.environ.get(var, "").strip().lower()
        if val and val not in ("0", "false", "no"):
            return True
    return False


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify Rust wildcard import hygiene across production and test targets.")
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root to scan (defaults to repo root).")
    parser.add_argument("--baseline", type=Path, default=None, help="Path to baseline JSON (defaults to <root>/scripts/wildcard-ratchet-baseline.json).")
    parser.add_argument("--base-ref", help="Git comparison commit in --root (defaults to the merge base with origin/main or HEAD^1).")
    parser.add_argument("--check-slack", action="store_true", help="Fail if any baseline entry is missing, has 0 test wildcards, or has slack above --slack-tolerance.")
    parser.add_argument("--slack-tolerance", type=int, default=0, help="Maximum allowed unused slack per baseline entry when --check-slack is enabled (default: 0).")
    parser.add_argument("--tighten-baseline", action="store_true", help="Lower existing baseline caps and remove stale/missing entries without ever raising caps or adding files.")
    parser.add_argument("--write-baseline", action="store_true", help="Regenerate the baseline JSON from current test wildcard counts.")
    parser.add_argument("--receipt-path", type=Path, default=None, help="Write a JSON pass receipt after a clean full-repo scan.")
    parser.add_argument("paths", nargs="*", help="Optional files or directories to scan (defaults to crates/ and sidecars/).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    parsed = _parse_args(argv)
    root = parsed.root.resolve()
    baseline_path = (
        parsed.baseline.resolve()
        if parsed.baseline is not None
        else (root / "scripts" / "wildcard-ratchet-baseline.json")
    )
    receipt_path: Path | None = parsed.receipt_path

    if parsed.slack_tolerance < 0:
        print("ERROR: --slack-tolerance must be >= 0.", file=sys.stderr)
        return 2

    if parsed.slack_tolerance > 0 and _is_ci_env():
        print(
            "ERROR: non-zero --slack-tolerance is forbidden in CI invocations.",
            file=sys.stderr,
        )
        return 2

    if parsed.write_baseline and parsed.tighten_baseline:
        print(
            "ERROR: --write-baseline and --tighten-baseline cannot be combined.",
            file=sys.stderr,
        )
        return 2

    if parsed.base_ref is not None and (
        parsed.write_baseline or parsed.tighten_baseline or parsed.baseline is not None
    ):
        print(
            "ERROR: --base-ref cannot be combined with baseline overrides or writes.",
            file=sys.stderr,
        )
        return 2

    if receipt_path is not None:
        if parsed.paths or parsed.write_baseline or parsed.tighten_baseline:
            print(
                "ERROR: --receipt-path cannot be combined with explicit path arguments, "
                "--write-baseline, or --tighten-baseline.",
                file=sys.stderr,
            )
            return 2
        if receipt_path.exists():
            receipt_path.unlink()

    if parsed.write_baseline:
        if parsed.paths:
            print(
                "ERROR: --write-baseline cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        return write_baseline(root, baseline_path)

    if parsed.tighten_baseline:
        if parsed.paths:
            print(
                "ERROR: --tighten-baseline cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        if not baseline_path.is_file():
            print(
                f"ERROR: wildcard ratchet baseline not found: {baseline_path}",
                file=sys.stderr,
            )
            return 1
        try:
            return tighten_baseline(root, baseline_path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: failed to tighten wildcard ratchet baseline: {exc}", file=sys.stderr)
            return 1

    targets = [Path(arg) for arg in parsed.paths]
    if root == ROOT:
        files = iter_rust_files(targets)
        ts_js_files = iter_ts_js_files(targets)
    else:
        files = iter_rust_files(targets, root=root)
        ts_js_files = iter_ts_js_files(targets, root=root)

    baseline: dict[str, int] | None = None
    require_baseline = not targets or parsed.baseline is not None or parsed.check_slack
    if baseline_path.is_file():
        try:
            baseline = load_baseline(baseline_path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: failed to load wildcard ratchet baseline: {exc}", file=sys.stderr)
            return 1
    elif require_baseline:
        print(
            f"ERROR: wildcard ratchet baseline not found: {baseline_path}",
            file=sys.stderr,
        )
        return 1

    all_errors: list[str] = []
    slack_errors: list[str] = []
    scanned_counts: dict[str, int] = {}
    scanned_wildcards: dict[str, list[tuple[int, str]]] = {}
    ratcheted_files = 0
    total_test_wildcards = 0

    for ts_js_path in ts_js_files:
        all_errors.extend(scan_ts_js_file(ts_js_path, root=root))

    for path in files:
        scan = scan_file(path, root=root)
        all_errors.extend(scan.errors)
        rel_posix = _try_rel_posix(path, root)
        if rel_posix is None:
            continue
        count = scan.test_wildcard_count
        scanned_counts[rel_posix] = count
        if count > 0:
            scanned_wildcards[rel_posix] = scan.test_wildcards
        total_test_wildcards += count

    effective_baseline = baseline
    shallow = False
    if baseline is not None and (parsed.base_ref is not None or parsed.baseline is None):
        try:
            base_ref, shallow = resolve_comparison_ref(
                root, parsed.base_ref, label="wildcard ratchet"
            )
            if base_ref is not None:
                effective_baseline, cap_violations = _ratchet_caps(
                    root,
                    baseline_path,
                    base_ref,
                    baseline,
                    set(scanned_wildcards.keys()),
                    explicit_base_ref=parsed.base_ref is not None,
                )
                all_errors.extend(cap_violations)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: failed to run wildcard ratchet: {exc}", file=sys.stderr)
            return 1

    if effective_baseline is not None:
        for rel_posix, wildcards in scanned_wildcards.items():
            count = len(wildcards)
            if rel_posix not in effective_baseline:
                first_line = wildcards[0][0]
                snippets = ", ".join(f"`use {snip};`" for _, snip in wildcards[:3])
                all_errors.append(
                    f"{rel_posix}:{first_line}: {count} test wildcard import(s) ({snippets}) "
                    "in unbaselined file (budget 0; replace with explicit named imports)"
                )
            else:
                cap = effective_baseline[rel_posix]
                ratcheted_files += 1
                if count > cap:
                    first_line = wildcards[0][0]
                    all_errors.append(
                        f"{rel_posix}:{first_line}: {count} test wildcard import(s) exceeds "
                        f"recorded baseline cap of {cap} (+{count - cap}; replace new wildcard "
                        "imports with explicit named imports)"
                    )

    if parsed.check_slack and not shallow and baseline is not None:
        for rel_posix, cap in sorted(baseline.items()):
            if rel_posix not in scanned_counts:
                if not targets:
                    slack_errors.append(
                        f"{rel_posix}: stale baseline entry (cap {cap}) no longer matches "
                        "a tracked Rust file on disk"
                    )
                continue
            actual = scanned_counts[rel_posix]
            if actual <= 0:
                slack_errors.append(
                    f"{rel_posix}: stale baseline entry (0 test wildcard imports; "
                    f"recorded cap {cap})"
                )
            elif cap - actual > parsed.slack_tolerance:
                slack_errors.append(
                    f"{rel_posix}: baseline cap {cap} exceeds current {actual} test wildcard "
                    f"import(s) by {cap - actual} (slack tolerance {parsed.slack_tolerance})"
                )

    combined_errors = [*all_errors, *slack_errors]
    if combined_errors:
        for err in combined_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        if slack_errors:
            print(f"HINT: {TIGHTEN_HINT}", file=sys.stderr)
        return 1

    if receipt_path is not None:
        _write_receipt(
            receipt_path,
            {
                "schema_version": RECEIPT_SCHEMA_VERSION,
                "status": "ok",
                "workspace_root": str(root),
                "scanned_file_count": len(files),
            },
        )

    print(
        f"Wildcard import check passed (0 disallowed wildcard imports "
        f"across {len(files)} Rust source files; "
        f"{total_test_wildcards} baselined test wildcard imports across "
        f"{ratcheted_files} legacy files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
