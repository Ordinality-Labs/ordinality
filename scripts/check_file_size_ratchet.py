#!/usr/bin/env python3
"""Enforce a line-count ratchet on production and test source files.

Usage:
    python3 scripts/check-file-size-ratchet.py
    python3 scripts/check-file-size-ratchet.py --check-slack
    python3 scripts/check-file-size-ratchet.py --tighten-baseline
    python3 scripts/check-file-size-ratchet.py --write-baseline

Fails when:
  - any non-allowlisted production or test source file exceeds `--max-lines`
    (default 800),
  - any allowlisted file exceeds its recorded baseline line count,
  - any production Rust file contains inline `#[cfg(test)] mod <name> { ... }`
    lines exceeding its recorded `inline_test_allowlist` cap (default 0), or
  - with `--check-slack`, any legacy file grows against its Git comparison
    commit without an explicit cap edit, an allowance no longer matches a file,
    or any changed allowance has slack. Without Git history in an exported
    tree, audit every cap for slack.

Tracked source files covered:
  - Production files:
      * Rust files under `crates/*/{src,examples,benches}/**/*.rs`,
        `sidecars/*/{src,examples,benches}/**/*.rs`, and crate/sidecar-level
        `{crates,sidecars}/*/build.rs` excluding dedicated test files
        (`tests.rs`, `*_tests.rs`, or files inside any `tests/` directory).
      * Python files under `scripts/`, `docs/`, `.opencode/`, `editors/`,
        `infra/`, `actions/`, and `site/` excluding unit test files (`test_*.py`
        or `*_test.py`).
      * Shell, PowerShell, JavaScript, TypeScript, CSS, HTML, and Lua files
        (`.sh`, `.ps1`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.css`,
        `.html`, `.lua`) under `scripts/`, `docs/`, `.opencode/`, `editors/`,
        `infra/`, `actions/`, and `site/` excluding test scripts/files.
  - Test files:
      * Rust files under `crates/*/tests/**/*.rs` and `sidecars/*/tests/**/*.rs`,
        plus `tests.rs`, `*_tests.rs`, and
        `{crates,sidecars}/*/{src,examples,benches}/**/tests/**/*.rs`.
      * Python test files (`test_*.py` or `*_test.py`) under `scripts/`, `docs/`,
        `.opencode/`, `editors/`, `infra/`, `actions/`, and `site/`.
      * Test scripts/files (e.g. `selftest.sh`, `selftest-*.sh`, `selftest_*.sh`,
        `*-test.*`, `*_test.*`, `test_*.*`, `test-*.*`, `*.test.*`, `*.spec.*`,
        or files under `tests/`) with tracked script/web extensions under
        `scripts/`, `docs/`, `.opencode/`, `editors/`, `infra/`, `actions/`,
        and `site/`.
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
    from scripts.guard_git import (
        check_section_cap_increases,
        list_changed_files_against_ref,
        read_commit_blob,
        read_commit_blobs_batch,
        resolve_comparison_ref,
    )
    from scripts.rust_lexer import find_inline_test_module_spans as _find_inline_test_module_spans
except ModuleNotFoundError:
    from guard_git import (
        check_section_cap_increases,
        list_changed_files_against_ref,
        read_commit_blob,
        read_commit_blobs_batch,
        resolve_comparison_ref,
    )
    from rust_lexer import find_inline_test_module_spans as _find_inline_test_module_spans

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BASELINE = ROOT / "scripts" / "file-size-ratchet-baseline.json"
DEFAULT_MAX_LINES = 800
DEFAULT_MAX_INLINE_TEST_LINES = 0
RUST_ROOTS = ("crates", "sidecars")
SCAN_ROOTS = ("crates", "sidecars", "editors", "infra", "actions", "scripts", "docs", ".opencode", "site")
SCRIPT_AND_WEB_ROOTS = ("scripts", "docs", ".opencode", "editors", "infra", "actions", "site")
SCRIPT_AND_WEB_EXTENSIONS = (".sh", ".ps1", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".html", ".lua")
TRACKED_EXTENSIONS = (".rs", ".py", *SCRIPT_AND_WEB_EXTENSIONS)
SKIP_DIRS = frozenset({".git", "target", "__pycache__", ".venv", "venv", "node_modules", "dist"})
TEST_CFG_RE = re.compile(r"^cfg\s*\(\s*(?:test\s*\)\s*$|all\s*\((?:[^()]*,\s*)?test(?:\s*,|\s*\)))")
_INLINE_TEST_CFG_PREFILTER_RE = re.compile(r"cfg[ \t\r\n]*\([^)]*\btest\b")
# Fast prefilter for inline `mod <ident> {` blocks before invoking the Rust lexer.
# Assumes no comment sits between `mod`, `<ident>`, and `{` (e.g., `mod tests /* ... */ {`).
_INLINE_TEST_MOD_PREFILTER_RE = re.compile(r"mod[ \t\r\n]+[A-Za-z_][A-Za-z0-9_]*[ \t\r\n]*\{")
TIGHTEN_HINT = (
    "Run 'python3 scripts/check-file-size-ratchet.py --tighten-baseline' "
    "to lower caps and prune stale baseline entries."
)


@dataclass
class RatchetResult:
    prod_checked: int = 0
    test_checked: int = 0
    prod_allowlisted: int = 0
    test_allowlisted: int = 0
    inline_test_allowlisted: int = 0
    violations: list[str] = field(default_factory=list)
    slack_violations: list[str] = field(default_factory=list)

    @property
    def total_checked(self) -> int:
        return self.prod_checked + self.test_checked

    @property
    def all_violations(self) -> list[str]:
        return [*self.violations, *self.slack_violations]


def _is_script_or_web_test(parts: list[str], filename: str) -> bool:
    """Return True if a tracked script or web file under SCRIPT_AND_WEB_ROOTS is a test file."""
    if "tests" in parts[1:-1]:
        return True
    stem = filename.rsplit(".", 1)[0]
    if stem == "selftest" or stem.startswith(("selftest-", "selftest_")):
        return True
    if stem.startswith(("test_", "test-")):
        return True
    if stem.endswith(("_test", "-test", ".test", ".spec", "_tests", "-tests")):
        return True
    return False


def classify_source(rel_posix: str) -> str | None:
    """Classify a POSIX relative path as 'production', 'test', or None."""
    parts = rel_posix.split("/")
    filename = parts[-1]

    if filename.endswith(".rs"):
        if len(parts) < 3 or parts[0] not in RUST_ROOTS:
            return None
        if len(parts) == 3:
            return "production" if filename == "build.rs" else None
        if parts[2] == "tests":
            return "test"
        if parts[2] in ("src", "examples", "benches"):
            if filename == "tests.rs" or filename.endswith("_tests.rs"):
                return "test"
            if "tests" in parts[3:-1]:
                return "test"
            return "production"
        return None

    if filename.endswith(".py"):
        if parts[0] not in SCRIPT_AND_WEB_ROOTS:
            return None
        if filename.startswith("test_") or filename.endswith("_test.py") or "tests" in parts[1:-1]:
            return "test"
        return "production"

    if filename.endswith(SCRIPT_AND_WEB_EXTENSIONS):
        if parts[0] not in SCRIPT_AND_WEB_ROOTS:
            return None
        if _is_script_or_web_test(parts, filename):
            return "test"
        return "production"

    return None


def is_test_source(rel_posix: str) -> bool:
    """Return True if the POSIX relative path is a tracked test source file."""
    return classify_source(rel_posix) == "test"


def count_inline_test_lines(source: str) -> int:
    """Count inclusive lines occupied by inline `#[cfg(test)] mod <name> { ... }` blocks.

    Uses `scripts/rust_lexer.py` so comments, string/raw-string literals,
    `#[cfg(test)]` struct fields/functions, `#[cfg(not(test))]`, and external
    `#[cfg(test)] mod tests;` declarations are ignored.
    """
    if "cfg" not in source or "test" not in source or "mod" not in source or "{" not in source:
        return 0
    if _INLINE_TEST_CFG_PREFILTER_RE.search(source) is None:
        return 0
    if _INLINE_TEST_MOD_PREFILTER_RE.search(source) is None:
        return 0

    return sum(
        end_line - start_line + 1
        for start_line, end_line in _find_inline_test_module_spans(source, TEST_CFG_RE)
    )


def _count_file_metrics(rel: str, full: Path, category: str) -> tuple[int, int]:
    """Return `(total_lines, inline_test_lines)` for a source file in a single read."""
    with open(full, "rb") as fh:
        return _count_blob_metrics(rel, fh.read(), category)


def _count_blob_metrics(rel: str, raw: bytes, category: str) -> tuple[int, int]:
    lines = (
        raw.count(b"\n") + (1 if raw and raw[-1] != 10 else 0)
        if b"\r" not in raw
        else len(raw.splitlines())
    )
    if category != "production" or not rel.endswith(".rs"):
        return lines, 0
    if b"cfg" not in raw or b"test" not in raw or b"mod" not in raw or b"{" not in raw:
        return lines, 0
    source = raw.decode("utf-8", errors="surrogateescape")
    return lines, count_inline_test_lines(source)


def _count_file_metrics_batch(
    batch: list[tuple[str, Path, str]],
) -> list[tuple[int, int]]:
    return [_count_file_metrics(rel, full, category) for rel, full, category in batch]


def _collect_file_metrics(
    files: list[tuple[str, Path, str]],
) -> list[tuple[int, int]]:
    """Compute `(total_lines, inline_test_lines)` for `files` in original sorted order."""
    return _count_file_metrics_batch(files)


def iter_source_files(
    root: Path,
    paths: list[str] | None = None,
) -> list[tuple[str, Path, str]]:
    """Walk default scan roots (or explicit paths) and return sorted (rel_posix, abs_path, category)."""
    resolved_root = root.resolve()
    found: list[tuple[str, Path, str]] = []
    seen: set[str] = set()

    def maybe_add(full_path: Path) -> None:
        resolved = full_path.resolve()
        try:
            rel = resolved.relative_to(resolved_root).as_posix()
        except ValueError:
            return
        if rel in seen:
            return
        category = classify_source(rel)
        if category is not None:
            seen.add(rel)
            found.append((rel, resolved, category))

    if paths:
        for raw in paths:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = resolved_root / candidate
            if not candidate.exists():
                raise FileNotFoundError(f"path not found: {raw}")

            if candidate.is_file():
                if candidate.name.endswith(TRACKED_EXTENSIONS):
                    maybe_add(candidate)
            elif candidate.is_dir():
                for dirpath, dirnames, filenames in os.walk(candidate):
                    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                    dir_path = Path(dirpath)
                    for name in sorted(filenames):
                        if name.endswith(TRACKED_EXTENSIONS):
                            maybe_add(dir_path / name)
    else:
        sep = os.sep
        root_str = str(resolved_root)
        root_prefix = root_str if root_str.endswith(sep) else root_str + sep
        prefix_len = len(root_prefix)
        for top in SCAN_ROOTS:
            base = resolved_root / top
            if not base.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
                rel_dir = dirpath[prefix_len:]
                if sep != "/":
                    rel_dir = rel_dir.replace(sep, "/")
                dir_prefix = f"{rel_dir}/" if rel_dir else ""
                for name in sorted(filenames):
                    if not name.endswith(TRACKED_EXTENSIONS):
                        continue
                    rel = f"{dir_prefix}{name}"
                    if rel in seen:
                        continue
                    category = classify_source(rel)
                    if category is not None:
                        seen.add(rel)
                        found.append((rel, Path(dirpath, name), category))

    found.sort(key=lambda item: item[0])
    return found


def _parse_allowlist_section(raw: dict[str, object], section: str, path: Path) -> dict[str, int]:
    section_raw = raw.get(section, {})
    if not isinstance(section_raw, dict):
        raise ValueError(f"Baseline {path} '{section}' must be a JSON object")
    parsed: dict[str, int] = {}
    for key, value in section_raw.items():
        if not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"Invalid {section} entry in {path}: {key!r}: {value!r}")
        parsed[key] = value
    return parsed


def load_baseline(path: Path) -> tuple[int, dict[str, int], dict[str, int], dict[str, int]]:
    return _parse_baseline(path.read_bytes(), path)


def _parse_baseline(data: bytes, path: Path) -> tuple[int, dict[str, int], dict[str, int], dict[str, int]]:
    raw = json.loads(data)
    if not isinstance(raw, dict):
        raise ValueError(f"Baseline {path} must be a JSON object")
    max_lines = int(raw.get("max_lines", DEFAULT_MAX_LINES))
    allowlist = _parse_allowlist_section(raw, "allowlist", path)
    test_allowlist = _parse_allowlist_section(raw, "test_allowlist", path)
    inline_test_allowlist = _parse_allowlist_section(raw, "inline_test_allowlist", path)
    return max_lines, allowlist, test_allowlist, inline_test_allowlist


def _ratchet_caps(
    root: Path, baseline_path: Path, base_ref: str, sections: tuple[dict[str, int], ...],
    *, max_lines: int = DEFAULT_MAX_LINES, max_lines_override: int | None = None,
    check_slack: bool = False, explicit_base_ref: bool = True,
    working_metrics: dict[str, tuple[int, int]] | None = None,
) -> tuple[tuple[dict[str, int], ...], list[str]]:
    baseline_rel = baseline_path.relative_to(root).as_posix()
    prior_data = read_commit_blob(root, base_ref, baseline_rel)
    if prior_data is None:
        if explicit_base_ref:
            raise ValueError(f"Baseline {baseline_rel} not found at {base_ref}")
        return sections, []
    prior_max, *prior_sections = _parse_baseline(prior_data, baseline_path)
    cap_violations: list[str] = []
    if max_lines_override is None and max_lines > prior_max:
        cap_violations.append(
            f"{baseline_rel}: max_lines increased from {prior_max} to {max_lines} relative to {base_ref}"
        )
    new_paths = sorted({rel for s, p in zip(sections[:2], prior_sections[:2]) for rel in s if rel not in p})
    new_blobs = read_commit_blobs_batch(root, [(base_ref, rel) for rel in new_paths]) if new_paths else {}
    onboard_caps = {rel: n for (_, rel), raw in new_blobs.items() if (n := _count_blob_metrics(rel, raw, "")[0]) > prior_max}
    for section_name, section, prior in zip(("allowlist", "test_allowlist", "inline_test_allowlist"), sections, prior_sections):
        cap_violations.extend(check_section_cap_increases(
            section_name, section, prior, base_ref, unit="lines",
            allowed_new_caps=onboard_caps if section_name != "inline_test_allowlist" else None,
        ))
    compare_paths = {
        rel for section, prior in zip(sections, prior_sections)
        for rel, cap in section.items() if rel in prior and (not check_slack or prior[rel] == cap)
    }
    counts: dict[str, tuple[int, int]] = {}
    if compare_paths:
        changed = list_changed_files_against_ref(root, base_ref) if working_metrics is not None else None
        fetch_paths: list[str] = []
        for rel in sorted(compare_paths):
            if changed is not None and rel not in changed and working_metrics is not None and rel in working_metrics:
                counts[rel] = working_metrics[rel]
            else:
                fetch_paths.append(rel)
        if fetch_paths:
            blobs = read_commit_blobs_batch(root, [(base_ref, rel) for rel in fetch_paths])
            counts.update(
                {rel: _count_blob_metrics(rel, raw, classify_source(rel) or "") for (_, rel), raw in blobs.items()}
            )
    slack_sections = []
    for index, (section, prior) in enumerate(zip(sections, prior_sections)):
        slack_sections.append({rel: cap for rel, cap in section.items() if prior.get(rel) != cap})
        for rel, cap in section.items():
            if rel in prior and (not check_slack or prior[rel] == cap):
                section[rel] = min(cap, counts.get(rel, (0, 0))[int(index == 2)])
    return tuple(slack_sections), cap_violations


def _comparison_ref(root: Path, requested: str | None) -> tuple[str | None, bool]:
    """Return a comparison commit and whether a shallow checkout lacks one."""
    return resolve_comparison_ref(root, requested, label="file-size ratchet")


def _save_baseline(
    baseline_path: Path,
    max_lines: int,
    allowlist: dict[str, int],
    test_allowlist: dict[str, int],
    inline_test_allowlist: dict[str, int],
) -> None:
    payload = {
        "max_lines": max_lines,
        "allowlist": dict(sorted(allowlist.items())),
        "test_allowlist": dict(sorted(test_allowlist.items())),
        "inline_test_allowlist": dict(sorted(inline_test_allowlist.items())),
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def write_baseline(root: Path, baseline_path: Path, max_lines: int) -> int:
    prod_entries: dict[str, int] = {}
    test_entries: dict[str, int] = {}
    inline_test_entries: dict[str, int] = {}
    for rel, full, category in iter_source_files(root):
        lines, inline_lines = _count_file_metrics(rel, full, category)
        if lines > max_lines:
            if category == "production":
                prod_entries[rel] = lines
            else:
                test_entries[rel] = lines
        if inline_lines > DEFAULT_MAX_INLINE_TEST_LINES:
            inline_test_entries[rel] = inline_lines
    _save_baseline(baseline_path, max_lines, prod_entries, test_entries, inline_test_entries)
    print(
        f"Wrote file-size ratchet baseline to {baseline_path} "
        f"({len(prod_entries)} production files and {len(test_entries)} test files over {max_lines} lines; "
        f"{len(inline_test_entries)} production Rust files with inline #[cfg(test)] modules)."
    )
    return 0


def tighten_baseline(
    root: Path,
    baseline_path: Path,
    max_lines_override: int | None = None,
) -> int:
    """Lower existing baseline caps and prune stale/missing entries without ever raising caps or adding files."""
    baseline_max, allowlist, test_allowlist, inline_test_allowlist = load_baseline(baseline_path)
    max_lines = max_lines_override if max_lines_override is not None else baseline_max

    current_prod: dict[str, int] = {}
    current_test: dict[str, int] = {}
    current_inline: dict[str, int] = {}
    for rel, full, category in iter_source_files(root):
        lines, inline_lines = _count_file_metrics(rel, full, category)
        if category == "production":
            current_prod[rel] = lines
            if rel.endswith(".rs"):
                current_inline[rel] = inline_lines
        else:
            current_test[rel] = lines

    def tighten_section(
        existing: dict[str, int],
        current: dict[str, int],
        default_limit: int,
    ) -> tuple[dict[str, int], int, int, int]:
        updated: dict[str, int] = {}
        removed = 0
        lowered = 0
        slack_removed = 0
        for rel, cap in sorted(existing.items()):
            if rel not in current:
                removed += 1
                continue
            lines = current[rel]
            if lines <= default_limit:
                removed += 1
                continue
            new_cap = min(cap, lines)
            if new_cap < cap:
                lowered += 1
                slack_removed += cap - new_cap
            updated[rel] = new_cap
        return updated, removed, lowered, slack_removed

    new_prod, prod_removed, prod_lowered, prod_slack = tighten_section(
        allowlist, current_prod, max_lines
    )
    new_test, test_removed, test_lowered, test_slack = tighten_section(
        test_allowlist, current_test, max_lines
    )
    new_inline, inline_removed, inline_lowered, inline_slack = tighten_section(
        inline_test_allowlist, current_inline, DEFAULT_MAX_INLINE_TEST_LINES
    )

    _save_baseline(baseline_path, max_lines, new_prod, new_test, new_inline)
    total_removed = prod_removed + test_removed + inline_removed
    total_lowered = prod_lowered + test_lowered + inline_lowered
    total_slack = prod_slack + test_slack + inline_slack
    print(
        f"Tightened file-size ratchet baseline at {baseline_path}: "
        f"removed {total_removed} stale/missing entry(s), lowered {total_lowered} cap(s) "
        f"(-{total_slack} slack lines); {len(new_prod)} production, {len(new_test)} test, "
        f"and {len(new_inline)} inline-test entries remain."
    )
    return 0


def check_ratchet(
    root: Path,
    baseline_path: Path,
    max_lines_override: int | None = None,
    paths: list[str] | None = None,
    check_slack: bool = False,
    slack_tolerance: int = 0,
    base_ref: str | None = None,
    explicit_base_ref: bool = True,
) -> RatchetResult:
    """Check production and test files (full workspace or explicit paths) against the ratchet baseline."""
    baseline_max, allowlist, test_allowlist, inline_test_allowlist = load_baseline(baseline_path)
    max_lines = max_lines_override if max_lines_override is not None else baseline_max
    recorded_sections = (allowlist, test_allowlist, inline_test_allowlist)
    slack_sections = recorded_sections
    cap_violations: list[str] = []
    files = iter_source_files(root, paths=paths)
    file_metrics = _collect_file_metrics(files)
    working_metrics = {rel: metrics for (rel, _full, _category), metrics in zip(files, file_metrics)}
    if base_ref is not None:
        effective_sections = tuple(section.copy() for section in recorded_sections)
        slack_sections, cap_violations = _ratchet_caps(
            root, baseline_path, base_ref, effective_sections,
            max_lines=max_lines, max_lines_override=max_lines_override,
            check_slack=check_slack, explicit_base_ref=explicit_base_ref,
            working_metrics=working_metrics,
        )
        allowlist, test_allowlist, inline_test_allowlist = effective_sections

    result = RatchetResult(violations=list(cap_violations))
    scanned_prod: dict[str, int] = {}
    scanned_test: dict[str, int] = {}
    scanned_inline: dict[str, int] = {}

    for (rel, _full, category), (lines, inline_lines) in zip(files, file_metrics):
        if category == "production":
            result.prod_checked += 1
            scanned_prod[rel] = lines
            section_allowlist = allowlist
            if rel.endswith(".rs"):
                scanned_inline[rel] = inline_lines
                if inline_lines > DEFAULT_MAX_INLINE_TEST_LINES:
                    if rel not in inline_test_allowlist:
                        result.violations.append(
                            f"{rel}: {inline_lines} inline #[cfg(test)] module lines exceeds the "
                            f"{DEFAULT_MAX_INLINE_TEST_LINES}-line limit (new inline #[cfg(test)] "
                            "module; extract tests into a sibling tests.rs file declared with "
                            "#[cfg(test)] mod tests;)"
                        )
                    else:
                        inline_limit = inline_test_allowlist[rel]
                        result.inline_test_allowlisted += 1
                        if inline_lines > inline_limit:
                            result.violations.append(
                                f"{rel}: {inline_lines} inline #[cfg(test)] module lines exceeds "
                                f"recorded inline_test_allowlist baseline of {inline_limit} lines "
                                f"(+{inline_lines - inline_limit} lines)"
                            )
        else:
            result.test_checked += 1
            scanned_test[rel] = lines
            section_allowlist = test_allowlist

        if lines <= max_lines:
            continue

        if rel not in section_allowlist:
            advice = (
                "new oversized production file; split module or extract helpers"
                if category == "production"
                else "new oversized test file; split test module"
            )
            result.violations.append(
                f"{rel}: {lines} lines exceeds the {max_lines}-line limit ({advice})"
            )
            continue

        limit = section_allowlist[rel]
        if category == "production":
            result.prod_allowlisted += 1
        else:
            result.test_allowlisted += 1

        if lines > limit:
            result.violations.append(
                f"{rel}: {lines} lines exceeds recorded {category} baseline of {limit} lines "
                f"(+{lines - limit} lines)"
            )

    if check_slack:
        def audit_section(
            section_name: str,
            recorded: dict[str, int],
            slack_caps: dict[str, int],
            scanned: dict[str, int],
            default_limit: int,
        ) -> None:
            for rel, cap in sorted(recorded.items()):
                if rel not in scanned:
                    if paths is None:
                        result.slack_violations.append(
                            f"{rel}: stale {section_name} entry (cap {cap} lines) no longer matches a tracked file on disk"
                        )
                    continue
                if rel not in slack_caps:
                    continue
                lines = scanned[rel]
                if lines <= default_limit:
                    result.slack_violations.append(
                        f"{rel}: stale {section_name} entry ({lines} lines <= {default_limit}-line limit; recorded cap {cap})"
                    )
                elif cap - lines > slack_tolerance:
                    result.slack_violations.append(
                        f"{rel}: {section_name} cap {cap} exceeds current {lines} lines by {cap - lines} lines "
                        f"(slack tolerance {slack_tolerance})"
                    )

        audit_section("allowlist", recorded_sections[0], slack_sections[0], scanned_prod, max_lines)
        audit_section("test_allowlist", recorded_sections[1], slack_sections[1], scanned_test, max_lines)
        audit_section(
            "inline_test_allowlist",
            recorded_sections[2],
            slack_sections[2],
            scanned_inline,
            DEFAULT_MAX_INLINE_TEST_LINES,
        )

    return result


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root to scan (defaults to repo root).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Path to baseline JSON (defaults to <root>/scripts/file-size-ratchet-baseline.json).",
    )
    parser.add_argument(
        "--base-ref",
        help="Git comparison commit in --root (defaults to the merge base with origin/main or HEAD^1).",
    )
    parser.add_argument(
        "--max-lines",
        type=int,
        default=None,
        help=f"Override line limit for non-allowlisted files (default: baseline value or {DEFAULT_MAX_LINES}).",
    )
    parser.add_argument(
        "--check-slack",
        action="store_true",
        help="Compare legacy file sizes with Git history and reject stale or slack allowance edits.",
    )
    parser.add_argument(
        "--slack-tolerance",
        type=int,
        default=0,
        help="Maximum allowed unused slack lines per baseline entry when --check-slack is enabled (default: 0).",
    )
    parser.add_argument(
        "--tighten-baseline",
        action="store_true",
        help="Lower existing baseline caps and remove stale/missing entries without ever raising caps or adding files.",
    )
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="Regenerate the baseline JSON from current production and test files over --max-lines.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="path",
        help="Optional files or directories to check (check mode only; defaults to full workspace).",
    )
    return parser.parse_args(argv)


def _is_ci_env() -> bool:
    for var in ("CI", "GITHUB_ACTIONS"):
        val = os.environ.get(var, "").strip().lower()
        if val and val not in ("0", "false", "no"):
            return True
    return False


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    root = args.root.resolve()
    baseline_path = (
        args.baseline.resolve()
        if args.baseline is not None
        else (root / "scripts" / "file-size-ratchet-baseline.json")
    )

    if args.slack_tolerance < 0:
        print("ERROR: --slack-tolerance must be >= 0.", file=sys.stderr)
        return 2

    if args.slack_tolerance > 0 and _is_ci_env():
        print(
            "ERROR: non-zero --slack-tolerance is forbidden in CI invocations.",
            file=sys.stderr,
        )
        return 2

    if args.write_baseline and args.tighten_baseline:
        print(
            "ERROR: --write-baseline and --tighten-baseline cannot be combined.",
            file=sys.stderr,
        )
        return 2

    if args.base_ref is not None and (args.write_baseline or args.tighten_baseline or args.baseline):
        print("ERROR: --base-ref cannot be combined with baseline overrides or writes.", file=sys.stderr)
        return 2

    if args.write_baseline:
        if args.paths:
            print(
                "ERROR: --write-baseline cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        max_lines = args.max_lines if args.max_lines is not None else DEFAULT_MAX_LINES
        return write_baseline(root, baseline_path, max_lines)

    if args.tighten_baseline:
        if args.paths:
            print(
                "ERROR: --tighten-baseline cannot be combined with explicit path arguments.",
                file=sys.stderr,
            )
            return 2
        if not baseline_path.is_file():
            print(
                f"ERROR: file-size ratchet baseline not found: {baseline_path}",
                file=sys.stderr,
            )
            return 1
        try:
            return tighten_baseline(root, baseline_path, args.max_lines)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"ERROR: failed to tighten file-size ratchet baseline: {exc}", file=sys.stderr)
            return 1

    if not baseline_path.is_file():
        print(
            f"ERROR: file-size ratchet baseline not found: {baseline_path}",
            file=sys.stderr,
        )
        return 1

    try:
        base_ref, shallow = (
            _comparison_ref(root, args.base_ref)
            if args.base_ref is not None or args.baseline is None
            else (None, False)
        )
        result = check_ratchet(
            root,
            baseline_path,
            args.max_lines,
            paths=args.paths or None,
            check_slack=args.check_slack and not shallow,
            slack_tolerance=args.slack_tolerance,
            base_ref=base_ref,
            explicit_base_ref=args.base_ref is not None,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: failed to run file-size ratchet: {exc}", file=sys.stderr)
        return 1

    all_violations = result.all_violations
    if all_violations:
        for err in all_violations:
            print(f"ERROR: {err}", file=sys.stderr)
        if result.slack_violations:
            hint = (
                "Match edited allowances to current counts, or revert the baseline edits."
                if base_ref is not None else TIGHTEN_HINT
            )
            print(f"HINT: {hint}", file=sys.stderr)
        print(
            f"File-size ratchet failed with {len(all_violations)} violation(s) "
            f"across {result.prod_checked} production files and {result.test_checked} test files.",
            file=sys.stderr,
        )
        return 1

    print(
        f"File-size ratchet passed ({result.prod_checked} production files checked, "
        f"{result.test_checked} test files checked; "
        f"{result.prod_allowlisted} production, {result.test_allowlisted} test, "
        f"and {result.inline_test_allowlisted} inline-test "
        "allowlisted legacy files within baseline)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
