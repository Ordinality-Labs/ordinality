"""Pure-stdlib helpers for repository search-corpus size budgets and headroom warnings.

Split out of ``agent_navigation_hygiene_support.py`` to stay below the 800-line
production file-size ratchet while re-exporting all symbols from that module.
"""

from __future__ import annotations

import ast
import fnmatch
import functools
import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    from scripts.rust_lexer import find_inline_test_module_spans
except ModuleNotFoundError:
    from rust_lexer import find_inline_test_module_spans

MAX_UNIGNORED_REPO_CORPUS_BYTES = 27 * 1024 * 1024
WARN_UNIGNORED_REPO_CORPUS_RATIO = 0.90

MAX_UNIGNORED_CRATES_CORPUS_BYTES = 24 * 1024 * 1024
MAX_UNIGNORED_SIDECARS_CORPUS_BYTES = 2 * 1024 * 1024
MAX_UNIGNORED_SCRIPTS_CORPUS_BYTES = 2 * 1024 * 1024
MAX_UNIGNORED_SITE_CORPUS_BYTES = 512 * 1024
MAX_UNIGNORED_DOCS_CORPUS_BYTES = 1024 * 1024
MAX_UNIGNORED_EDITORS_CORPUS_BYTES = 768 * 1024
MAX_UNIGNORED_ACTIONS_CORPUS_BYTES = 384 * 1024

UNIGNORED_AREA_CORPUS_BUDGETS: dict[str, int] = {
    "crates": MAX_UNIGNORED_CRATES_CORPUS_BYTES,
    "sidecars": MAX_UNIGNORED_SIDECARS_CORPUS_BYTES,
    "scripts": MAX_UNIGNORED_SCRIPTS_CORPUS_BYTES,
    "site": MAX_UNIGNORED_SITE_CORPUS_BYTES,
    "docs": MAX_UNIGNORED_DOCS_CORPUS_BYTES,
    "editors": MAX_UNIGNORED_EDITORS_CORPUS_BYTES,
    "actions": MAX_UNIGNORED_ACTIONS_CORPUS_BYTES,
}

MAX_INLINE_RUST_TEST_BYTES = 211_096
INLINE_TEST_CFG_RE = re.compile(
    r"^cfg\s*\(\s*(?:test\s*\)\s*$|all\s*\((?:[^()]*,\s*)?test(?:\s*,|\s*\)))"
)
_INLINE_TEST_CFG_PREFILTER_RE = re.compile(r"cfg[ \t\r\n]*\([^)]*\btest\b")
# Fast prefilter for inline `mod <ident> {` blocks before invoking the Rust lexer.
# Assumes no comment sits between `mod`, `<ident>`, and `{` (e.g., `mod tests /* ... */ {`).
_INLINE_TEST_MOD_PREFILTER_RE = re.compile(r"mod[ \t\r\n]+[A-Za-z_][A-Za-z0-9_]*[ \t\r\n]*\{")

ALLOWED_UNIGNORED_SUPPORT_MODULES: frozenset[str] = frozenset({
    "scripts/automation/agent_corpus_budget_support.py",
    "scripts/automation/agent_navigation_hygiene_support.py",
})
_DEFAULT_PRUNED_DIRS: frozenset[str] = frozenset({
    ".git", ".worktrees", ".wrangler", "dist", "node_modules", "target", "__pycache__",
})
_SITE_HARNESS_TOKEN_RE = re.compile(r"(?:^|[_-])(?:smoke|parity|audit)(?:$|[_-])", re.IGNORECASE)
_SITE_HARNESS_EXTENSIONS: frozenset[str] = frozenset({".mjs", ".js", ".py", ".sh", ".ts"})

REQUIRED_ARCHIVE_MEDIA_BASELINE_IGNORE_ENTRIES: tuple[str, ...] = (
    "scripts/*-baseline.json",
    "docs/m2/**", "docs/m3/**", "docs/m4/**", "docs/m5/**",
    "docs/m6/**", "docs/m7/**", "docs/m8/**", "docs/m9/**",
    "scripts/m7_*",
    "scripts/m8_*",
    "scripts/m8_lab/",
    "scripts/experiment-2/",
    "crates/pqvcs-server-sim/",
    "crates/pqvcs-server-sim-helper/",
    "crates/pqvcs-server-sim-test-support/",
    "crates/pqvcs-server-qualification/",
    "crates/pqvcs-bench/",
    "crates/pqvcs-e5-test-adapter/",
    "crates/pqvcs-feature-qualification-adapter/",
    "crates/pqvcs-evidence-gate-adapter/",
    "crates/pqvcs-nextest-adapter-common/",
    "crates/pqvcs-m8-production-adapter/",
    "crates/pqvcs-m8-production-service/",
    "crates/pqvcs-test-git-shim/",
    "crates/pqvcs-server-governance/",
    "crates/pqvcs-server-admission/",
    "crates/pqvcs-server-hosted-lifecycle/",
    "crates/pqvcs-server-ops-workflows/",
    "crates/pqvcs-build-firewall/",
    "crates/pqvcs-server-proofs-aux/",
    "crates/pqvcs-server-hosted-types/",
    "crates/pqvcs-server-concealment/",
    "crates/pqvcs-primitive-boundary/",
    "crates/pqvcs-sign-assets/",
    "crates/pqvcs-cli-assets/",
    "crates/pqvcs-server-ops/",
    "crates/pqvcs-server-proofs/",
    "crates/pqvcs-server-hosted/",
    "crates/*/tests/**",
    "tests/",
    "*_tests/",
    "editors/vscode/test/**",
    "crates/*-test-support/**",
    "*-test-support/",
    "**/tests.rs",
    "**/*_test*.rs",
    "**/test_*.py",
    "**/*_test.py",
    "**/*_test_support.py",
    "scripts/automation/action_cache_keys_contract_support.py",
    "scripts/automation/required_checks_support.py",
    "scripts/automation/workflow_npm_pins_support.py",
    "scripts/automation/workflow_ui_parity_support.py",
    "site/live_parity.mjs",
    "site/smoke_redirects.mjs",
    "site/minify_smoke.mjs",
    "**/*.test.ts",
    "**/*.spec.ts",
    "site/**/*.jpg", "site/**/*.jpeg", "site/**/*.png", "site/**/*.gif", "site/**/*.webp",
    "site/**/*.ico", "site/**/*.pdf", "site/**/*.woff", "site/**/*.woff2",
    "site/ordinality-icon.svg",
    "NOTICE",
    "site/site_audit*.py",
    "site/live_audit.py",
    "site/deploy_readiness.mjs",
    "site/social_cards.mjs",
    "scripts/automation/site_audit.py",
    "crates/pqvcs-cli-inspect/src/commands/log_export_html/assets.rs",
    "crates/pqvcs-cli-inspect/src/commands/op_export_html/script.rs",
    "crates/pqvcs-cli-inspect/src/commands/op_export_html/styles.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/script_core.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/script_details.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/script_hash.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/script_views.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/script_waves.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/styles.rs",
    "scripts/**/*.ps1",
    "scripts/check_sh/",
    "scripts/**/check_*.py",
    "scripts/check-*.py",
    "scripts/doc_honesty_*.py",
    "scripts/cli_docs_*.py",
    "scripts/cli_contract_*.py",
    "scripts/naming_guard.py",
    "scripts/privacy_guard.py",
    "scripts/guard_git.py",
    "scripts/validate_artifact_schemas.py",
)


def find_duplicate_ignore_patterns(patterns: Sequence[str]) -> list[str]:
    """Return repeated ignore patterns in first-duplicate order."""
    seen: set[str] = set()
    duplicates: list[str] = []
    reported: set[str] = set()
    for pattern in patterns:
        if pattern in seen and pattern not in reported:
            duplicates.append(pattern)
            reported.add(pattern)
        seen.add(pattern)
    return duplicates


def summarize_top_contributing_dirs(
    files: Sequence[tuple[str, int]],
    *,
    limit: int = 10,
) -> list[tuple[str, int]]:
    """Aggregate unignored file sizes by directory bucket (up to two path segments)."""
    dir_totals: dict[str, int] = {}
    for rel_path, size in files:
        normalized = rel_path.replace("\\", "/").lstrip("/")
        parts = normalized.split("/")
        if len(parts) == 1:
            bucket = "."
        elif len(parts) == 2:
            bucket = parts[0]
        else:
            bucket = f"{parts[0]}/{parts[1]}"
        dir_totals[bucket] = dir_totals.get(bucket, 0) + size
    return sorted(dir_totals.items(), key=lambda item: (-item[1], item[0]))[:limit]


def format_repo_corpus_headroom_warning(
    files: Sequence[tuple[str, int]],
    *,
    max_bytes: int = MAX_UNIGNORED_REPO_CORPUS_BYTES,
    warn_ratio: float = WARN_UNIGNORED_REPO_CORPUS_RATIO,
    top_dirs: int = 10,
    top_files: int = 10,
) -> tuple[str, str] | None:
    """Return (headline, details) warning when unignored corpus exceeds warn_ratio of max_bytes.

    Returns None when usage is at or below the warning threshold, or when it exceeds max_bytes
    (which is handled as a hard failure).
    """
    if max_bytes <= 0:
        return None
    total_bytes = sum(size for _, size in files)
    warn_bytes = int(max_bytes * warn_ratio)
    if total_bytes <= warn_bytes or total_bytes > max_bytes:
        return None

    remaining_bytes = max_bytes - total_bytes
    usage_pct = (total_bytes / max_bytes) * 100.0
    warn_pct = warn_ratio * 100.0
    largest_dirs = summarize_top_contributing_dirs(files, limit=top_dirs)
    largest_files = sorted(files, key=lambda item: (-item[1], item[0]))[:top_files]

    top_dirs_inline = ", ".join(f"{dir_name} ({size} bytes)" for dir_name, size in largest_dirs[:5])
    headline = (
        f"unignored repository corpus reached {total_bytes} bytes across {len(files)} files "
        f"({usage_pct:.1f}% of {max_bytes} byte / {max_bytes // (1024 * 1024)} MiB cap; "
        f"warning threshold {warn_pct:.0f}%, {remaining_bytes} bytes remaining). "
        f"Top directories: {top_dirs_inline}"
    )
    dirs_report = "\n".join(f"  {dir_name} ({size} bytes)" for dir_name, size in largest_dirs)
    files_report = "\n".join(f"  {path} ({size} bytes)" for path, size in largest_files)
    details = (
        f"Largest unignored directories:\n{dirs_report}\n"
        f"Largest unignored files:\n{files_report}"
    )
    return headline, details


def format_repo_corpus_over_cap_error(
    files: Sequence[tuple[str, int]],
    *,
    max_bytes: int = MAX_UNIGNORED_REPO_CORPUS_BYTES,
    top_dirs: int = 10,
    top_files: int = 15,
) -> str:
    """Format the hard-cap failure message with top directories and largest files."""
    total_bytes = sum(size for _, size in files)
    largest_dirs = summarize_top_contributing_dirs(files, limit=top_dirs)
    largest_files = sorted(files, key=lambda item: (-item[1], item[0]))[:top_files]
    dirs_report = "\n".join(f"  {dir_name} ({size} bytes)" for dir_name, size in largest_dirs)
    files_report = "\n".join(f"  {path} ({size} bytes)" for path, size in largest_files)
    return (
        f"total unignored repository corpus ({total_bytes} bytes across {len(files)} files) "
        f"exceeds {max_bytes} bytes ({max_bytes // (1024 * 1024)} MiB);\n"
        "exclude tests, harnesses, or large non-production payloads in both .ignore and "
        ".spannercgignore.\n"
        f"Largest unignored directories:\n{dirs_report}\n"
        f"Largest unignored files:\n{files_report}"
    )


def _format_budget_unit(size_bytes: int) -> str:
    if size_bytes >= 1024 * 1024 and size_bytes % (1024 * 1024) == 0:
        return f"{size_bytes // (1024 * 1024)} MiB"
    return f"{size_bytes // 1024} KiB"


def summarize_area_corpus_files(
    files: Sequence[tuple[str, int]],
    areas: Sequence[str] = tuple(UNIGNORED_AREA_CORPUS_BUDGETS),
) -> dict[str, list[tuple[str, int]]]:
    """Group unignored (rel_path, size_bytes) entries by top-level area directory."""
    grouped: dict[str, list[tuple[str, int]]] = {area: [] for area in areas}
    for rel_path, size in files:
        normalized = rel_path.replace("\\", "/").lstrip("/")
        if "/" not in normalized:
            continue
        top = normalized.split("/", 1)[0]
        if top in grouped:
            grouped[top].append((normalized, size))
    return grouped


def find_over_cap_area_budgets(
    files: Sequence[tuple[str, int]],
    *,
    area_budgets: Mapping[str, int] = UNIGNORED_AREA_CORPUS_BUDGETS,
) -> list[tuple[str, int, int, list[tuple[str, int]]]]:
    """Return (area, total_bytes, cap_bytes, area_files) for areas exceeding their cap."""
    grouped = summarize_area_corpus_files(files, tuple(area_budgets))
    over_cap: list[tuple[str, int, int, list[tuple[str, int]]]] = []
    for area, cap_bytes in area_budgets.items():
        area_files = grouped[area]
        total_bytes = sum(size for _, size in area_files)
        if total_bytes > cap_bytes:
            over_cap.append((area, total_bytes, cap_bytes, area_files))
    return over_cap


def format_area_corpus_headroom_warnings(
    files: Sequence[tuple[str, int]],
    *,
    area_budgets: Mapping[str, int] = UNIGNORED_AREA_CORPUS_BUDGETS,
    warn_ratio: float = WARN_UNIGNORED_REPO_CORPUS_RATIO,
    top_files: int = 10,
) -> list[tuple[str, str]]:
    """Return (headline, details) warnings for areas in the (warn_ratio, 1.0] cap band."""
    grouped = summarize_area_corpus_files(files, tuple(area_budgets))
    warnings: list[tuple[str, str]] = []
    for area, max_bytes in area_budgets.items():
        if max_bytes <= 0:
            continue
        area_files = grouped[area]
        total_bytes = sum(size for _, size in area_files)
        warn_bytes = int(max_bytes * warn_ratio)
        if total_bytes <= warn_bytes or total_bytes > max_bytes:
            continue
        remaining_bytes = max_bytes - total_bytes
        usage_pct = (total_bytes / max_bytes) * 100.0
        warn_pct = warn_ratio * 100.0
        largest_files = sorted(area_files, key=lambda item: (-item[1], item[0]))[:top_files]
        headline = (
            f"unignored {area}/ corpus reached {total_bytes} bytes across {len(area_files)} files "
            f"({usage_pct:.1f}% of {max_bytes} byte / {_format_budget_unit(max_bytes)} cap; "
            f"warning threshold {warn_pct:.0f}%, {remaining_bytes} bytes remaining)."
        )
        files_report = "\n".join(f"  {path} ({size} bytes)" for path, size in largest_files)
        details = f"Largest unignored files in {area}/:\n{files_report}"
        warnings.append((headline, details))
    return warnings


def format_area_corpus_over_cap_error(
    area: str,
    area_files: Sequence[tuple[str, int]],
    *,
    max_bytes: int,
    top_files: int = 10,
) -> str:
    """Format a hard-cap failure message for an area corpus sub-budget."""
    total_bytes = sum(size for _, size in area_files)
    largest_files = sorted(area_files, key=lambda item: (-item[1], item[0]))[:top_files]
    files_report = "\n".join(f"  {path} ({size} bytes)" for path, size in largest_files)
    return (
        f"unignored {area}/ corpus ({total_bytes} bytes across {len(area_files)} files) "
        f"exceeds {max_bytes} bytes ({_format_budget_unit(max_bytes)});\n"
        "exclude test helpers, harnesses, or non-production payloads in .ignore, "
        ".spannercgignore, and spannercg.json.\n"
        f"Largest unignored files in {area}/:\n{files_report}"
    )


def _is_test_module_path(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def find_unignored_test_only_support_modules(
    repo_root: Path,
    patterns: Sequence[str],
    is_ignored: Callable[[str, Sequence[str]], bool],
    *,
    allowed_paths: frozenset[str] = ALLOWED_UNIGNORED_SUPPORT_MODULES,
    pruned_dirs: frozenset[str] = _DEFAULT_PRUNED_DIRS,
) -> list[tuple[str, tuple[str, ...]]]:
    """Return unignored scripts/automation/*_support.py files imported only by tests/path_maps/ignored modules."""
    automation_dir = repo_root / "scripts" / "automation"
    if not automation_dir.is_dir():
        return []

    candidates: dict[str, str] = {}
    for path in sorted(automation_dir.glob("*_support.py")):
        if not path.is_file():
            continue
        rel = path.relative_to(repo_root).as_posix()
        if rel in allowed_paths or is_ignored(rel, patterns):
            continue
        candidates[path.stem] = rel
    if not candidates:
        return []

    candidate_stems = tuple(candidates)
    importers: dict[str, set[str]] = {stem: set() for stem in candidates}
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in pruned_dirs and not d.startswith(".")
        )
        dir_path = Path(dirpath)
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            py_path = dir_path / filename
            rel = py_path.relative_to(repo_root).as_posix()
            try:
                source = py_path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            if not any(stem in source for stem in candidate_stems):
                continue
            try:
                tree = ast.parse(source, filename=rel)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        leaf = alias.name.rsplit(".", 1)[-1]
                        if leaf in importers and candidates[leaf] != rel:
                            importers[leaf].add(rel)
                elif isinstance(node, ast.ImportFrom):
                    mod_leaf = (node.module or "").rsplit(".", 1)[-1]
                    if mod_leaf in importers and candidates[mod_leaf] != rel:
                        importers[mod_leaf].add(rel)
                    for alias in node.names:
                        if alias.name in importers and candidates[alias.name] != rel:
                            importers[alias.name].add(rel)

    flagged: set[str] = set()
    changed = True
    while changed:
        changed = False
        for stem, rel in candidates.items():
            if rel in flagged:
                continue
            imps = importers[stem]
            if not imps:
                continue
            if all(
                imp == "scripts/automation/path_maps.py"
                or _is_test_module_path(imp)
                or is_ignored(imp, patterns)
                or imp in flagged
                for imp in imps
            ):
                flagged.add(rel)
                changed = True

    stem_by_rel = {rel: stem for stem, rel in candidates.items()}
    return sorted((rel, tuple(sorted(importers[stem_by_rel[rel]]))) for rel in flagged)


def find_unignored_site_harnesses(
    files: Sequence[tuple[str, int]],
    *,
    searchable_source_paths: frozenset[str] = frozenset(),
) -> list[str]:
    """Return sorted unignored site smoke, parity, or audit harness paths."""
    offenders: list[str] = []
    for rel_path, _ in files:
        normalized = rel_path.replace("\\", "/").lstrip("/")
        if normalized in searchable_source_paths:
            continue
        path = Path(normalized)
        if path.suffix.lower() not in _SITE_HARNESS_EXTENSIONS:
            continue
        stem = path.stem
        if normalized.startswith("site/"):
            if _SITE_HARNESS_TOKEN_RE.search(stem):
                offenders.append(normalized)
        elif normalized.startswith("scripts/"):
            lower_stem = stem.lower()
            if (lower_stem.startswith("site_") or lower_stem.startswith("site-")) and (
                _SITE_HARNESS_TOKEN_RE.search(stem)
            ):
                offenders.append(normalized)
    return sorted(offenders)


def measure_unignored_inline_rust_test_bytes(
    repo_root: Path,
    files: Sequence[tuple[str, int]],
) -> tuple[int, list[tuple[str, int]]]:
    """Measure UTF-8 bytes occupied by inline #[cfg(test)] mod blocks in unignored .rs files."""
    total_bytes = 0
    per_file: list[tuple[str, int]] = []
    for rel_path, _ in files:
        if not rel_path.endswith(".rs"):
            continue
        try:
            text = (repo_root / rel_path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "cfg" not in text or "test" not in text or "mod" not in text or "{" not in text:
            continue
        if _INLINE_TEST_CFG_PREFILTER_RE.search(text) is None:
            continue
        if _INLINE_TEST_MOD_PREFILTER_RE.search(text) is None:
            continue
        spans = find_inline_test_module_spans(text, INLINE_TEST_CFG_RE)
        if not spans:
            continue
        lines = text.splitlines(keepends=True)
        file_bytes = sum(
            len(line.encode("utf-8"))
            for start_line, end_line in spans
            for line in lines[start_line - 1 : end_line]
        )
        if file_bytes > 0:
            total_bytes += file_bytes
            per_file.append((rel_path, file_bytes))
    per_file.sort(key=lambda item: (-item[1], item[0]))
    return total_bytes, per_file


@functools.lru_cache(maxsize=None)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a gitignore/ripgrep glob pattern to an anchored regex."""
    parts: list[str] = ["^"]
    idx = 0
    length = len(pattern)
    while idx < length:
        if pattern.startswith("**/", idx):
            parts.append("(?:.*/)?")
            idx += 3
        elif pattern.startswith("**", idx):
            parts.append(".*")
            idx += 2
        elif pattern[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif pattern[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(pattern[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _never_match(_normalized_path: str) -> bool:
    return False


def _has_fnmatch_meta(pattern: str) -> bool:
    return "*" in pattern or "?" in pattern or "[" in pattern


@functools.lru_cache(maxsize=None)
def _compile_single_pattern(pattern: str) -> Callable[[str], bool]:
    pat = pattern.strip().lstrip("/")
    if not pat:
        return _never_match

    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        if "*" not in prefix and "?" not in prefix:
            prefix_slash = prefix + "/"

            def _match_literal_subtree(normalized_path: str) -> bool:
                return normalized_path == prefix or normalized_path.startswith(prefix_slash)

            return _match_literal_subtree
        regex = _glob_to_regex(pat)

        def _match_glob_subtree(normalized_path: str) -> bool:
            return regex.match(normalized_path) is not None

        return _match_glob_subtree

    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        if "/" not in prefix:
            if not _has_fnmatch_meta(prefix):

                def _match_literal_dir_name(normalized_path: str) -> bool:
                    parts = normalized_path.split("/")
                    if len(parts) == 1:
                        return parts[0] == prefix
                    return prefix in parts[:-1]

                return _match_literal_dir_name

            def _match_dir_name(normalized_path: str) -> bool:
                parts = normalized_path.split("/")
                return any(
                    fnmatch.fnmatchcase(part, prefix) for part in parts[:-1]
                ) or fnmatch.fnmatchcase(normalized_path, prefix)

            return _match_dir_name
        if "*" not in prefix and "?" not in prefix:
            prefix_slash = prefix + "/"

            def _match_literal_dir(normalized_path: str) -> bool:
                return normalized_path == prefix or normalized_path.startswith(prefix_slash)

            return _match_literal_dir
        regex = _glob_to_regex(prefix + "/**")

        def _match_glob_dir(normalized_path: str) -> bool:
            return regex.match(normalized_path) is not None

        return _match_glob_dir

    if "/" not in pat:
        if not _has_fnmatch_meta(pat):

            def _match_literal_basename(normalized_path: str) -> bool:
                return normalized_path.rsplit("/", 1)[-1] == pat

            return _match_literal_basename

        def _match_basename(normalized_path: str) -> bool:
            basename = normalized_path.rsplit("/", 1)[-1]
            return fnmatch.fnmatchcase(normalized_path, pat) or fnmatch.fnmatchcase(basename, pat)

        return _match_basename

    if "*" not in pat and "?" not in pat:

        def _match_exact_path(normalized_path: str) -> bool:
            return normalized_path == pat

        return _match_exact_path

    regex = _glob_to_regex(pat)

    def _match_path_glob(normalized_path: str) -> bool:
        return regex.match(normalized_path) is not None

    return _match_path_glob


@dataclass(frozen=True)
class CompiledIgnorePatterns:
    """Indexed, immutable representation of .ignore rules for fast repeated matching."""

    has_negations: bool
    literal_exact_paths: frozenset[str] = frozenset()
    literal_basenames: frozenset[str] = frozenset()
    literal_dir_names: frozenset[str] = frozenset()
    literal_subtrees: frozenset[str] = frozenset()
    dir_name_globs: tuple[str, ...] = ()
    basename_globs: tuple[str, ...] = ()
    subtree_globs: tuple[re.Pattern[str], ...] = ()
    path_globs: tuple[re.Pattern[str], ...] = ()
    reversed_rules: tuple[tuple[bool, Callable[[str], bool]], ...] = ()

    @property
    def can_prune_dirs(self) -> bool:
        return not self.has_negations

    def is_ignored(self, rel_path: str) -> bool:
        normalized_path = rel_path.replace("\\", "/").lstrip("/")
        if self.has_negations:
            for negated, matcher in self.reversed_rules:
                if matcher(normalized_path):
                    return not negated
            return False

        if normalized_path in self.literal_exact_paths:
            return True

        parts = normalized_path.split("/")
        basename = parts[-1]
        if basename in self.literal_basenames:
            return True

        if self.literal_dir_names:
            if len(parts) == 1:
                if basename in self.literal_dir_names:
                    return True
            elif any(part in self.literal_dir_names for part in parts[:-1]):
                return True

        if self.literal_subtrees:
            if normalized_path in self.literal_subtrees:
                return True
            if len(parts) > 1:
                prefix = parts[0]
                if prefix in self.literal_subtrees:
                    return True
                for part in parts[1:-1]:
                    prefix = f"{prefix}/{part}"
                    if prefix in self.literal_subtrees:
                        return True

        for pat in self.dir_name_globs:
            if any(fnmatch.fnmatchcase(part, pat) for part in parts[:-1]) or fnmatch.fnmatchcase(
                normalized_path, pat
            ):
                return True

        for pat in self.basename_globs:
            if fnmatch.fnmatchcase(normalized_path, pat) or fnmatch.fnmatchcase(basename, pat):
                return True

        for regex in self.subtree_globs:
            if regex.match(normalized_path) is not None:
                return True

        for regex in self.path_globs:
            if regex.match(normalized_path) is not None:
                return True

        return False

    def is_dir_ignored(self, rel_dir: str) -> bool:
        """Return True only when every descendant under rel_dir is guaranteed ignored."""
        if self.has_negations:
            return False
        normalized_dir = rel_dir.replace("\\", "/").strip("/")
        if not normalized_dir:
            return False

        parts = normalized_dir.split("/")
        if self.literal_subtrees:
            if normalized_dir in self.literal_subtrees:
                return True
            if len(parts) > 1:
                prefix = parts[0]
                if prefix in self.literal_subtrees:
                    return True
                for part in parts[1:-1]:
                    prefix = f"{prefix}/{part}"
                    if prefix in self.literal_subtrees:
                        return True

        if self.literal_dir_names and any(part in self.literal_dir_names for part in parts):
            return True

        for pat in self.dir_name_globs:
            if any(fnmatch.fnmatchcase(part, pat) for part in parts):
                return True

        if self.subtree_globs:
            dir_probe = f"{normalized_dir}/"
            for regex in self.subtree_globs:
                if regex.match(dir_probe) is not None:
                    return True

        return False


@functools.lru_cache(maxsize=None)
def _compile_ignore_patterns_cached(patterns: tuple[str, ...]) -> CompiledIgnorePatterns:
    has_negations = any(raw.startswith("!") for raw in patterns)
    if has_negations:
        rules: list[tuple[bool, Callable[[str], bool]]] = []
        for raw_pattern in reversed(patterns):
            negated = raw_pattern.startswith("!")
            pat = raw_pattern[1:] if negated else raw_pattern
            matcher = _compile_single_pattern(pat)
            if matcher is not _never_match:
                rules.append((negated, matcher))
        return CompiledIgnorePatterns(has_negations=True, reversed_rules=tuple(rules))

    literal_exact_paths: set[str] = set()
    literal_basenames: set[str] = set()
    literal_dir_names: set[str] = set()
    literal_subtrees: set[str] = set()
    dir_name_globs: list[str] = []
    basename_globs: list[str] = []
    subtree_globs: list[re.Pattern[str]] = []
    path_globs: list[re.Pattern[str]] = []

    for raw_pattern in patterns:
        pat = raw_pattern.strip().lstrip("/")
        if not pat:
            continue
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if "*" not in prefix and "?" not in prefix:
                literal_subtrees.add(prefix)
            else:
                subtree_globs.append(_glob_to_regex(pat))
        elif pat.endswith("/"):
            prefix = pat.rstrip("/")
            if "/" not in prefix:
                if not _has_fnmatch_meta(prefix):
                    literal_dir_names.add(prefix)
                else:
                    dir_name_globs.append(prefix)
            elif "*" not in prefix and "?" not in prefix:
                literal_subtrees.add(prefix)
            else:
                subtree_globs.append(_glob_to_regex(prefix + "/**"))
        elif "/" not in pat:
            if not _has_fnmatch_meta(pat):
                literal_basenames.add(pat)
            else:
                basename_globs.append(pat)
        elif "*" not in pat and "?" not in pat:
            literal_exact_paths.add(pat)
        else:
            path_globs.append(_glob_to_regex(pat))

    return CompiledIgnorePatterns(
        has_negations=False,
        literal_exact_paths=frozenset(literal_exact_paths),
        literal_basenames=frozenset(literal_basenames),
        literal_dir_names=frozenset(literal_dir_names),
        literal_subtrees=frozenset(literal_subtrees),
        dir_name_globs=tuple(dir_name_globs),
        basename_globs=tuple(basename_globs),
        subtree_globs=tuple(subtree_globs),
        path_globs=tuple(path_globs),
    )


def compile_ignore_patterns(patterns: Sequence[str]) -> CompiledIgnorePatterns:
    """Return a cached compiled representation of .ignore patterns."""
    key = patterns if isinstance(patterns, tuple) else tuple(patterns)
    return _compile_ignore_patterns_cached(key)
