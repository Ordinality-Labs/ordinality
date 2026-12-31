"""Pure-stdlib helpers for repository search-corpus size budgets and headroom warnings.

Split out of ``agent_navigation_hygiene_support.py`` to stay below the 800-line
production file-size ratchet while re-exporting all symbols from that module.
"""

from __future__ import annotations

from collections.abc import Sequence

MAX_UNIGNORED_REPO_CORPUS_BYTES = 24 * 1024 * 1024
WARN_UNIGNORED_REPO_CORPUS_RATIO = 0.90

REQUIRED_ARCHIVE_MEDIA_BASELINE_IGNORE_ENTRIES: tuple[str, ...] = (
    "scripts/*-baseline.json",
    "docs/m2/**",
    "docs/m3/**",
    "docs/m4/**",
    "docs/m5/**",
    "docs/m6/**",
    "docs/m7/**",
    "docs/m8/**",
    "docs/m9/**",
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
    "**/*.test.ts",
    "**/*.spec.ts",
    "site/**/*.jpg",
    "site/**/*.jpeg",
    "site/**/*.png",
    "site/**/*.gif",
    "site/**/*.webp",
    "site/**/*.ico",
    "site/**/*.pdf",
    "site/**/*.woff",
    "site/**/*.woff2",
    "site/ordinality-icon.svg",
    "NOTICE",
    "site/site_audit*.py",
    "crates/pqvcs-cli-inspect/src/commands/log_export_html/assets.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/script_core.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/script_views.rs",
    "crates/pqvcs-cli-rehearse/src/rehearse/html_export/styles.rs",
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
