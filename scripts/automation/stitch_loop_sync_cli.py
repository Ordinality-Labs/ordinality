"""CLI argument parsing for `scripts/stitch_loop_sync.py`."""

from __future__ import annotations

import os

TYPE_CHECKING = False
if TYPE_CHECKING:
    import argparse
    from collections.abc import Mapping
    from typing import Any

DEFAULT_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_WAIT_FOR_INDEX_SECONDS = 0.0
DEFAULT_POLL_INTERVAL_SECONDS = 5.0


class _ParsedArgs:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


# Single declarative CLI flag table driving both `fast_parse_args` and `build_parser`.
# Tuple fields: (flag, dest, kind, default_or_key, help_text)
# kind: "mode" | "bool_opt" | "bool" | "path" | "str" | "float" | "int"
_CLI_FLAG_SPECS: tuple[tuple[str, str, str, Any, str], ...] = (
    ("--update", "update", "mode", False, "Validate SpannerCG status, build snapshot, and publish to Stitch."),
    ("--dry-run", "dry_run", "mode", False, "Validate SpannerCG status and build/validate snapshot without publishing (default)."),
    ("--compact", "compact", "bool_opt", True, "Build compact single-line snapshot JSON (default: --compact)."),
    ("--telemetry-out", "telemetry_out", "path", None, "Write structured timing and health JSON to this path."),
    ("--step-summary", "step_summary", "path", None, "Append a Markdown summary table to this path (e.g. $GITHUB_STEP_SUMMARY)."),
    ("--spannercg-json", "spannercg_json", "path", None, "Optional local SpannerCG status JSON file (skips live SpannerCG query)."),
    ("--snapshot-out", "snapshot_out", "path", None, "Optional output path for the built snapshot JSON."),
    ("--repo-root", "repo_root", "path", "repo_root", "Repository root directory."),
    ("--commit-sha", "commit_sha", "str", None, "Target commit SHA (defaults to git HEAD)."),
    ("--ord-bin", "ord_bin", "str", None, "Optional path to the ord binary forwarded to stitch_snapshot.py."),
    ("--allow-dirty", "allow_dirty", "bool", False, "Allow building a snapshot from a dirty working tree (local debugging only)."),
    ("--timeout", "timeout", "float", "default_timeout", "HTTP timeout in seconds for SpannerCG and Stitch requests."),
    ("--max-retries", "max_retries", "int", "default_max_retries", "Maximum retry attempts for transient HTTP 429/5xx and network errors."),
    ("--wait-for-index-seconds", "wait_for_index_seconds", "float", "default_wait_for_index_seconds", "Maximum seconds to poll SpannerCG while indexing catches up (default: 0, fail fast)."),
    ("--poll-interval-seconds", "poll_interval_seconds", "float", "default_poll_interval_seconds", "Maximum seconds between SpannerCG readiness polls when --wait-for-index-seconds > 0."),
    (
        "--initial-poll-interval-seconds",
        "initial_poll_interval_seconds",
        "float",
        "default_initial_poll_interval_seconds",
        "Optional initial seconds before doubling up to --poll-interval-seconds (defaults to --poll-interval-seconds for fixed-interval polling).",
    ),
    ("--skip-doc-drift-check", "skip_doc_drift_check", "bool", False, "Skip context doc-drift checks during snapshot build (when preflight already ran)."),
    (
        "--allow-ancestor-commit",
        "allow_ancestor_commit",
        "bool",
        False,
        "Accept an indexed ancestor commit SHA when no indexed code paths changed between spannercg.commit_sha and --commit-sha.",
    ),
)


def _resolve_flag_default(default_or_key: Any, dynamic_defaults: Mapping[str, Any]) -> Any:
    if isinstance(default_or_key, str) and default_or_key in dynamic_defaults:
        return dynamic_defaults[default_or_key]
    return default_or_key


def fast_parse_args(
    argv: list[str],
    *,
    repo_root: str | os.PathLike[str] = DEFAULT_REPO_ROOT,
    default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
    default_max_retries: int = DEFAULT_MAX_RETRIES,
    default_wait_for_index_seconds: float = DEFAULT_WAIT_FOR_INDEX_SECONDS,
    default_poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
    default_initial_poll_interval_seconds: float | None = None,
) -> _ParsedArgs | None:
    if any(tok in ("-h", "--help", "--") for tok in argv):
        return None
    dynamic_defaults = {
        "repo_root": repo_root,
        "default_timeout": default_timeout,
        "default_max_retries": default_max_retries,
        "default_wait_for_index_seconds": default_wait_for_index_seconds,
        "default_poll_interval_seconds": default_poll_interval_seconds,
        "default_initial_poll_interval_seconds": default_initial_poll_interval_seconds,
    }
    converters: dict[str, Any] = {"path": str, "str": str, "float": float, "int": int}
    ns: dict[str, Any] = {}
    bool_flags: dict[str, tuple[str, bool]] = {}
    val_flags: dict[str, tuple[str, Any]] = {}
    for flag, dest, kind, default_or_key, _help_text in _CLI_FLAG_SPECS:
        ns[dest] = _resolve_flag_default(default_or_key, dynamic_defaults)
        if kind in ("mode", "bool"):
            bool_flags[flag] = (dest, True)
        elif kind == "bool_opt":
            bool_flags[flag] = (dest, True)
            bool_flags[f"--no-{flag[2:]}"] = (dest, False)
        else:
            val_flags[flag] = (dest, converters[kind])
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok in bool_flags:
            dest, val = bool_flags[tok]
            ns[dest] = val
            idx += 1
        elif ("=" in tok and tok.startswith("--")) or tok in val_flags:
            if "=" in tok and tok.startswith("--"):
                flag, raw_val, step = *tok.split("=", 1), 1
            else:
                if idx + 1 >= len(argv):
                    return None
                flag, raw_val, step = tok, argv[idx + 1], 2
            if flag not in val_flags:
                return None
            dest, conv = val_flags[flag]
            try:
                ns[dest] = conv(raw_val)
            except ValueError:
                return None
            idx += step
        else:
            return None
    if ns["update"] and ns["dry_run"]:
        return None
    return _ParsedArgs(**ns)


def build_parser(
    *,
    repo_root: str | os.PathLike[str] = DEFAULT_REPO_ROOT,
    default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
    default_max_retries: int = DEFAULT_MAX_RETRIES,
    default_wait_for_index_seconds: float = DEFAULT_WAIT_FOR_INDEX_SECONDS,
    default_poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
    default_initial_poll_interval_seconds: float | None = None,
) -> argparse.ArgumentParser:
    import argparse
    from pathlib import Path

    dynamic_defaults = {
        "repo_root": Path(repo_root),
        "default_timeout": default_timeout,
        "default_max_retries": default_max_retries,
        "default_wait_for_index_seconds": default_wait_for_index_seconds,
        "default_poll_interval_seconds": default_poll_interval_seconds,
        "default_initial_poll_interval_seconds": default_initial_poll_interval_seconds,
    }
    type_map: dict[str, Any] = {"path": Path, "str": str, "float": float, "int": int}
    parser = argparse.ArgumentParser(
        description=(
            "Orchestrate SpannerCG status checks, offline stitch_snapshot.py "
            "build/validate, and Stitch Loop snapshot publishing."
        )
    )
    mode_group = parser.add_mutually_exclusive_group()
    for flag, _dest, kind, default_or_key, help_text in _CLI_FLAG_SPECS:
        default_val = _resolve_flag_default(default_or_key, dynamic_defaults)
        if kind == "mode":
            mode_group.add_argument(flag, action="store_true", help=help_text)
        elif kind == "bool":
            parser.add_argument(flag, action="store_true", help=help_text)
        elif kind == "bool_opt":
            parser.add_argument(
                flag, action=argparse.BooleanOptionalAction, default=default_val, help=help_text
            )
        else:
            parser.add_argument(
                flag, type=type_map[kind], default=default_val, help=help_text
            )
    return parser
