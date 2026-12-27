"""Support helpers for `scripts/stitch_loop_sync.py`."""

from __future__ import annotations

import argparse
import math
import random
from pathlib import Path
from typing import Any, Mapping, Sequence


def is_placeholder_url(
    url: str,
    *,
    hosts: frozenset[str],
    suffixes: tuple[str, ...],
) -> bool:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").rstrip(".").lower()
    if not host:
        return False
    return host in hosts or any(host.endswith(suffix) for suffix in suffixes)


def parse_retry_after(headers: Any, max_delay: float) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if raw is None:
        return None
    try:
        parsed = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed) or parsed < 0:
        return None
    return min(parsed, max_delay)


def compute_retry_delay(
    attempt: int,
    *,
    base_delay: float,
    max_delay: float,
    headers: Any = None,
) -> float:
    retry_after = parse_retry_after(headers, max_delay)
    if retry_after is not None:
        return retry_after
    capped = min(base_delay * (2**attempt), max_delay)
    return min(max_delay, capped * (0.5 + 0.5 * random.random()))


def is_pollable_spannercg_errors(errors: Sequence[str], spannercg: Any) -> bool:
    """Return True only when SpannerCG is non-ready/stale with no fatal validation errors."""
    if not errors or not isinstance(spannercg, dict) or not spannercg:
        return False
    fatal_prefixes = (
        "spannercg block is missing or empty",
        "spannercg block must not contain credential field",
        "spannercg.repo uses retired repository slug",
        "spannercg.status reports unhealthy state:",
        "spannercg.repo must be a non-empty string",
        "spannercg.project must be a non-empty string",
        "spannercg.status must be a non-empty string",
        "spannercg.commit_sha must be a non-empty string",
    )
    if any(err.startswith(fatal_prefixes) for err in errors):
        return False
    return any(
        err.startswith("spannercg.status reports non-ready indexing state")
        or err.startswith("spannercg.commit_sha mismatch")
        for err in errors
    )


def render_step_summary(telemetry: Mapping[str, Any]) -> str:
    """Render a concise Markdown summary suitable for `$GITHUB_STEP_SUMMARY`."""
    status = str(telemetry.get("status", "unknown"))
    badge = "PASS" if status == "ok" else "FAIL"
    lines = [
        f"## Stitch Loop Sync ({badge})",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Mode | `{telemetry.get('mode', 'unknown')}` |",
        f"| Commit SHA | `{telemetry.get('commit_sha', 'unknown')}` |",
        f"| Published | `{telemetry.get('published', False)}` |",
        f"| SpannerCG Status | `{telemetry.get('spannercg_status', 'unknown')}` |",
        f"| SpannerCG Polling | `attempts={telemetry.get('spannercg_poll_attempts', 0)}, wait={telemetry.get('spannercg_wait_s', 0.0):.3f}s` |",
        f"| References Resolved | `{telemetry.get('references_resolved_pct', 'n/a')}%` |",
        f"| Snapshot Bytes | `{telemetry.get('payload_bytes', 0)}` |",
        f"| HTTP Retries | `{telemetry.get('http_retries', 0)}` |",
        f"| Total Turnaround | `{telemetry.get('total_turnaround_s', 0.0):.3f}s` |",
        (
            f"| Phase Timings | overlap=`{telemetry.get('overlap_wall_s', 0.0):.3f}s` "
            f"(spannercg=`{telemetry.get('spannercg_s', 0.0):.3f}s`, "
            f"build=`{telemetry.get('snapshot_build_s', 0.0):.3f}s`), "
            f"validate=`{telemetry.get('snapshot_validate_s', 0.0):.3f}s`, "
            f"upload=`{telemetry.get('stitch_upload_s', 0.0):.3f}s` |"
        ),
    ]
    if telemetry.get("error"):
        lines.extend(["", f"**Error:** {telemetry['error']}"])
    return "\n".join(lines) + "\n"


def build_parser(
    *,
    repo_root: Path,
    default_timeout: float,
    default_max_retries: int,
    default_wait_for_index_seconds: float,
    default_poll_interval_seconds: float,
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Orchestrate SpannerCG status checks, offline stitch_snapshot.py "
            "build/validate, and Stitch Loop snapshot publishing."
        )
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--update",
        action="store_true",
        help="Validate SpannerCG status, build snapshot, and publish to Stitch.",
    )
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate SpannerCG status and build/validate snapshot without publishing (default).",
    )
    parser.add_argument(
        "--compact",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Build compact single-line snapshot JSON (default: --compact).",
    )
    parser.add_argument(
        "--telemetry-out",
        type=Path,
        default=None,
        help="Write structured timing and health JSON to this path.",
    )
    parser.add_argument(
        "--step-summary",
        type=Path,
        default=None,
        help="Append a Markdown summary table to this path (e.g. $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--spannercg-json",
        type=Path,
        default=None,
        help="Optional local SpannerCG status JSON file (skips live SpannerCG query).",
    )
    parser.add_argument(
        "--snapshot-out",
        type=Path,
        default=None,
        help="Optional output path for the built snapshot JSON.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=repo_root,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--commit-sha",
        type=str,
        default=None,
        help="Target commit SHA (defaults to git HEAD).",
    )
    parser.add_argument(
        "--ord-bin",
        type=str,
        default=None,
        help="Optional path to the ord binary forwarded to stitch_snapshot.py.",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow building a snapshot from a dirty working tree (local debugging only).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=default_timeout,
        help="HTTP timeout in seconds for SpannerCG and Stitch requests.",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=default_max_retries,
        help="Maximum retry attempts for transient HTTP 429/5xx and network errors.",
    )
    parser.add_argument(
        "--wait-for-index-seconds",
        type=float,
        default=default_wait_for_index_seconds,
        help="Maximum seconds to poll SpannerCG while indexing catches up (default: 0, fail fast).",
    )
    parser.add_argument(
        "--poll-interval-seconds",
        type=float,
        default=default_poll_interval_seconds,
        help="Seconds between SpannerCG readiness polls when --wait-for-index-seconds > 0.",
    )
    parser.add_argument(
        "--skip-doc-drift-check",
        action="store_true",
        help="Skip context doc-drift checks during snapshot build (when preflight already ran).",
    )
    return parser
