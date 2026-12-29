"""Support helpers for `scripts/stitch_loop_sync.py`."""

from __future__ import annotations

import sys
import time

TYPE_CHECKING = False
if TYPE_CHECKING:
    import argparse
    import os
    import threading
    from collections.abc import Callable, Mapping, Sequence
    from typing import Any

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY_S = 0.5
DEFAULT_RETRY_MAX_DELAY_S = 15.0
DEFAULT_WAIT_FOR_INDEX_SECONDS = 0.0
DEFAULT_POLL_INTERVAL_SECONDS = 5.0
RETRYABLE_HTTP_STATUSES = frozenset({429})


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


def has_live_spannercg_auth(env: Mapping[str, str]) -> bool:
    """Return True when bearer token or full GitHub OIDC credentials are present."""
    if env.get("SPANNERCG_ACCESS_TOKEN", "").strip() or env.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip():
        return True
    return all(
        env.get(key, "").strip()
        for key in (
            "GCP_WIF_PROVIDER",
            "GCP_WIF_SERVICE_ACCOUNT",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        )
    )


def is_retryable_http_status(code: int) -> bool:
    return code in RETRYABLE_HTTP_STATUSES or 500 <= code < 600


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
    import math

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
    import random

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


def http_json_request(
    url: str,
    *,
    payload: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    method: str = "POST",
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    secrets: Sequence[str] | None = None,
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_base_delay: float = DEFAULT_RETRY_BASE_DELAY_S,
    retry_max_delay: float = DEFAULT_RETRY_MAX_DELAY_S,
    on_retry: Callable[[], None] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    sync_error_cls: type[RuntimeError],
    redact_fn: Callable[[str, Sequence[str]], str],
    snapshot_secrets_fn: Callable[[Sequence[str] | None, threading.Lock | None], tuple[str, ...]],
) -> dict[str, Any]:
    import http.client
    import json
    import urllib.error
    import urllib.request

    req_headers = {"Accept": "application/json", "User-Agent": "ordinality-stitch-loop-sync/1"}
    if payload is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    retries = max(0, max_retries)
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    raw = ""

    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=payload, headers=req_headers, method=method)
        retry_headers: Any = None
        retryable = False
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
            break
        except urllib.error.HTTPError as exc:
            body = ""
            try:
                body = exc.read().decode("utf-8", errors="replace").strip()
            except Exception:
                body = ""
            detail = f" ({body[:240]})" if body else ""
            secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
            err_msg = redact_fn(f"HTTP {exc.code} from {url}{detail}", secret_snapshot)
            retryable = is_retryable_http_status(exc.code)
            retry_headers = getattr(exc, "headers", None)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
            detail = exc.reason if isinstance(exc, urllib.error.URLError) else (str(exc) or type(exc).__name__)
            err_msg = redact_fn(f"network error contacting {url}: {detail}", secret_snapshot)
            retryable = True

        if attempt < retries and retryable:
            delay = compute_retry_delay(
                attempt,
                base_delay=retry_base_delay,
                max_delay=retry_max_delay,
                headers=retry_headers,
            )
            if on_retry is not None:
                on_retry()
            sys.stderr.write(
                redact_fn(
                    f"warning: transient {err_msg}; retrying ({attempt + 1}/{retries}) in {delay:.2f}s\n",
                    secret_snapshot,
                )
            )
            sleeper(delay)
            continue
        raise sync_error_cls(err_msg) from None

    if not raw.strip():
        return {}
    secret_snapshot = snapshot_secrets_fn(secrets, secrets_lock)
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise sync_error_cls(
            redact_fn(f"invalid JSON response from {url}: {exc.msg}", secret_snapshot)
        ) from None
    if not isinstance(parsed, dict):
        raise sync_error_cls(redact_fn(f"expected JSON object response from {url}", secret_snapshot))
    return parsed


def exchange_github_oidc_for_gcp_token(
    env: Mapping[str, str],
    *,
    timeout: float,
    secrets: list[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    on_retry: Callable[[], None] | None = None,
    http_request_fn: Callable[..., dict[str, Any]],
    add_secret_fn: Callable[[list[str], str, threading.Lock | None], None],
    sync_error_cls: type[RuntimeError],
) -> str | None:
    """Exchange GitHub Actions OIDC JWT for a short-lived GCP access token if configured."""
    wif_provider = env.get("GCP_WIF_PROVIDER", "").strip()
    service_account = env.get("GCP_WIF_SERVICE_ACCOUNT", "").strip()
    req_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "").strip()
    req_token = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "").strip()
    if not (wif_provider and service_account and req_url and req_token):
        return None

    import json
    from urllib.parse import quote

    audience = f"https://iam.googleapis.com/{wif_provider.lstrip('/')}"
    sep = "&" if "?" in req_url else "?"
    oidc_resp = http_request_fn(
        f"{req_url}{sep}audience={quote(audience, safe='')}",
        payload=None,
        headers={"Authorization": f"Bearer {req_token}"},
        method="GET",
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    subject_token = str(oidc_resp.get("value", "")).strip()
    if not subject_token:
        raise sync_error_cls("GitHub OIDC endpoint returned an empty token")
    add_secret_fn(secrets, subject_token, secrets_lock)

    sts_body = json.dumps(
        {
            "audience": f"//iam.googleapis.com/{wif_provider.lstrip('/')}",
            "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
            "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
            "scope": "https://www.googleapis.com/auth/cloud-platform",
            "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
            "subjectToken": subject_token,
        }
    ).encode("utf-8")
    sts_resp = http_request_fn(
        "https://sts.googleapis.com/v1/token",
        payload=sts_body,
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    fed_token = str(sts_resp.get("access_token", "")).strip()
    if not fed_token:
        raise sync_error_cls("GCP STS token exchange returned no access_token")
    add_secret_fn(secrets, fed_token, secrets_lock)

    iam_url = (
        f"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
        f"{service_account}:generateAccessToken"
    )
    iam_body = json.dumps(
        {"scope": ["https://www.googleapis.com/auth/cloud-platform"]}
    ).encode("utf-8")
    iam_resp = http_request_fn(
        iam_url,
        payload=iam_body,
        headers={"Authorization": f"Bearer {fed_token}"},
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
    )
    access_token = str(iam_resp.get("accessToken", "")).strip()
    if not access_token:
        raise sync_error_cls("GCP IAM Credentials API returned no accessToken")
    add_secret_fn(secrets, access_token, secrets_lock)
    return access_token


def publish_snapshot_to_stitch(
    snapshot_bytes: bytes,
    *,
    api_url: str,
    api_key: str,
    commit_sha: str,
    timeout: float,
    secrets: Sequence[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    on_retry: Callable[[], None] | None = None,
    http_request_fn: Callable[..., dict[str, Any]],
) -> dict[str, Any]:
    """Upload the validated compact snapshot payload to Stitch."""
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Ordinality-Commit-Sha": commit_sha,
    }
    return http_request_fn(
        api_url,
        payload=snapshot_bytes,
        headers=headers,
        method="POST",
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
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
    repo_root: str | os.PathLike[str],
    default_timeout: float = DEFAULT_TIMEOUT_SECONDS,
    default_max_retries: int = DEFAULT_MAX_RETRIES,
    default_wait_for_index_seconds: float = DEFAULT_WAIT_FOR_INDEX_SECONDS,
    default_poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
) -> argparse.ArgumentParser:
    import argparse
    from pathlib import Path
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
        default=Path(repo_root),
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


def normalize_spannercg_cli_status(
    data: Mapping[str, Any],
    *,
    env: Mapping[str, str],
    canonical_repo: str,
) -> dict[str, Any]:
    """Normalize `spannercg status --json --repo ...` CLI output to the snapshot schema.

    Already-normalized status objects (where `repo` is a string) are returned as-is.
    """
    repo_block = data.get("repo")
    if not isinstance(repo_block, dict):
        return dict(data)

    identity = repo_block.get("identity") if isinstance(repo_block.get("identity"), dict) else {}
    scale = repo_block.get("scale") if isinstance(repo_block.get("scale"), dict) else {}
    quality = repo_block.get("quality") if isinstance(repo_block.get("quality"), dict) else {}
    freshness = repo_block.get("freshness") if isinstance(repo_block.get("freshness"), dict) else {}

    repo_id = (
        identity.get("repoId")
        if isinstance(identity.get("repoId"), str) and identity.get("repoId").strip()
        else env.get("SPANNERCG_REPO_ID", "").strip() or canonical_repo
    )
    project = (
        env.get("SPANNERCG_PROJECT", "").strip()
        or env.get("SPANNERCG_SPANNER_PROJECT", "").strip()
        or "ordinality-spannercg"
    )
    instance = (
        env.get("SPANNERCG_INSTANCE", "").strip()
        or env.get("SPANNERCG_SPANNER_INSTANCE", "").strip()
        or "spannercg-free"
    )
    status = repo_block.get("status") if isinstance(repo_block.get("status"), str) else ""

    normalized: dict[str, Any] = {
        "repo": repo_id,
        "project": project,
        "instance": instance,
        "status": status,
    }
    for key in ("files", "nodes", "edges"):
        val = scale.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            normalized[key] = val
    ref_pct = quality.get("refResolutionPct")
    if isinstance(ref_pct, (int, float)) and not isinstance(ref_pct, bool):
        normalized["references_resolved_pct"] = ref_pct
    head_sha = freshness.get("headShaFull")
    if isinstance(head_sha, str) and head_sha.strip():
        normalized["indexed_commit_sha"] = head_sha.strip()
    graph_db = identity.get("graphDatabase")
    if isinstance(graph_db, str) and graph_db.strip():
        normalized["graph_database"] = graph_db.strip()
    return normalized
