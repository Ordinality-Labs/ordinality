#!/usr/bin/env python3
"""Orchestrate SpannerCG status checks, Stitch snapshot assembly, and publishing.

Delegates all offline crate, doc-hash, and `ordinality.stitch.snapshot.v1`
validation logic to `scripts/automation/stitch_snapshot.py` while keeping
credentials and network I/O isolated to this runner.

Usage:
    python3 scripts/stitch_loop_sync.py --dry-run [--spannercg-json PATH]
    python3 scripts/stitch_loop_sync.py --update [--compact] [--telemetry-out PATH]
"""

from __future__ import annotations

import os
import sys
import time

TYPE_CHECKING = False
if TYPE_CHECKING:
    import argparse
    import threading
    from collections.abc import Callable, Mapping, Sequence
    from typing import Any

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))

if not __package__:
    try:
        from automation import stitch_snapshot
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_snapshot
        except ModuleNotFoundError:
            import stitch_snapshot
else:
    try:
        from scripts.automation import stitch_snapshot
    except ModuleNotFoundError:
        try:
            from automation import stitch_snapshot
        except ModuleNotFoundError:
            import stitch_snapshot

TELEMETRY_SCHEMA = "ordinality.stitch.sync.telemetry.v1"
DEFAULT_STITCH_API_URL = "https://stitch.googleapis.com/v1/snapshots"
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY_S = 0.5
DEFAULT_RETRY_MAX_DELAY_S = 15.0
DEFAULT_WAIT_FOR_INDEX_SECONDS = 0.0
DEFAULT_POLL_INTERVAL_SECONDS = 5.0
RETRYABLE_HTTP_STATUSES = frozenset({429})
PLACEHOLDER_API_KEYS = frozenset({"PASTE_STITCH_API_KEY_HERE", "YOUR_STITCH_API_KEY"})
PLACEHOLDER_URL_HOSTS = frozenset({"example", "example.com", "example.net", "example.org"})
PLACEHOLDER_URL_HOST_SUFFIXES = (".example", ".example.com", ".example.net", ".example.org")
REQUIRED_SPANNERCG_ENV = (
    "SPANNERCG_PROJECT",
    "SPANNERCG_INSTANCE",
    "SPANNERCG_REPO_ID",
)
SENSITIVE_ENV_KEYS = frozenset(
    {
        "STITCH_API_KEY",
        "SPANNERCG_ACCESS_TOKEN",
        "GOOGLE_OAUTH_ACCESS_TOKEN",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "GITHUB_TOKEN",
    }
)


class SyncError(RuntimeError):
    """Actionable failure during SpannerCG sync, snapshot build, or Stitch publish."""


def collect_secret_values(
    env: Mapping[str, str],
    extra_secrets: tuple[str, ...] = (),
) -> list[str]:
    """Collect non-empty secret values to redact from logs and diagnostics."""
    secrets: list[str] = []
    for key in sorted(SENSITIVE_ENV_KEYS):
        val = env.get(key, "").strip()
        if val:
            secrets.append(val)
    for key, val in env.items():
        lowered = key.lower()
        if any(tok in lowered for tok in stitch_snapshot.FORBIDDEN_SPANNERCG_KEYS):
            cleaned = val.strip()
            if cleaned and cleaned not in secrets:
                secrets.append(cleaned)
    for val in extra_secrets:
        cleaned = val.strip()
        if cleaned and cleaned not in secrets:
            secrets.append(cleaned)
    return sorted(set(secrets), key=len, reverse=True)


def redact_secrets(text: str, secrets: Sequence[str]) -> str:
    """Replace any secret literal in `text` with `[REDACTED]`."""
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _snapshot_secrets(
    secrets: Sequence[str] | None,
    secrets_lock: threading.Lock | None = None,
) -> tuple[str, ...]:
    if not secrets:
        return ()
    if secrets_lock is not None:
        with secrets_lock:
            return tuple(sorted({s for s in secrets if s}, key=len, reverse=True))
    return tuple(sorted({s for s in secrets if s}, key=len, reverse=True))


def _add_secret(
    secrets: list[str],
    value: str,
    secrets_lock: threading.Lock | None = None,
) -> None:
    cleaned = value.strip()
    if not cleaned:
        return
    if secrets_lock is not None:
        with secrets_lock:
            if cleaned not in secrets:
                secrets.append(cleaned)
    elif cleaned not in secrets:
        secrets.append(cleaned)


_SUPPORT_MODULE: Any = None


def _import_support() -> Any:
    global _SUPPORT_MODULE
    if _SUPPORT_MODULE is not None:
        return _SUPPORT_MODULE
    if not __package__:
        try:
            from automation import stitch_loop_sync_support
        except ModuleNotFoundError:
            pass
        else:
            _SUPPORT_MODULE = stitch_loop_sync_support
            return _SUPPORT_MODULE
    try:
        from scripts.automation import stitch_loop_sync_support
    except ModuleNotFoundError:
        try:
            from automation import stitch_loop_sync_support
        except ModuleNotFoundError:
            import stitch_loop_sync_support
    _SUPPORT_MODULE = stitch_loop_sync_support
    return _SUPPORT_MODULE


def _is_commit_hex(value: str) -> bool:
    return len(value) in (40, 64) and all(ch in "0123456789abcdefABCDEF" for ch in value)


def _resolve_commit_sha_fast(repo_root: str) -> str | None:
    git_entry = os.path.join(repo_root, ".git")
    if os.path.isdir(git_entry):
        git_dir = git_entry
    elif os.path.isfile(git_entry):
        try:
            with open(git_entry, encoding="utf-8") as handle:
                pointer = handle.read().strip()
        except OSError:
            return None
        if not pointer.startswith("gitdir:"):
            return None
        raw_dir = pointer[7:].strip()
        if not raw_dir:
            return None
        git_dir = raw_dir if os.path.isabs(raw_dir) else os.path.join(repo_root, raw_dir)
        if not os.path.isdir(git_dir):
            return None
    else:
        return None
    try:
        with open(os.path.join(git_dir, "HEAD"), encoding="utf-8") as handle:
            head_text = handle.read().strip()
    except OSError:
        return None
    if head_text.startswith("ref:"):
        ref_name = head_text[4:].strip()
        if not ref_name or ".." in ref_name.split("/"):
            return None
        try:
            with open(os.path.join(git_dir, *ref_name.split("/")), encoding="utf-8") as handle:
                ref_val = handle.read().strip()
        except OSError:
            return None
        return ref_val if _is_commit_hex(ref_val) else None
    return head_text if _is_commit_hex(head_text) else None


def resolve_commit_sha(repo_root: str | os.PathLike[str], explicit_sha: str | None = None) -> str:
    if explicit_sha and explicit_sha.strip():
        return explicit_sha.strip()
    root = os.fspath(repo_root)
    fast_sha = _resolve_commit_sha_fast(root)
    if fast_sha is not None:
        return fast_sha
    import subprocess

    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise SyncError(
            f"failed to resolve HEAD commit SHA in {repo_root}: {proc.stderr.strip()}"
        )
    return proc.stdout.strip()


def _is_placeholder_url(url: str) -> bool:
    return _import_support().is_placeholder_url(
        url, hosts=PLACEHOLDER_URL_HOSTS, suffixes=PLACEHOLDER_URL_HOST_SUFFIXES
    )


def validate_required_env(
    env: Mapping[str, str],
    *,
    dry_run: bool,
    using_spannercg_file: bool,
) -> dict[str, str]:
    """Validate required environment variables and fail fast with actionable guidance."""
    missing: list[str] = []
    config: dict[str, str] = {}

    for key in REQUIRED_SPANNERCG_ENV:
        val = env.get(key, "").strip()
        config[key] = val
        if not using_spannercg_file and not val:
            missing.append(key)

    stitch_key = env.get("STITCH_API_KEY", "").strip()
    if not dry_run:
        if not stitch_key:
            missing.append("STITCH_API_KEY")
        elif stitch_key in PLACEHOLDER_API_KEYS:
            raise SyncError(
                "STITCH_API_KEY is still set to a placeholder value; configure a real "
                "secret in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) or GitHub "
                "Actions secrets before running --update."
            )
    config["STITCH_API_KEY"] = stitch_key

    if missing:
        raise SyncError(
            "missing required environment variable(s): "
            + ", ".join(missing)
            + ". Run via `pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py "
            + ("--dry-run`" if dry_run else "--update`")
            + " or export them in CI (see infra/pulumi/README.md)."
        )

    spannercg_url = env.get("SPANNERCG_API_URL", "").strip()
    if not using_spannercg_file:
        if not spannercg_url:
            raise SyncError(
                "missing SPANNERCG_API_URL for live SpannerCG status query. "
                "Set SPANNERCG_API_URL or pass --spannercg-json <path> for offline verification."
            )
        if not dry_run and _is_placeholder_url(spannercg_url):
            raise SyncError(
                f"SPANNERCG_API_URL is still set to a placeholder host ({spannercg_url}); "
                "configure a real endpoint in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) "
                "or GitHub Actions secrets/variables before running --update."
            )

    stitch_url = env.get("STITCH_API_URL", "").strip()
    if not dry_run and stitch_url and _is_placeholder_url(stitch_url):
        raise SyncError(
            f"STITCH_API_URL is still set to a placeholder host ({stitch_url}); "
            "configure a real endpoint or unset STITCH_API_URL to use the default Stitch API."
        )

    return config


def _http_json_request(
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
) -> dict[str, Any]:
    return _import_support().http_json_request(
        url,
        payload=payload,
        headers=headers,
        method=method,
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        retry_base_delay=retry_base_delay,
        retry_max_delay=retry_max_delay,
        on_retry=on_retry,
        sleep_fn=sleep_fn,
        sync_error_cls=SyncError,
        redact_fn=redact_secrets,
        snapshot_secrets_fn=_snapshot_secrets,
    )


def _exchange_github_oidc_for_gcp_token(
    env: Mapping[str, str],
    *,
    timeout: float,
    secrets: list[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    on_retry: Callable[[], None] | None = None,
) -> str | None:
    """Exchange GitHub Actions OIDC JWT for a short-lived GCP access token if configured."""
    return _import_support().exchange_github_oidc_for_gcp_token(
        env,
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
        http_request_fn=_http_json_request,
        add_secret_fn=_add_secret,
        sync_error_cls=SyncError,
    )


def load_spannercg_ignore_file(
    repo_root: str | os.PathLike[str],
    env: Mapping[str, str],
) -> tuple[str, list[str]] | None:
    """Validate and load `SPANNERCG_IGNORE_FILE` from `repo_root` when configured."""
    raw_path = env.get("SPANNERCG_IGNORE_FILE", "").strip()
    if not raw_path:
        return None
    resolved_root = os.path.realpath(os.fspath(repo_root))
    candidate = os.path.realpath(os.path.join(resolved_root, raw_path))
    try:
        inside = os.path.commonpath([candidate, resolved_root]) == resolved_root
    except ValueError:
        inside = False
    if not inside:
        raise SyncError(
            f"SPANNERCG_IGNORE_FILE must stay inside repository root ({resolved_root}): {raw_path!r}"
        ) from None
    if candidate == resolved_root or not os.path.isfile(candidate):
        raise SyncError(f"SPANNERCG_IGNORE_FILE not found: {raw_path!r}")
    rel_path = os.path.relpath(candidate, resolved_root).replace("\\", "/")
    with open(candidate, encoding="utf-8") as handle:
        patterns = [
            line.strip()
            for line in handle.read().splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    return rel_path, patterns


def _is_pollable_spannercg_errors(errors: Sequence[str], spannercg: Any) -> bool:
    """Return True only when SpannerCG is non-ready/stale with no fatal validation errors."""
    return _import_support().is_pollable_spannercg_errors(errors, spannercg)


def normalize_spannercg_cli_status(
    data: Mapping[str, Any],
    *,
    env: Mapping[str, str],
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
        else env.get("SPANNERCG_REPO_ID", "").strip() or stitch_snapshot.CANONICAL_SPANNERCG_REPO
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


def fetch_spannercg_status(
    *,
    spannercg_json_path: str | os.PathLike[str] | None,
    env: Mapping[str, str],
    commit_sha: str,
    dry_run: bool,
    timeout: float,
    secrets: list[str],
    repo_root: str | os.PathLike[str] = REPO_ROOT,
    secrets_lock: threading.Lock | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    on_retry: Callable[[], None] | None = None,
    wait_for_index_seconds: float = DEFAULT_WAIT_FOR_INDEX_SECONDS,
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
    poll_stats: dict[str, Any] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    monotonic_fn: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Load SpannerCG status from a local file or query the live SpannerCG endpoint."""
    import json

    if spannercg_json_path is not None:
        cg_path = os.fspath(spannercg_json_path)
        if not os.path.isfile(cg_path):
            raise SyncError(f"SpannerCG status file not found: {spannercg_json_path}")
        try:
            with open(cg_path, encoding="utf-8") as handle:
                data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise SyncError(
                f"invalid JSON in {spannercg_json_path}: {exc.msg}"
            ) from None
        if not isinstance(data, dict):
            raise SyncError(f"SpannerCG status file must contain a JSON object: {spannercg_json_path}")
        return normalize_spannercg_cli_status(data, env=env)

    ignore_spec = load_spannercg_ignore_file(repo_root, env)
    api_url = env["SPANNERCG_API_URL"].strip()
    headers: dict[str, str] = {}
    token = (
        env.get("SPANNERCG_ACCESS_TOKEN", "").strip()
        or env.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip()
    )
    if not token:
        token = (
            _exchange_github_oidc_for_gcp_token(
                env,
                timeout=timeout,
                secrets=secrets,
                secrets_lock=secrets_lock,
                max_retries=max_retries,
                on_retry=on_retry,
            )
            or ""
        )
    if token:
        headers["Authorization"] = f"Bearer {token}"

    payload_dict: dict[str, Any] = {
        "project": env["SPANNERCG_PROJECT"].strip(),
        "instance": env["SPANNERCG_INSTANCE"].strip(),
        "repo": env["SPANNERCG_REPO_ID"].strip(),
        "commit_sha": commit_sha,
        "mode": "dry-run" if dry_run else "update",
    }
    if ignore_spec is not None:
        ignore_rel_path, ignore_patterns = ignore_spec
        payload_dict["ignore_file"] = ignore_rel_path
        payload_dict["ignore_patterns"] = ignore_patterns

    request_body = json.dumps(payload_dict).encode("utf-8")
    clock = monotonic_fn if monotonic_fn is not None else time.monotonic
    sleeper = sleep_fn if sleep_fn is not None else time.sleep
    wait_budget = max(0.0, wait_for_index_seconds)
    poll_interval = max(0.0, poll_interval_seconds)
    poll_start = clock()
    deadline = poll_start + wait_budget
    attempts = 0

    while True:
        attempts += 1
        if poll_stats is not None:
            poll_stats["attempts"] = attempts
        response = _http_json_request(
            api_url,
            payload=request_body,
            headers=headers,
            method="POST",
            timeout=timeout,
            secrets=secrets,
            secrets_lock=secrets_lock,
            max_retries=max_retries,
            on_retry=on_retry,
            sleep_fn=sleep_fn,
        )
        data = response["spannercg"] if isinstance(response.get("spannercg"), dict) else response
        if poll_stats is not None:
            poll_stats["wait_s"] = round(max(0.0, clock() - poll_start), 4)
        if wait_budget <= 0.0:
            return data
        cg_errors = stitch_snapshot.validate_spannercg_block(
            data,
            expected_commit_sha=commit_sha or None,
        )
        if not cg_errors or not _is_pollable_spannercg_errors(cg_errors, data):
            return data
        remaining = deadline - clock()
        if remaining <= 0.0:
            return data
        sleep_s = min(poll_interval, remaining)
        sys.stderr.write(
            redact_secrets(
                f"info: waiting for SpannerCG index readiness (attempt {attempts}, "
                f"sleeping {sleep_s:.2f}s, {remaining:.1f}s remaining): {'; '.join(cg_errors)}\n",
                _snapshot_secrets(secrets, secrets_lock),
            )
        )
        sleeper(sleep_s)


def extract_references_resolved_pct(spannercg: Mapping[str, Any]) -> float | int | None:
    if spannercg.get("references_resolved_pct") is not None:
        val = spannercg.get("references_resolved_pct")
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return val
    stats = spannercg.get("stats")
    if isinstance(stats, dict):
        val = stats.get("references_resolved_pct")
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return val
    return None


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
) -> dict[str, Any]:
    """Upload the validated compact snapshot payload to Stitch."""
    return _import_support().publish_snapshot_to_stitch(
        snapshot_bytes,
        api_url=api_url,
        api_key=api_key,
        commit_sha=commit_sha,
        timeout=timeout,
        secrets=secrets,
        secrets_lock=secrets_lock,
        max_retries=max_retries,
        on_retry=on_retry,
        http_request_fn=_http_json_request,
    )


def render_step_summary(telemetry: Mapping[str, Any]) -> str:
    """Render a concise Markdown summary suitable for `$GITHUB_STEP_SUMMARY`."""
    return _import_support().render_step_summary(telemetry)


def _write_telemetry_and_summary(
    telemetry: dict[str, Any],
    *,
    telemetry_out: str | os.PathLike[str] | None,
    step_summary: str | os.PathLike[str] | None,
    secrets: Sequence[str],
) -> None:
    import json

    line = redact_secrets(json.dumps(telemetry, separators=(",", ":")), secrets)
    if telemetry_out is not None:
        out_path = os.fspath(telemetry_out)
        parent = os.path.dirname(out_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write(line + "\n")
    if step_summary is not None:
        sum_path = os.fspath(step_summary)
        parent = os.path.dirname(sum_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        summary_md = redact_secrets(render_step_summary(telemetry), secrets)
        with open(sum_path, "a", encoding="utf-8") as handle:
            handle.write(summary_md)
    sys.stdout.write(line + "\n")


def run_sync(
    *,
    repo_root: str | os.PathLike[str],
    dry_run: bool,
    compact: bool,
    env: Mapping[str, str],
    spannercg_json: str | os.PathLike[str] | None = None,
    snapshot_out: str | os.PathLike[str] | None = None,
    telemetry_out: str | os.PathLike[str] | None = None,
    step_summary: str | os.PathLike[str] | None = None,
    commit_sha: str | None = None,
    ord_bin: str | None = None,
    allow_dirty: bool = False,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    wait_for_index_seconds: float = DEFAULT_WAIT_FOR_INDEX_SECONDS,
    poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
    skip_doc_drift_check: bool = False,
) -> tuple[int, dict[str, Any]]:
    t_total_start = time.monotonic()
    secrets = collect_secret_values(env)
    secrets_lock: Any = None
    retry_lock: Any = None
    mode = "dry-run" if dry_run else "update"

    explicit_sha = commit_sha.strip() if commit_sha and commit_sha.strip() else ""

    telemetry: dict[str, Any] = {
        "schema": TELEMETRY_SCHEMA,
        "mode": mode,
        "status": "error",
        "commit_sha": explicit_sha,
        "repo": env.get("SPANNERCG_REPO_ID", "").strip() or None,
        "project": env.get("SPANNERCG_PROJECT", "").strip() or None,
        "instance": env.get("SPANNERCG_INSTANCE", "").strip() or None,
        "published": False,
        "compact": compact,
        "payload_bytes": 0,
        "references_resolved_pct": None,
        "spannercg_status": None,
        "spannercg_poll_attempts": 0,
        "spannercg_wait_s": 0.0,
        "spannercg_s": 0.0,
        "snapshot_build_s": 0.0,
        "snapshot_validate_s": 0.0,
        "overlap_wall_s": 0.0,
        "stitch_upload_s": 0.0,
        "http_retries": 0,
        "total_turnaround_s": 0.0,
    }

    def record_retry() -> None:
        if retry_lock is not None:
            with retry_lock:
                telemetry["http_retries"] += 1
        else:
            telemetry["http_retries"] += 1

    try:
        if not (wait_for_index_seconds >= 0.0 and wait_for_index_seconds != float("inf")):
            raise SyncError("--wait-for-index-seconds must be a finite non-negative number")
        if not (poll_interval_seconds >= 0.0 and poll_interval_seconds != float("inf")):
            raise SyncError("--poll-interval-seconds must be a finite non-negative number")
        config = validate_required_env(
            env,
            dry_run=dry_run,
            using_spannercg_file=spannercg_json is not None,
        )
        if explicit_sha:
            resolved_sha = explicit_sha
        elif spannercg_json is None:
            resolved_sha = resolve_commit_sha(repo_root)
        else:
            resolved_sha = ""
        if resolved_sha:
            telemetry["commit_sha"] = resolved_sha

        poll_stats: dict[str, Any] = {"attempts": 0, "wait_s": 0.0}

        def _fetch_cg_branch() -> tuple[dict[str, Any], float]:
            t0 = time.monotonic()
            data = fetch_spannercg_status(
                spannercg_json_path=spannercg_json,
                env=env,
                commit_sha=resolved_sha,
                dry_run=dry_run,
                timeout=timeout,
                secrets=secrets,
                repo_root=repo_root,
                secrets_lock=secrets_lock,
                max_retries=max_retries,
                on_retry=record_retry,
                wait_for_index_seconds=wait_for_index_seconds,
                poll_interval_seconds=poll_interval_seconds,
                poll_stats=poll_stats,
            )
            return data, round(time.monotonic() - t0, 4)

        def _build_local_branch() -> tuple[dict[str, Any], float]:
            t0 = time.monotonic()
            try:
                built = stitch_snapshot.build_snapshot(
                    repo_root,
                    spannercg=None,
                    ord_bin=ord_bin,
                    require_clean=not allow_dirty,
                    require_spannercg=False,
                    compact=compact,
                    check_doc_drift=not skip_doc_drift_check,
                )
            except Exception as exc:
                is_cpe = stitch_snapshot._is_called_process_error(exc)
                if not isinstance(exc, (ValueError, OSError)) and not is_cpe:
                    raise
                detail = str(exc)
                if is_cpe and getattr(exc, "stderr", None):
                    detail = f"{detail}: {exc.stderr.strip()}"
                raise SyncError(
                    redact_secrets(
                        f"snapshot build failed: {detail}",
                        _snapshot_secrets(secrets, secrets_lock),
                    )
                ) from None
            return built, round(time.monotonic() - t0, 4)

        t_overlap_start = time.monotonic()
        cg_error: BaseException | None = None
        build_error: BaseException | None = None
        spannercg_data: dict[str, Any] | None = None
        payload: dict[str, Any] | None = None
        if spannercg_json is None:
            import threading

            secrets_lock = threading.Lock()
            retry_lock = threading.Lock()
            cg_result: list[tuple[dict[str, Any], float]] = []

            def _cg_worker() -> None:
                nonlocal cg_error
                try:
                    cg_result.append(_fetch_cg_branch())
                except BaseException as exc:
                    cg_error = exc

            cg_thread = threading.Thread(target=_cg_worker, daemon=True)
            cg_thread.start()
            try:
                payload, telemetry["snapshot_build_s"] = _build_local_branch()
            except BaseException as exc:
                build_error = exc
            cg_thread.join()
            if cg_result:
                spannercg_data, telemetry["spannercg_s"] = cg_result[0]
        else:
            if not os.path.isfile(os.fspath(spannercg_json)):
                cg_error = SyncError(f"SpannerCG status file not found: {spannercg_json}")
            else:
                try:
                    payload, telemetry["snapshot_build_s"] = _build_local_branch()
                except BaseException as exc:
                    build_error = exc
                try:
                    spannercg_data, telemetry["spannercg_s"] = _fetch_cg_branch()
                except BaseException as exc:
                    cg_error = exc
        telemetry["overlap_wall_s"] = round(time.monotonic() - t_overlap_start, 4)
        telemetry["spannercg_poll_attempts"] = int(poll_stats["attempts"])
        telemetry["spannercg_wait_s"] = float(poll_stats["wait_s"])

        if cg_error is not None:
            raise cg_error
        if build_error is not None:
            raise build_error
        assert spannercg_data is not None
        assert payload is not None

        if not resolved_sha:
            head_full = str((payload.get("git") or {}).get("head_full") or "").strip()
            resolved_sha = head_full if head_full else resolve_commit_sha(repo_root)
            telemetry["commit_sha"] = resolved_sha

        telemetry["repo"] = spannercg_data.get("repo") or telemetry["repo"]
        telemetry["project"] = spannercg_data.get("project") or telemetry["project"]
        telemetry["instance"] = spannercg_data.get("instance") or telemetry["instance"]
        telemetry["spannercg_status"] = spannercg_data.get("status")
        telemetry["references_resolved_pct"] = extract_references_resolved_pct(spannercg_data)

        t_validate_start = time.monotonic()
        cg_errors = stitch_snapshot.validate_spannercg_block(
            spannercg_data,
            expected_commit_sha=resolved_sha,
        )
        if cg_errors:
            if wait_for_index_seconds > 0 and _is_pollable_spannercg_errors(cg_errors, spannercg_data):
                raise SyncError(
                    f"SpannerCG index did not become ready within {wait_for_index_seconds:.1f}s "
                    f"({telemetry['spannercg_poll_attempts']} attempts): " + "; ".join(cg_errors)
                )
            raise SyncError(
                "SpannerCG status validation failed: " + "; ".join(cg_errors)
            )
        payload["spannercg"] = spannercg_data
        telemetry["snapshot_validate_s"] = round(time.monotonic() - t_validate_start, 4)

        import json

        rendered = (
            json.dumps(payload, separators=(",", ":"))
            if compact
            else json.dumps(payload, indent=2)
        ) + "\n"
        snapshot_bytes = rendered.encode("utf-8")
        if snapshot_out is not None:
            snap_path = os.fspath(snapshot_out)
            parent = os.path.dirname(snap_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(snap_path, "wb") as handle:
                handle.write(snapshot_bytes)
        telemetry["payload_bytes"] = len(snapshot_bytes)

        if not dry_run:
            t_upload_start = time.monotonic()
            stitch_url = env.get("STITCH_API_URL", "").strip() or DEFAULT_STITCH_API_URL
            publish_snapshot_to_stitch(
                snapshot_bytes,
                api_url=stitch_url,
                api_key=config["STITCH_API_KEY"],
                commit_sha=resolved_sha,
                timeout=timeout,
                secrets=secrets,
                secrets_lock=secrets_lock,
                max_retries=max_retries,
                on_retry=record_retry,
            )
            telemetry["stitch_upload_s"] = round(time.monotonic() - t_upload_start, 4)
            telemetry["published"] = True

        telemetry["status"] = "ok"
        telemetry["total_turnaround_s"] = round(time.monotonic() - t_total_start, 4)
        _write_telemetry_and_summary(
            telemetry,
            telemetry_out=telemetry_out,
            step_summary=step_summary,
            secrets=_snapshot_secrets(secrets, secrets_lock),
        )
        return 0, telemetry
    except Exception as exc:
        final_secrets = _snapshot_secrets(secrets, secrets_lock)
        if isinstance(exc, SyncError):
            raw_msg = str(exc)
        else:
            detail = str(exc).strip()
            raw_msg = (
                f"unexpected sync error ({type(exc).__name__}): {detail}"
                if detail
                else f"unexpected sync error ({type(exc).__name__})"
            )
        safe_err = redact_secrets(raw_msg, final_secrets)
        telemetry["status"] = "error"
        telemetry["error"] = safe_err
        telemetry["total_turnaround_s"] = round(time.monotonic() - t_total_start, 4)
        sys.stderr.write(f"error: {safe_err}\n")
        _write_telemetry_and_summary(
            telemetry,
            telemetry_out=telemetry_out,
            step_summary=step_summary,
            secrets=final_secrets,
        )
        return 1, telemetry


class _ParsedArgs:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


def _fast_parse_args(argv: list[str]) -> _ParsedArgs | None:
    if any(tok in ("-h", "--help", "--") for tok in argv):
        return None
    ns: dict[str, Any] = {
        "update": False,
        "dry_run": False,
        "compact": True,
        "telemetry_out": None,
        "step_summary": None,
        "spannercg_json": None,
        "snapshot_out": None,
        "repo_root": REPO_ROOT,
        "commit_sha": None,
        "ord_bin": None,
        "allow_dirty": False,
        "timeout": DEFAULT_TIMEOUT_SECONDS,
        "max_retries": DEFAULT_MAX_RETRIES,
        "wait_for_index_seconds": DEFAULT_WAIT_FOR_INDEX_SECONDS,
        "poll_interval_seconds": DEFAULT_POLL_INTERVAL_SECONDS,
        "skip_doc_drift_check": False,
    }
    bool_flags: dict[str, tuple[str, bool]] = {
        "--update": ("update", True),
        "--dry-run": ("dry_run", True),
        "--compact": ("compact", True),
        "--no-compact": ("compact", False),
        "--allow-dirty": ("allow_dirty", True),
        "--skip-doc-drift-check": ("skip_doc_drift_check", True),
    }
    val_flags: dict[str, tuple[str, Any]] = {
        "--telemetry-out": ("telemetry_out", str),
        "--step-summary": ("step_summary", str),
        "--spannercg-json": ("spannercg_json", str),
        "--snapshot-out": ("snapshot_out", str),
        "--repo-root": ("repo_root", str),
        "--commit-sha": ("commit_sha", str),
        "--ord-bin": ("ord_bin", str),
        "--timeout": ("timeout", float),
        "--max-retries": ("max_retries", int),
        "--wait-for-index-seconds": ("wait_for_index_seconds", float),
        "--poll-interval-seconds": ("poll_interval_seconds", float),
    }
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


def build_parser() -> argparse.ArgumentParser:
    return _import_support().build_parser(
        repo_root=REPO_ROOT,
        default_timeout=DEFAULT_TIMEOUT_SECONDS,
        default_max_retries=DEFAULT_MAX_RETRIES,
        default_wait_for_index_seconds=DEFAULT_WAIT_FOR_INDEX_SECONDS,
        default_poll_interval_seconds=DEFAULT_POLL_INTERVAL_SECONDS,
    )


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args = _fast_parse_args(raw_argv)
    if args is None:
        args = build_parser().parse_args(raw_argv)
    dry_run = not args.update
    rc, _ = run_sync(
        repo_root=os.path.realpath(os.fspath(args.repo_root)),
        dry_run=dry_run,
        compact=args.compact,
        env=os.environ,
        spannercg_json=args.spannercg_json,
        snapshot_out=args.snapshot_out,
        telemetry_out=args.telemetry_out,
        step_summary=args.step_summary,
        commit_sha=args.commit_sha,
        ord_bin=args.ord_bin,
        allow_dirty=args.allow_dirty,
        timeout=args.timeout,
        max_retries=args.max_retries,
        wait_for_index_seconds=args.wait_for_index_seconds,
        poll_interval_seconds=args.poll_interval_seconds,
        skip_doc_drift_check=args.skip_doc_drift_check,
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
