"""Support helpers for `scripts/stitch_loop_sync.py`."""

from __future__ import annotations

import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    import argparse
    import threading
    from collections.abc import Callable, Mapping, Sequence
    from typing import Any

_HTTP_MODULE: Any = None
_HTTP_EXPORTS = frozenset(
    {
        "KeepAliveConnectionPool",
        "_should_use_urllib_fallback",
        "compute_retry_delay",
        "get_http_pool",
        "http_json_request",
        "is_retryable_http_status",
        "parse_retry_after",
    }
)


def _import_http() -> Any:
    global _HTTP_MODULE
    if _HTTP_MODULE is not None:
        return _HTTP_MODULE
    if not __package__:
        try:
            from automation import stitch_loop_sync_http
        except ModuleNotFoundError:
            pass
        else:
            _HTTP_MODULE = stitch_loop_sync_http
            return _HTTP_MODULE
    try:
        from scripts.automation import stitch_loop_sync_http
    except ModuleNotFoundError:
        try:
            from automation import stitch_loop_sync_http
        except ModuleNotFoundError:
            import stitch_loop_sync_http
    _HTTP_MODULE = stitch_loop_sync_http
    return _HTTP_MODULE


def close_http_pool() -> None:
    if _HTTP_MODULE is not None:
        _HTTP_MODULE.close_http_pool()


def __getattr__(name: str) -> Any:
    if name in _HTTP_EXPORTS:
        return getattr(_import_http(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _is_commit_hex(value: str) -> bool:
    return len(value) in (40, 64) and all(ch in "0123456789abcdefABCDEF" for ch in value)


def _read_text_stripped(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return None


def _read_packed_ref(packed_refs_path: str, ref_name: str) -> str | None:
    text = _read_text_stripped(packed_refs_path)
    if not text:
        return None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped and stripped[0] not in ("#", "^"):
            parts = stripped.split(None, 1)
            if len(parts) == 2 and parts[1] == ref_name and _is_commit_hex(parts[0]):
                return parts[0]
    return None


def resolve_commit_sha_fast(repo_root: str) -> str | None:
    git_entry = os.path.join(repo_root, ".git")
    if os.path.isdir(git_entry):
        git_dir = git_entry
    elif os.path.isfile(git_entry):
        pointer = _read_text_stripped(git_entry) or ""
        raw_dir = pointer[7:].strip() if pointer.startswith("gitdir:") else ""
        if not raw_dir:
            return None
        git_dir = raw_dir if os.path.isabs(raw_dir) else os.path.join(repo_root, raw_dir)
        if not os.path.isdir(git_dir):
            return None
    else:
        return None

    common_dir = git_dir
    raw_common = _read_text_stripped(os.path.join(git_dir, "commondir"))
    if raw_common:
        cand = raw_common if os.path.isabs(raw_common) else os.path.normpath(os.path.join(git_dir, raw_common))
        if os.path.isdir(cand):
            common_dir = cand

    current = _read_text_stripped(os.path.join(git_dir, "HEAD"))
    if current is None:
        return None
    search_dirs = (git_dir,) if common_dir == git_dir else (git_dir, common_dir)
    packed_dirs = (common_dir,) if common_dir == git_dir else (common_dir, git_dir)
    for _ in range(6):
        if _is_commit_hex(current):
            return current
        if not current.startswith("ref:"):
            return None
        ref_name = current[4:].strip()
        ref_parts = ref_name.split("/")
        if not ref_name or any(part in ("", ".", "..") for part in ref_parts):
            return None
        resolved_next = next(
            (val for d in search_dirs if (val := _read_text_stripped(os.path.join(d, *ref_parts))) is not None),
            None,
        )
        if resolved_next is not None:
            current = resolved_next
            continue
        for base_dir in packed_dirs:
            packed_sha = _read_packed_ref(os.path.join(base_dir, "packed-refs"), ref_name)
            if packed_sha is not None:
                return packed_sha
        return None
    return None


def _coerce_finite_number(val: Any) -> float | int | None:
    import math

    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        return val
    return None


def _coerce_non_negative_int(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
        return val
    return None


def _normalize_top_unresolved_refs(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    result: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, dict):
            name = item.get("name")
            count = _coerce_non_negative_int(item.get("count"))
            if isinstance(name, str) and name.strip() and count is not None:
                result.append({"name": name.strip(), "count": count})
        elif isinstance(item, str) and item.strip():
            result.append({"name": item.strip(), "count": 1})
    return result


def extract_references_resolved_pct(spannercg: Mapping[str, Any]) -> float | int | None:
    if spannercg.get("references_resolved_pct") is not None:
        val = _coerce_finite_number(spannercg.get("references_resolved_pct"))
        if val is not None:
            return val
    stats = spannercg.get("stats")
    if isinstance(stats, dict):
        val = _coerce_finite_number(stats.get("references_resolved_pct"))
        if val is not None:
            return val
    return None


def extract_spannercg_quality_metrics(spannercg: Mapping[str, Any]) -> dict[str, Any]:
    """Extract optional SCIP quality diagnostics from a normalized or legacy SpannerCG block."""
    stats = spannercg.get("stats") if isinstance(spannercg.get("stats"), dict) else {}
    quality = spannercg.get("quality") if isinstance(spannercg.get("quality"), dict) else {}

    def _pick(snake_key: str, camel_key: str) -> Any:
        for src, key in (
            (spannercg, snake_key),
            (stats, snake_key),
            (quality, camel_key),
            (spannercg, camel_key),
        ):
            if src.get(key) is not None:
                return src.get(key)
        return None

    return {
        "compiler_verified_pct": _coerce_finite_number(_pick("compiler_verified_pct", "compilerVerifiedPct")),
        "scip_coverage_pct": _coerce_finite_number(_pick("scip_coverage_pct", "scipCoveragePct")),
        "unresolved_refs": _coerce_non_negative_int(_pick("unresolved_refs", "unresolvedRefs")),
        "top_unresolved_refs": _normalize_top_unresolved_refs(_pick("top_unresolved_refs", "topUnresolvedRefs")),
    }


def write_telemetry_and_summary(
    telemetry: dict[str, Any],
    *,
    telemetry_out: str | os.PathLike[str] | None,
    step_summary: str | os.PathLike[str] | None,
    secrets: Sequence[str],
    redact_fn: Callable[[str, Sequence[str]], str],
) -> None:
    import json

    line = redact_fn(json.dumps(telemetry, separators=(",", ":")), secrets)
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
        summary_md = redact_fn(render_step_summary(telemetry), secrets)
        with open(sum_path, "a", encoding="utf-8") as handle:
            handle.write(summary_md)
    sys.stdout.write(line + "\n")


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


def validate_live_spannercg_env(
    env: Mapping[str, str],
    spannercg_url: str,
    *,
    hosts: frozenset[str],
    suffixes: tuple[str, ...],
    error_cls: type[Exception],
) -> None:
    """Validate live SpannerCG endpoint URL and authentication credentials."""
    if not spannercg_url:
        raise error_cls(
            "missing SPANNERCG_API_URL for live SpannerCG status query. "
            "Set SPANNERCG_API_URL or pass --spannercg-json <path> for offline verification."
        )
    if is_placeholder_url(spannercg_url, hosts=hosts, suffixes=suffixes):
        raise error_cls(
            f"SPANNERCG_API_URL is still set to a placeholder host ({spannercg_url}); "
            "configure a real endpoint in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) "
            "or GitHub Actions secrets/variables, or pass --spannercg-json <path> for offline verification."
        )
    if not has_live_spannercg_auth(env):
        raise error_cls(
            "missing live SpannerCG authentication credentials for SPANNERCG_API_URL: "
            "set SPANNERCG_ACCESS_TOKEN, GOOGLE_OAUTH_ACCESS_TOKEN, or full GitHub OIDC "
            "credentials (GCP_WIF_PROVIDER, GCP_WIF_SERVICE_ACCOUNT, "
            "ACTIONS_ID_TOKEN_REQUEST_URL, ACTIONS_ID_TOKEN_REQUEST_TOKEN), "
            "or pass --spannercg-json <path> for offline verification."
        )


def validate_stitch_api_url(
    stitch_url: str,
    *,
    hosts: frozenset[str],
    suffixes: tuple[str, ...],
    error_cls: type[Exception],
) -> None:
    """Validate that STITCH_API_URL is a non-empty, non-placeholder https:// endpoint."""
    cleaned = stitch_url.strip()
    if not cleaned:
        raise error_cls(
            "missing STITCH_API_URL for --update publishing. "
            "Set STITCH_API_URL to a verified https:// endpoint in Pulumi ESC "
            "(infra/pulumi/esc/ordinality-dev.yaml) or GitHub Actions secrets/variables "
            "(see infra/pulumi/README.md)."
        )
    from urllib.parse import urlparse

    try:
        parsed = urlparse(cleaned)
    except ValueError:
        parsed = None
    if parsed is None or parsed.scheme.lower() != "https" or not parsed.hostname:
        raise error_cls(
            f"STITCH_API_URL must be a valid https:// URL with a hostname ({cleaned}); "
            "configure a verified endpoint in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) "
            "or GitHub Actions secrets/variables (see infra/pulumi/README.md)."
        )
    if is_placeholder_url(cleaned, hosts=hosts, suffixes=suffixes):
        raise error_cls(
            f"STITCH_API_URL is still set to a placeholder host ({cleaned}); "
            "configure a real https:// endpoint in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) "
            "or GitHub Actions secrets/variables before running --update."
        )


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
        "spannercg.indexed_commit_sha must be a non-empty string",
    )
    if any(err.startswith(fatal_prefixes) for err in errors):
        return False
    return any(
        err.startswith("spannercg.status reports non-ready indexing state")
        or err.startswith("spannercg.commit_sha mismatch")
        or err.startswith("spannercg.indexed_commit_sha mismatch")
        for err in errors
    )


def exchange_github_oidc_for_gcp_token(
    env: Mapping[str, str],
    *,
    timeout: float,
    secrets: list[str],
    secrets_lock: threading.Lock | None = None,
    max_retries: int,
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
    max_retries: int,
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


def _format_optional_pct(value: Any) -> str:
    num = _coerce_finite_number(value)
    return f"{num}%" if num is not None else "n/a"


def _format_top_unresolved_refs(raw: Any, *, limit: int = 5) -> str:
    items = _normalize_top_unresolved_refs(raw)
    if not items:
        return "`none`"
    rendered = []
    for entry in items[:limit]:
        safe_name = str(entry["name"]).replace("`", "'").replace("|", "/")
        rendered.append(f"`{safe_name}` ({entry['count']})")
    if len(items) > limit:
        rendered.append(f"+{len(items) - limit} more")
    return ", ".join(rendered)


def render_step_summary(telemetry: Mapping[str, Any]) -> str:
    """Render a concise Markdown summary suitable for `$GITHUB_STEP_SUMMARY`."""
    status = str(telemetry.get("status", "unknown"))
    badge = "PASS" if status == "ok" else "FAIL"
    unresolved_refs = _coerce_non_negative_int(telemetry.get("unresolved_refs"))
    unresolved_display = str(unresolved_refs) if unresolved_refs is not None else "n/a"
    lines = [
        f"## Stitch Loop Sync ({badge})",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Mode | `{telemetry.get('mode', 'unknown')}` |",
        f"| Commit SHA | `{telemetry.get('commit_sha', 'unknown')}` |",
        f"| Indexed Commit SHA | `{telemetry.get('indexed_commit_sha') or 'n/a'}` |",
        f"| Published | `{telemetry.get('published', False)}` |",
        f"| SpannerCG Status | `{telemetry.get('spannercg_status', 'unknown')}` |",
        f"| SpannerCG Polling | `attempts={telemetry.get('spannercg_poll_attempts', 0)}, wait={telemetry.get('spannercg_wait_s', 0.0):.3f}s` |",
        f"| References Resolved | `{telemetry.get('references_resolved_pct', 'n/a')}%` |",
        f"| Compiler Verified | `{_format_optional_pct(telemetry.get('compiler_verified_pct'))}` |",
        f"| SCIP Coverage | `{_format_optional_pct(telemetry.get('scip_coverage_pct'))}` |",
        f"| Unresolved References | `{unresolved_display}` |",
        f"| Top Unresolved References | {_format_top_unresolved_refs(telemetry.get('top_unresolved_refs'))} |",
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
)


def _resolve_flag_default(default_or_key: Any, dynamic_defaults: Mapping[str, Any]) -> Any:
    if isinstance(default_or_key, str) and default_or_key in dynamic_defaults:
        return dynamic_defaults[default_or_key]
    return default_or_key


def fast_parse_args(
    argv: list[str],
    *,
    repo_root: str | os.PathLike[str],
    default_timeout: float,
    default_max_retries: int,
    default_wait_for_index_seconds: float,
    default_poll_interval_seconds: float,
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
    repo_root: str | os.PathLike[str],
    default_timeout: float,
    default_max_retries: int,
    default_wait_for_index_seconds: float,
    default_poll_interval_seconds: float,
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


def load_spannercg_ignore_file(
    repo_root: str | os.PathLike[str],
    env: Mapping[str, str],
    *,
    sync_error_cls: type[RuntimeError],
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
        raise sync_error_cls(
            f"SPANNERCG_IGNORE_FILE must stay inside repository root ({resolved_root}): {raw_path!r}"
        ) from None
    if candidate == resolved_root or not os.path.isfile(candidate):
        raise sync_error_cls(f"SPANNERCG_IGNORE_FILE not found: {raw_path!r}")
    rel_path = os.path.relpath(candidate, resolved_root).replace("\\", "/")
    with open(candidate, encoding="utf-8") as handle:
        patterns = [
            line.strip()
            for line in handle.read().splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
    return rel_path, patterns


def load_spannercg_project_config(
    repo_root: str | os.PathLike[str],
    *,
    sync_error_cls: type[RuntimeError],
) -> tuple[str, list[str]]:
    """Validate and load root `spannercg.json` `exclude` patterns for CLI-mode sync."""
    import json

    resolved_root = os.path.realpath(os.fspath(repo_root))
    config_path = os.path.join(resolved_root, "spannercg.json")
    if not os.path.isfile(config_path):
        raise sync_error_cls(f"root spannercg.json not found: {config_path}")
    try:
        with open(config_path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except json.JSONDecodeError as exc:
        raise sync_error_cls(f"invalid JSON in spannercg.json: {exc.msg}") from None
    if not isinstance(payload, dict):
        raise sync_error_cls("spannercg.json must contain a JSON object")
    exclude = payload.get("exclude")
    if not isinstance(exclude, list) or not exclude:
        raise sync_error_cls("spannercg.json must define a non-empty 'exclude' array of strings")
    patterns: list[str] = []
    for idx, entry in enumerate(exclude):
        if not isinstance(entry, str) or not entry.strip():
            raise sync_error_cls(
                f"spannercg.json 'exclude'[{idx}] must be a non-empty pattern string"
            )
        patterns.append(entry.strip())
    return "spannercg.json", patterns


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
    ref_pct = _coerce_finite_number(quality.get("refResolutionPct"))
    if ref_pct is not None:
        normalized["references_resolved_pct"] = ref_pct
    compiler_verified_pct = _coerce_finite_number(quality.get("compilerVerifiedPct"))
    if compiler_verified_pct is not None:
        normalized["compiler_verified_pct"] = compiler_verified_pct
    scip_coverage_pct = _coerce_finite_number(quality.get("scipCoveragePct"))
    if scip_coverage_pct is not None:
        normalized["scip_coverage_pct"] = scip_coverage_pct
    unresolved_refs = _coerce_non_negative_int(quality.get("unresolvedRefs"))
    if unresolved_refs is not None:
        normalized["unresolved_refs"] = unresolved_refs
    if isinstance(quality.get("topUnresolvedRefs"), list):
        normalized["top_unresolved_refs"] = _normalize_top_unresolved_refs(quality.get("topUnresolvedRefs"))
    head_sha = freshness.get("headShaFull")
    if isinstance(head_sha, str):
        cleaned_sha = head_sha.strip()
        normalized["commit_sha"] = cleaned_sha
        normalized["indexed_commit_sha"] = cleaned_sha
    graph_db = identity.get("graphDatabase")
    if isinstance(graph_db, str) and graph_db.strip():
        normalized["graph_database"] = graph_db.strip()
    return normalized
