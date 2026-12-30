"""CLI argument parsing, SpannerCG config/status normalization, and status fetch helpers for stitch_loop_sync."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import argparse
    import threading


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


def _coerce_finite_number(val: Any) -> float | int | None:
    import math

    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    if not math.isfinite(val):
        return None
    return val


def _coerce_non_negative_int(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return None
    return val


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


def validate_required_env_impl(
    env: Mapping[str, str],
    *,
    dry_run: bool,
    using_spannercg_file: bool,
    required_spannercg_env: Sequence[str],
    placeholder_api_keys: Sequence[str] | frozenset[str],
    placeholder_url_hosts: Sequence[str] | frozenset[str],
    placeholder_url_host_suffixes: Sequence[str],
    validate_live_spannercg_env_fn: Callable[..., None],
    validate_stitch_api_url_fn: Callable[..., None],
    sync_error_cls: type[RuntimeError],
) -> dict[str, str]:
    """Validate required environment variables and fail fast with actionable guidance."""
    missing: list[str] = []
    config: dict[str, str] = {}

    for key in required_spannercg_env:
        val = env.get(key, "").strip()
        config[key] = val
        if not using_spannercg_file and not val:
            missing.append(key)

    stitch_key = env.get("STITCH_API_KEY", "").strip()
    if not dry_run:
        if not stitch_key:
            missing.append("STITCH_API_KEY")
        elif stitch_key in placeholder_api_keys:
            raise sync_error_cls(
                "STITCH_API_KEY is still set to a placeholder value; configure a real "
                "secret in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) or GitHub "
                "Actions secrets before running --update."
            )
    config["STITCH_API_KEY"] = stitch_key

    if missing:
        raise sync_error_cls(
            "missing required environment variable(s): "
            + ", ".join(missing)
            + ". Run via `pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py "
            + ("--dry-run`" if dry_run else "--update`")
            + " or export them in CI (see infra/pulumi/README.md)."
        )

    spannercg_url = env.get("SPANNERCG_API_URL", "").strip()
    if not using_spannercg_file:
        validate_live_spannercg_env_fn(
            env,
            spannercg_url,
            hosts=placeholder_url_hosts,
            suffixes=placeholder_url_host_suffixes,
            error_cls=sync_error_cls,
        )

    stitch_url = env.get("STITCH_API_URL", "").strip()
    if not dry_run:
        validate_stitch_api_url_fn(
            stitch_url,
            hosts=placeholder_url_hosts,
            suffixes=placeholder_url_host_suffixes,
            error_cls=sync_error_cls,
        )
    config["STITCH_API_URL"] = stitch_url

    return config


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


def fetch_spannercg_status_impl(
    *,
    spannercg_json_path: str | os.PathLike[str] | None,
    env: Mapping[str, str],
    commit_sha: str,
    dry_run: bool,
    timeout: float,
    secrets: list[str],
    repo_root: str | os.PathLike[str],
    secrets_lock: threading.Lock | None,
    max_retries: int,
    on_retry: Callable[[], None] | None,
    wait_for_index_seconds: float,
    poll_interval_seconds: float,
    initial_poll_interval_seconds: float | None,
    poll_stats: dict[str, Any] | None,
    sleep_fn: Callable[[float], None] | None,
    monotonic_fn: Callable[[], float] | None,
    ssl_context: Any,
    load_project_config_fn: Callable[[str | os.PathLike[str]], tuple[str, list[str]]],
    load_ignore_fn: Callable[[str | os.PathLike[str], Mapping[str, str]], tuple[str, list[str]] | None],
    exchange_oidc_fn: Callable[..., str | None],
    http_request_fn: Callable[..., dict[str, Any]],
    add_secret_fn: Callable[..., None],
    is_pollable_fn: Callable[[Sequence[str], Any], bool],
    validate_block_fn: Callable[..., list[str]],
    canonical_repo: str,
    redact_fn: Callable[[str, Sequence[str]], str],
    snapshot_secrets_fn: Callable[[list[str], threading.Lock | None], list[str]],
    sync_error_cls: type[RuntimeError],
) -> dict[str, Any]:
    """Load SpannerCG status from a local file or query the live SpannerCG endpoint."""
    import json
    import time

    if spannercg_json_path is not None:
        load_project_config_fn(repo_root)
        cg_path = os.fspath(spannercg_json_path)
        if not os.path.isfile(cg_path):
            raise sync_error_cls(f"SpannerCG status file not found: {spannercg_json_path}")
        try:
            with open(cg_path, encoding="utf-8") as handle:
                data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise sync_error_cls(
                f"invalid JSON in {spannercg_json_path}: {exc.msg}"
            ) from None
        if not isinstance(data, dict):
            raise sync_error_cls(f"SpannerCG status file must contain a JSON object: {spannercg_json_path}")
        return normalize_spannercg_cli_status(
            data, env=env, canonical_repo=canonical_repo
        )

    ignore_spec = load_ignore_fn(repo_root, env)
    api_url = env["SPANNERCG_API_URL"].strip()
    headers: dict[str, str] = {}
    token = (
        env.get("SPANNERCG_ACCESS_TOKEN", "").strip()
        or env.get("GOOGLE_OAUTH_ACCESS_TOKEN", "").strip()
    )
    if not token:
        token = (
            exchange_oidc_fn(
                env,
                timeout=timeout,
                secrets=secrets,
                secrets_lock=secrets_lock,
                max_retries=max_retries,
                on_retry=on_retry,
                http_request_fn=http_request_fn,
                add_secret_fn=add_secret_fn,
                sync_error_cls=sync_error_cls,
            )
            or ""
        )
    if not token:
        raise sync_error_cls(
            "missing live SpannerCG authentication token for SPANNERCG_API_URL: "
            "set SPANNERCG_ACCESS_TOKEN, GOOGLE_OAUTH_ACCESS_TOKEN, or full GitHub OIDC credentials."
        )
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
    current_poll_interval = (
        poll_interval
        if initial_poll_interval_seconds is None
        else min(max(0.0, initial_poll_interval_seconds), poll_interval)
    )
    poll_start = clock()
    deadline = poll_start + wait_budget
    attempts = 0

    while True:
        attempts += 1
        if poll_stats is not None:
            poll_stats["attempts"] = attempts
        response = http_request_fn(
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
            ssl_context=ssl_context,
        )
        data = response["spannercg"] if isinstance(response.get("spannercg"), dict) else response
        if poll_stats is not None:
            poll_stats["wait_s"] = round(max(0.0, clock() - poll_start), 4)
        if wait_budget <= 0.0:
            return data
        cg_errors = validate_block_fn(
            data,
            expected_commit_sha=commit_sha or None,
        )
        if not cg_errors or not is_pollable_fn(cg_errors, data):
            return data
        remaining = deadline - clock()
        if remaining <= 0.0:
            return data
        sleep_s = min(current_poll_interval, remaining)
        sys.stderr.write(
            redact_fn(
                f"info: waiting for SpannerCG index readiness (attempt {attempts}, "
                f"sleeping {sleep_s:.2f}s, {remaining:.1f}s remaining): {'; '.join(cg_errors)}\n",
                snapshot_secrets_fn(secrets, secrets_lock),
            )
        )
        sleeper(sleep_s)
        current_poll_interval = min(poll_interval, current_poll_interval * 2.0)
