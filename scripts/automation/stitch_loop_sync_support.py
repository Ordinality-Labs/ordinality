"""Support helpers for `scripts/stitch_loop_sync.py`."""

from __future__ import annotations

import os
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from typing import Any

if __package__:
    from . import stitch_module_loader as _LOADER
else:
    try:
        from automation import stitch_module_loader as _LOADER
    except ModuleNotFoundError:
        try:
            from scripts.automation import stitch_module_loader as _LOADER
        except ModuleNotFoundError:
            import stitch_module_loader as _LOADER

TELEMETRY_SCHEMA = "ordinality.stitch.sync.telemetry.v1"
PLACEHOLDER_API_KEYS = frozenset({"PASTE_STITCH_API_KEY_HERE", "YOUR_STITCH_API_KEY"})
PLACEHOLDER_URL_HOSTS = frozenset({"example", "example.com", "example.net", "example.org"})
PLACEHOLDER_URL_HOST_SUFFIXES = (".example", ".example.com", ".example.net", ".example.org")
REQUIRED_SPANNERCG_ENV = ("SPANNERCG_PROJECT", "SPANNERCG_INSTANCE", "SPANNERCG_REPO_ID")
CANONICAL_SPANNERCG_REPO = "Ordinality-Labs/ordinality"

_HTTP_EXPORTS = frozenset({
    "KeepAliveConnectionPool", "_should_use_urllib_fallback", "compute_retry_delay",
    "exchange_github_oidc_for_gcp_token", "get_http_pool", "has_live_spannercg_auth",
    "http_json_request", "is_placeholder_url", "is_retryable_http_status",
    "parse_retry_after", "publish_snapshot_to_stitch", "validate_live_spannercg_env",
    "validate_stitch_api_url",
})
_CLI_EXPORTS = frozenset({
    "_ParsedArgs", "_CLI_FLAG_SPECS", "_resolve_flag_default", "fast_parse_args", "build_parser",
})


def _import_http() -> Any:
    return _LOADER.load_stitch_module("stitch_loop_sync_http", package=__package__)


def _import_cli() -> Any:
    return _LOADER.load_stitch_module("stitch_loop_sync_cli", package=__package__)


def close_http_pool() -> None:
    mod = _LOADER.get_loaded_stitch_module("stitch_loop_sync_http")
    if mod is not None:
        mod.close_http_pool()


def __getattr__(name: str) -> Any:
    if name in _HTTP_EXPORTS:
        return getattr(_import_http(), name)
    if name in _CLI_EXPORTS:
        return getattr(_import_cli(), name)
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


def validate_required_env(
    env: Mapping[str, str],
    *,
    dry_run: bool,
    using_spannercg_file: bool,
    error_cls: type[Exception],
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
            raise error_cls(
                "STITCH_API_KEY is still set to a placeholder value; configure a real "
                "secret in Pulumi ESC (infra/pulumi/esc/ordinality-dev.yaml) or GitHub "
                "Actions secrets before running --update."
            )
    config["STITCH_API_KEY"] = stitch_key

    if missing:
        raise error_cls(
            "missing required environment variable(s): "
            + ", ".join(missing)
            + ". Run via `pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py "
            + ("--dry-run`" if dry_run else "--update`")
            + " or export them in CI (see infra/pulumi/README.md)."
        )

    spannercg_url = env.get("SPANNERCG_API_URL", "").strip()
    if not using_spannercg_file:
        _import_http().validate_live_spannercg_env(env, spannercg_url, error_cls=error_cls)

    stitch_url = env.get("STITCH_API_URL", "").strip()
    if not dry_run:
        _import_http().validate_stitch_api_url(stitch_url, error_cls=error_cls)
    config["STITCH_API_URL"] = stitch_url

    return config


def build_initial_telemetry(
    env: Mapping[str, str],
    *,
    mode: str,
    explicit_sha: str,
    compact: bool,
) -> dict[str, Any]:
    return {
        "schema": TELEMETRY_SCHEMA,
        "mode": mode,
        "status": "error",
        "commit_sha": explicit_sha,
        "indexed_commit_sha": None,
        "repo": env.get("SPANNERCG_REPO_ID", "").strip() or None,
        "project": env.get("SPANNERCG_PROJECT", "").strip() or None,
        "instance": env.get("SPANNERCG_INSTANCE", "").strip() or None,
        "published": False,
        "compact": compact,
        "payload_bytes": 0,
        "references_resolved_pct": None,
        "compiler_verified_pct": None,
        "scip_coverage_pct": None,
        "unresolved_refs": None,
        "top_unresolved_refs": [],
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


def apply_spannercg_telemetry(telemetry: dict[str, Any], spannercg_data: Mapping[str, Any]) -> None:
    telemetry["repo"] = spannercg_data.get("repo") or telemetry["repo"]
    telemetry["project"] = spannercg_data.get("project") or telemetry["project"]
    telemetry["instance"] = spannercg_data.get("instance") or telemetry["instance"]
    indexed_sha = spannercg_data.get("indexed_commit_sha") or spannercg_data.get("commit_sha")
    if isinstance(indexed_sha, str) and indexed_sha.strip():
        telemetry["indexed_commit_sha"] = indexed_sha.strip()
    telemetry["spannercg_status"] = spannercg_data.get("status")
    telemetry["references_resolved_pct"] = extract_references_resolved_pct(spannercg_data)
    quality_metrics = extract_spannercg_quality_metrics(spannercg_data)
    telemetry["compiler_verified_pct"] = quality_metrics["compiler_verified_pct"]
    telemetry["scip_coverage_pct"] = quality_metrics["scip_coverage_pct"]
    telemetry["unresolved_refs"] = quality_metrics["unresolved_refs"]
    telemetry["top_unresolved_refs"] = quality_metrics["top_unresolved_refs"]


def serialize_and_write_snapshot(
    payload: Mapping[str, Any],
    *,
    compact: bool,
    snapshot_out: str | os.PathLike[str] | None,
) -> bytes:
    import json

    rendered = (
        json.dumps(payload, separators=(",", ":")) if compact else json.dumps(payload, indent=2)
    ) + "\n"
    snapshot_bytes = rendered.encode("utf-8")
    if snapshot_out is not None:
        snap_path = os.fspath(snapshot_out)
        parent = os.path.dirname(snap_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(snap_path, "wb") as handle:
            handle.write(snapshot_bytes)
    return snapshot_bytes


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
    canonical_repo: str = CANONICAL_SPANNERCG_REPO,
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


DEFAULT_INDEXED_CODE_PATHS: tuple[str, ...] = (
    "Cargo.toml", "Cargo.lock", "crates/**", ".cargo/**", "sidecars/**", "scripts/**",
    "docs/**/*.py", "pyproject.toml", "editors/vscode/**", "infra/pulumi/**",
    "site/*.js", "site/*.mjs", "site/deploy_alert_issue.py",
    "actions/export-gha-cache-env/**", "actions/batch-upload-artifacts/**",
    "rust-toolchain.toml", ".spannercgignore", "spannercg.json",
    ".github/npm-tools/package-lock.json", ".github/scip/**",
    ".github/workflows/spannercg-scip-index.yml",
    "!docs/prototypes/**", "!**/test_*.py", "!**/*_test.py", "!scripts/**/check_*.py",
    "!scripts/cli_contract_*.py", "!scripts/automation/required_checks_support.py",
    "!site/*smoke*.mjs", "!crates/*/tests/**", "!sidecars/*/tests/**",
)


def _strip_yaml_list_item(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and val[0] in ("'", '"') and val[0] in val[1:]:
        end = val.find(val[0], 1)
        return val[1:end].strip()
    if "#" in val:
        val = val.split("#", 1)[0].strip()
    return val


def load_indexed_code_paths(repo_root: str | os.PathLike[str]) -> tuple[str, ...]:
    """Load SCIP-indexed code path globs from `.github/workflows/spannercg-scip-index.yml`."""
    wf_path = os.path.join(os.fspath(repo_root), ".github", "workflows", "spannercg-scip-index.yml")
    if not os.path.isfile(wf_path):
        return DEFAULT_INDEXED_CODE_PATHS
    try:
        with open(wf_path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return DEFAULT_INDEXED_CODE_PATHS

    in_on = False
    push_indent: int | None = None
    paths_indent: int | None = None
    collected: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            if in_on:
                break
            in_on = stripped == "on:"
            continue
        if not in_on:
            continue
        if push_indent is None:
            if stripped == "push:":
                push_indent = indent
            continue
        if indent <= push_indent:
            break
        if paths_indent is None:
            if stripped == "paths:":
                paths_indent = indent
            continue
        if indent <= paths_indent:
            break
        if stripped.startswith("- "):
            item = _strip_yaml_list_item(stripped[2:])
            if item:
                collected.append(item)
    return tuple(collected) if collected else DEFAULT_INDEXED_CODE_PATHS


def _normalize_rel_path(rel_path: str) -> str:
    normalized = rel_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.lstrip("/")


def _github_path_pattern_to_regex(pattern: str) -> Any:
    import re

    raw = pattern[1:] if pattern.startswith("!") else pattern
    parts: list[str] = [r"\A"]
    i = 0
    n = len(raw)
    while i < n:
        if i == 0 and raw.startswith("**/"):
            parts.append("(?:.+/)?")
            i += 3
        elif raw.startswith("/**/", i):
            parts.append("(?:/|/.+/)")
            i += 4
        elif i + 3 == n and raw.endswith("/**"):
            parts.append("/.+")
            i += 3
        elif raw.startswith("**", i):
            parts.append(".*")
            i += 2
        elif raw[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif raw[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(raw[i]))
            i += 1
    parts.append(r"\Z")
    return re.compile("".join(parts))


def _compile_path_rules(patterns: Sequence[str]) -> tuple[tuple[bool, bool, Any], ...]:
    return tuple(
        (neg := pat.startswith("!"), not neg and "*" not in pat and "?" not in pat, _github_path_pattern_to_regex(pat))
        for pat in patterns if pat
    )


def _compile_excludes(patterns: Sequence[str] | None) -> Any:
    if not patterns:
        return None
    try:
        from scripts.automation.agent_corpus_budget_support import compile_ignore_patterns
    except ModuleNotFoundError:
        from agent_corpus_budget_support import compile_ignore_patterns
    return compile_ignore_patterns(tuple(patterns))


def _load_spannercg_excludes(repo_root: str) -> tuple[str, ...]:
    cfg_path = os.path.join(repo_root, "spannercg.json")
    if not os.path.isfile(cfg_path):
        return ()
    try:
        from scripts.automation.agent_navigation_hygiene_support import parse_spannercg_json_excludes
    except ModuleNotFoundError:
        from agent_navigation_hygiene_support import parse_spannercg_json_excludes
    try:
        with open(cfg_path, encoding="utf-8") as handle:
            return tuple(parse_spannercg_json_excludes(handle.read()))
    except (OSError, ValueError):
        return ()


def _match_compiled_path(normalized: str, rules: Sequence[tuple[bool, bool, Any]], exclude_matcher: Any = None) -> bool:
    matched, matched_exact = False, False
    for negated, exact, rx in rules:
        if rx.match(normalized):
            matched, matched_exact = not negated, exact and not negated
    return matched and not (exclude_matcher is not None and not matched_exact and exclude_matcher.is_ignored(normalized))


def matches_indexed_code_path(
    rel_path: str, patterns: Sequence[str], *, exclude_patterns: Sequence[str] | None = None
) -> bool:
    return _match_compiled_path(_normalize_rel_path(rel_path), _compile_path_rules(patterns), _compile_excludes(exclude_patterns))


def check_spannercg_ancestor_parity(
    repo_root: str | os.PathLike[str],
    indexed_sha: str,
    target_sha: str,
    *,
    indexed_paths: Sequence[str] | None = None,
) -> str | None:
    """Return None when `indexed_sha` is an ancestor of `target_sha` with no code-path diffs."""
    if not _is_commit_hex(indexed_sha) or not _is_commit_hex(target_sha):
        return "invalid commit SHA format for ancestor parity check"

    import subprocess

    root = os.fspath(repo_root)

    def _run_git(*args: str) -> Any:
        try:
            return subprocess.run(
                ["git", *args], cwd=root, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
        except OSError:
            return None

    def _is_ancestor() -> bool:
        proc = _run_git("merge-base", "--is-ancestor", indexed_sha, target_sha)
        return proc is not None and proc.returncode == 0

    def _is_shallow() -> bool:
        proc = _run_git("rev-parse", "--is-shallow-repository")
        return proc is not None and proc.returncode == 0 and proc.stdout.strip() == "true"

    if not _is_ancestor():
        if _is_shallow():
            _run_git("fetch", "--no-tags", "--filter=blob:none", "--deepen=50", "origin", target_sha)
            if not _is_ancestor() and _is_shallow():
                unshallow = _run_git("fetch", "--no-tags", "--filter=blob:none", "--unshallow", "origin")
                if unshallow is None or unshallow.returncode != 0:
                    _run_git("fetch", "--no-tags", "--unshallow", "origin")
        if not _is_ancestor():
            cat_proc = _run_git("cat-file", "-e", f"{indexed_sha}^{{commit}}")
            if cat_proc is None or cat_proc.returncode != 0:
                return "indexed commit is not present in local git history"
            return "indexed commit is not an ancestor of target commit"

    diff_proc = _run_git("diff", "--name-only", "--no-renames", "-z", f"{indexed_sha}..{target_sha}")
    if diff_proc is None or diff_proc.returncode != 0:
        return "failed to diff indexed commit against target commit"

    patterns = tuple(indexed_paths) if indexed_paths is not None else load_indexed_code_paths(root)
    rules = _compile_path_rules(patterns)
    exclude_matcher = _compile_excludes(_load_spannercg_excludes(root) if indexed_paths is None else ())
    changed_code = [
        cleaned
        for raw_path in diff_proc.stdout.split("\0")
        if raw_path and (cleaned := _normalize_rel_path(raw_path))
        and _match_compiled_path(cleaned, rules, exclude_matcher)
    ]
    if changed_code:
        sample = ", ".join(changed_code[:5])
        extra = f" (+{len(changed_code) - 5} more)" if len(changed_code) > 5 else ""
        return f"indexed code paths changed since {indexed_sha[:8]}: {sample}{extra}"
    return None
