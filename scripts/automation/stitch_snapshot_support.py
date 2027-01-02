"""Support helpers for `scripts/automation/stitch_snapshot.py`."""

from __future__ import annotations

import os

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

if __package__:
    from .stitch_module_loader import load_stitch_module
else:
    try:
        from stitch_module_loader import load_stitch_module
    except ModuleNotFoundError:
        try:
            from scripts.automation.stitch_module_loader import load_stitch_module
        except ModuleNotFoundError:
            from automation.stitch_module_loader import load_stitch_module

SNAPSHOT_SCHEMA = "ordinality.stitch.snapshot.v1"
CLI_SCHEMA = "ordinality.cli.v1"
DEFAULT_REPO_NAME = "ordinality"
CANONICAL_SPANNERCG_REPO = "Ordinality-Labs/ordinality"
RETIRED_SPANNERCG_REPOS = frozenset({"danielrwhitaker/ordinality"})
PULUMI_ESC_DEV_REL_PATH = "infra/pulumi/esc/ordinality-dev.yaml"
PLACEHOLDER_API_KEYS = frozenset({"PASTE_STITCH_API_KEY_HERE", "YOUR_STITCH_API_KEY"})
PLACEHOLDER_URL_HOSTS = frozenset({"example", "example.com", "example.net", "example.org"})
PLACEHOLDER_URL_HOST_SUFFIXES = (".example", ".example.com", ".example.net", ".example.org")
FORBIDDEN_SPANNERCG_KEYS = frozenset({"token", "api_key", "apikey", "secret", "password", "authorization", "credentials"})
UNHEALTHY_SPANNERCG_STATUSES = frozenset({"error", "failed", "missing", "unavailable"})
READY_SPANNERCG_STATUSES = frozenset({"ready", "ok", "indexed", "healthy", "complete", "completed"})
REQUIRED_STATUS_DATA_KEYS = ("working_copy", "changes", "conflicts", "rescues", "portability_warnings")
_DOC_DRIFT_EXPORTS = frozenset({
    "_parse_architecture_section", "parse_architecture_doc_crates", "parse_architecture_doc_sidecars",
    "_match_star_pattern", "_probe_wildcard_segments", "_probe_wildcard_path",
    "_expand_braces", "_is_repo_path_token", "_check_context_doc_paths",
    "_extract_at_includes", "_check_duplicate_agent_includes", "check_context_doc_drift",
})


def __getattr__(name: str) -> Any:
    if name in _DOC_DRIFT_EXPORTS:
        mod = load_stitch_module("stitch_snapshot_doc_drift", package=__package__, prefer_direct=True)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def parse_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if value and value[0] in ('"', "'"):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
    if "#" in value:
        value = value.split("#", 1)[0].strip()
    return value


def _is_placeholder_url(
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


def check_pulumi_esc_spannercg_repo(
    repo_root: str | os.PathLike[str],
    *,
    esc_rel_path: str | os.PathLike[str] = PULUMI_ESC_DEV_REL_PATH,
    spannercg_re: Any = None,
    canonical_repo: str = CANONICAL_SPANNERCG_REPO,
    retired_repos: frozenset[str] = RETIRED_SPANNERCG_REPOS,
    spannercg_api_url_re: Any = None,
    stitch_api_key_re: Any = None,
    placeholder_url_hosts: frozenset[str] = PLACEHOLDER_URL_HOSTS,
    placeholder_url_suffixes: tuple[str, ...] = PLACEHOLDER_URL_HOST_SUFFIXES,
    placeholder_api_keys: frozenset[str] = PLACEHOLDER_API_KEYS,
    warnings: list[str] | None = None,
) -> list[str]:
    """Validate `SPANNERCG_REPO_ID` and detect placeholder credentials in `infra/pulumi/esc/ordinality-dev.yaml`."""
    if spannercg_re is None or spannercg_api_url_re is None or stitch_api_key_re is None:
        import re

        spannercg_re = spannercg_re or re.compile(r"^\s*SPANNERCG_REPO_ID\s*:\s*(.*?)\s*$")
        spannercg_api_url_re = spannercg_api_url_re or re.compile(r"^\s*SPANNERCG_API_URL\s*:\s*(.*?)\s*$")
        stitch_api_key_re = stitch_api_key_re or re.compile(r"^\s*STITCH_API_KEY\s*:\s*(.*?)\s*$")
    rel = os.fspath(esc_rel_path).replace("\\", "/")
    esc_path = os.path.join(os.fspath(repo_root), os.fspath(esc_rel_path))
    if not os.path.isfile(esc_path):
        return []
    repo_id = None
    api_url = None
    stitch_key = None
    with open(esc_path, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            stripped = line.lstrip()
            if not stripped or stripped.startswith("#"):
                continue
            if repo_id is None:
                match = spannercg_re.match(line)
                if match:
                    repo_id = parse_yaml_scalar(match.group(1))
                    continue
            if api_url is None and spannercg_api_url_re is not None:
                match = spannercg_api_url_re.match(line)
                if match:
                    api_url = parse_yaml_scalar(match.group(1))
                    continue
            if stitch_key is None and stitch_api_key_re is not None:
                match = stitch_api_key_re.match(line)
                if match:
                    stitch_key = parse_yaml_scalar(match.group(1))
                    continue
    if warnings is not None:
        if api_url and _is_placeholder_url(
            api_url, hosts=placeholder_url_hosts, suffixes=placeholder_url_suffixes
        ):
            warnings.append(
                f"{rel}: SPANNERCG_API_URL uses placeholder host ({api_url}); "
                "configure a real endpoint in Pulumi ESC or GitHub Actions secrets/variables"
            )
        if stitch_key and stitch_key in placeholder_api_keys:
            warnings.append(
                f"{rel}: STITCH_API_KEY uses placeholder value; "
                "configure a real secret in Pulumi ESC or GitHub Actions secrets"
            )
    if not repo_id:
        return [f"{rel}: missing or empty SPANNERCG_REPO_ID"]
    if repo_id.lower() in retired_repos:
        return [
            f"{rel}: SPANNERCG_REPO_ID uses retired repository slug {repo_id!r}; use {canonical_repo!r}"
        ]
    if repo_id != canonical_repo:
        return [f"{rel}: SPANNERCG_REPO_ID must be {canonical_repo!r}, got {repo_id!r}"]
    return []


def validate_spannercg_block(
    spannercg: Any,
    *,
    expected_commit_sha: str | None = None,
    allow_ancestor_fn: Callable[[str, str], str | None] | None = None,
    forbidden_keys: frozenset[str] = FORBIDDEN_SPANNERCG_KEYS,
    canonical_repo: str = CANONICAL_SPANNERCG_REPO,
    retired_repos: frozenset[str] = RETIRED_SPANNERCG_REPOS,
    unhealthy_statuses: frozenset[str] = UNHEALTHY_SPANNERCG_STATUSES,
    ready_statuses: frozenset[str] = READY_SPANNERCG_STATUSES,
) -> list[str]:
    """Validate the `spannercg` status block in a snapshot payload."""
    if not isinstance(spannercg, dict) or not spannercg:
        return ["spannercg block is missing or empty"]
    errors = [
        f"spannercg block must not contain credential field '{k}'"
        for k in spannercg
        if str(k).lower() in forbidden_keys
    ]
    for field in ("repo", "project", "status"):
        value = spannercg.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"spannercg.{field} must be a non-empty string")
    repo = spannercg.get("repo")
    if isinstance(repo, str) and repo.strip().lower() in retired_repos:
        errors.append(
            f"spannercg.repo uses retired repository slug {repo.strip()!r}; use {canonical_repo!r}"
        )
    status = spannercg.get("status")
    if isinstance(status, str) and status.strip():
        normalized_status = status.strip().lower()
        if normalized_status in unhealthy_statuses:
            errors.append(f"spannercg.status reports unhealthy state: {status!r}")
        elif normalized_status not in ready_statuses:
            errors.append(
                f"spannercg.status reports non-ready indexing state {status!r}; expected a ready state such as 'ready'"
            )
    ancestor_cache: dict[str, str | None] = {}
    for sha_field in ("commit_sha", "indexed_commit_sha"):
        if sha_field in spannercg:
            actual_sha = spannercg[sha_field]
            if not isinstance(actual_sha, str) or not actual_sha.strip():
                errors.append(f"spannercg.{sha_field} must be a non-empty string when present")
            elif expected_commit_sha and actual_sha.strip().lower() != expected_commit_sha.strip().lower():
                actual_clean = actual_sha.strip()
                expected_clean = expected_commit_sha.strip()
                if allow_ancestor_fn is not None:
                    cache_key = actual_clean.lower()
                    if cache_key not in ancestor_cache:
                        ancestor_cache[cache_key] = allow_ancestor_fn(actual_clean, expected_clean)
                    reason = ancestor_cache[cache_key]
                    if reason is not None:
                        errors.append(
                            f"spannercg.{sha_field} mismatch (stale index): expected {expected_clean!r}, got {actual_clean!r} ({reason})"
                        )
                else:
                    errors.append(
                        f"spannercg.{sha_field} mismatch (stale index): expected {expected_clean!r}, got {actual_clean!r}"
                    )
    stats = spannercg.get("stats")
    sources = (spannercg, stats) if isinstance(stats, dict) else (spannercg,)
    has_metric = any(
        isinstance(src.get(k), int) and not isinstance(src.get(k), bool) and src.get(k) > 0
        for src in sources
        for k in ("files", "nodes", "edges")
    )
    if not has_metric:
        errors.append(
            "spannercg block must include at least one positive integer graph count (files, nodes, or edges)"
        )
    if "references_resolved_pct" in spannercg and spannercg["references_resolved_pct"] is not None:
        ref_pct = spannercg["references_resolved_pct"]
    elif isinstance(stats, dict) and "references_resolved_pct" in stats:
        ref_pct = stats.get("references_resolved_pct")
    else:
        ref_pct = None
    import math

    if not (
        isinstance(ref_pct, (int, float))
        and not isinstance(ref_pct, bool)
        and math.isfinite(ref_pct)
        and 0 < ref_pct <= 100
    ):
        errors.append(
            "spannercg.references_resolved_pct must be a number greater than 0 and at most 100"
        )
    for pct_field in ("compiler_verified_pct", "scip_coverage_pct"):
        if pct_field in spannercg and spannercg[pct_field] is not None:
            pct_val = spannercg[pct_field]
            if not (
                isinstance(pct_val, (int, float))
                and not isinstance(pct_val, bool)
                and math.isfinite(pct_val)
                and 0 <= pct_val <= 100
            ):
                errors.append(f"spannercg.{pct_field} must be a number between 0 and 100 when present")
    if "unresolved_refs" in spannercg and spannercg["unresolved_refs"] is not None:
        unres = spannercg["unresolved_refs"]
        if not (isinstance(unres, int) and not isinstance(unres, bool) and unres >= 0):
            errors.append("spannercg.unresolved_refs must be a non-negative integer when present")
    if "top_unresolved_refs" in spannercg and spannercg["top_unresolved_refs"] is not None:
        top_unres = spannercg["top_unresolved_refs"]
        if not isinstance(top_unres, list):
            errors.append("spannercg.top_unresolved_refs must be a list when present")
    return errors


def parse_cli_envelope(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if isinstance(raw, dict):
        return raw, None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None, "empty CLI JSON string"
        import json

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, f"invalid CLI JSON: {exc.msg}"
        return (
            (parsed, None)
            if isinstance(parsed, dict)
            else (None, "CLI JSON envelope must be a JSON object")
        )
    return None, f"expected JSON object or string, got {type(raw).__name__}"


def validate_ord_cli_envelope(
    raw: Any,
    expected_command: str,
    *,
    allow_no_repo_error: bool = False,
    cli_schema: str = CLI_SCHEMA,
    required_status_data_keys: tuple[str, ...] = REQUIRED_STATUS_DATA_KEYS,
) -> list[str]:
    """Validate an `ordinality.cli.v1` envelope from `ord <cmd> --json`."""
    parsed, parse_err = parse_cli_envelope(raw)
    if parse_err is not None or parsed is None:
        return [f"ordCli.{expected_command}: {parse_err}"]
    errors: list[str] = []
    if parsed.get("schema") != cli_schema:
        errors.append(
            f"ordCli.{expected_command}: expected schema {cli_schema!r}, got {parsed.get('schema')!r}"
        )
    if parsed.get("command") != expected_command:
        errors.append(
            f"ordCli.{expected_command}: expected command {expected_command!r}, got {parsed.get('command')!r}"
        )
    ok = parsed.get("ok")
    if not isinstance(ok, bool):
        return [*errors, f"ordCli.{expected_command}: 'ok' must be a boolean"]
    if ok:
        data = parsed.get("data")
        if not isinstance(data, dict):
            errors.append(f"ordCli.{expected_command}: 'data' must be an object when ok=true")
        elif expected_command == "status":
            errors.extend(
                f"ordCli.status: data missing required field '{k}'"
                for k in required_status_data_keys
                if k not in data
            )
    else:
        err = parsed.get("error")
        if not isinstance(err, dict):
            errors.append(f"ordCli.{expected_command}: 'error' must be an object when ok=false")
        elif not allow_no_repo_error or err.get("kind") != "no_repository":
            errors.append(
                f"ordCli.{expected_command}: command failed with kind={err.get('kind')!r}: {err.get('message')!r}"
            )
    return errors


def run_offline_check(
    repo_root: str | os.PathLike[str],
    *,
    check_pulumi_fn: Callable[..., list[str]],
    parse_crates_fn: Callable[[Any], list[str]],
    collect_doc_hashes_fn: Callable[[Any], dict[str, dict[str, Any]]],
    validate_snapshot_fn: Callable[..., list[str]],
    snapshot_schema: str = SNAPSHOT_SCHEMA,
    default_repo_name: str = DEFAULT_REPO_NAME,
    cli_schema: str = CLI_SCHEMA,
    canonical_spannercg_repo: str = CANONICAL_SPANNERCG_REPO,
    warnings: list[str] | None = None,
) -> list[str]:
    """Run offline context-doc drift and snapshot contract checks (no network calls)."""
    errors = check_pulumi_fn(repo_root, warnings=warnings)
    crates, doc_hashes = parse_crates_fn(repo_root), collect_doc_hashes_fn(repo_root)
    status_data = {
        "working_copy": "ord-change:0000000000000000", "working_copy_prefix": "ord-chan",
        "parent": None, "parent_prefix": None, "changes": [], "conflicts": [],
        "unmaterialized_paths": [], "pending_paths": [], "too_large": [],
        "rescues": [], "portability_warnings": [], "git": None, "warnings": [],
    }
    fixture_payload = {
        "schema": snapshot_schema, "collectedAt": "2026-12-21T00:00:00+00:00", "repo": default_repo_name,
        "git": {"branch": "main", "head": "00000000", "head_full": "0" * 40, "dirty_count": 0, "dirty_sample": [], "recent_commits": []},
        "crates": crates, "docHashes": doc_hashes,
        "ordCli": {
            "available": True, "binary": "ord",
            "version": {"schema": cli_schema, "command": "version", "ok": True, "data": {"product": "Ordinality", "binary": "ord", "version": "0.1.0", "package": "pqvcs-cli"}},
            "status": {"schema": cli_schema, "command": "status", "ok": True, "data": status_data},
        },
        "spannercg": {
            "repo": canonical_spannercg_repo, "project": "ordinality-spannercg", "instance": "spannercg-free",
            "status": "ready", "files": 741, "nodes": 39700, "edges": 195000, "references_resolved_pct": 99.2,
        },
    }
    errors.extend(
        validate_snapshot_fn(
            fixture_payload, repo_root=repo_root, workspace_crates=crates, doc_hashes=doc_hashes
        )
    )
    return errors


_SHA256_FN: Any = None


def _sha256(data: bytes) -> str:
    """Compute lowercase SHA-256 hex digest using `_sha2` when available, else `hashlib`."""
    global _SHA256_FN
    fn = _SHA256_FN
    if fn is None:
        try:
            from _sha2 import sha256 as fn
        except ImportError:  # pragma: no cover - Python builds without _sha2
            import hashlib

            fn = hashlib.sha256
        _SHA256_FN = fn
    return fn(data).hexdigest()


def summarize_crates(crates: list[str]) -> dict[str, Any]:
    digest = _sha256("\n".join(sorted(crates)).encode("utf-8"))
    return {"count": len(crates), "sha256": digest}


def compact_ord_cli(ord_cli: Any) -> Any:
    if not isinstance(ord_cli, dict) or ord_cli.get("available") is not True:
        return ord_cli
    status = ord_cli.get("status")
    if not isinstance(status, dict) or status.get("ok") is not True:
        return ord_cli
    data = status.get("data")
    if not isinstance(data, dict):
        return ord_cli
    required = frozenset(REQUIRED_STATUS_DATA_KEYS)
    pruned_data = {
        k: v for k, v in data.items() if k in required or (v is not None and v != [])
    }
    if len(pruned_data) == len(data):
        return ord_cli
    return {**ord_cli, "status": {**status, "data": pruned_data}}


def validate_snapshot(
    payload: Any,
    repo_root: str | os.PathLike[str] | None = None,
    *,
    require_clean: bool = True,
    require_spannercg: bool = True,
    allow_no_repo_status: bool = True,
    workspace_crates: list[str] | None = None,
    doc_hashes: dict[str, dict[str, Any]] | None = None,
    doc_drift_errors: list[str] | None = None,
    snapshot_schema: str = SNAPSHOT_SCHEMA,
    parse_crates_fn: Callable[[Any], list[str]],
    validate_spannercg_fn: Callable[..., list[str]] = validate_spannercg_block,
    validate_ord_cli_fn: Callable[..., list[str]] = validate_ord_cli_envelope,
    check_doc_drift_fn: Callable[..., list[str]],
) -> list[str]:
    """Validate an `ordinality.stitch.snapshot.v1` payload."""
    if not isinstance(payload, dict):
        return ["snapshot payload must be a JSON object"]
    errors: list[str] = []
    if payload.get("schema") != snapshot_schema:
        errors.append(f"snapshot schema must be {snapshot_schema!r}, got {payload.get('schema')!r}")
    for field in ("collectedAt", "repo"):
        value = payload.get(field)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"snapshot.{field} must be a non-empty string")
    git = payload.get("git")
    if not isinstance(git, dict):
        errors.append("snapshot.git must be an object")
    else:
        for field in ("branch", "head"):
            if not isinstance(git.get(field), str) or not str(git.get(field)).strip():
                errors.append(f"snapshot.git.{field} must be a non-empty string")
        dirty_count = git.get("dirty_count")
        if not isinstance(dirty_count, int) or isinstance(dirty_count, bool) or dirty_count < 0:
            errors.append("snapshot.git.dirty_count must be a non-negative integer")
        elif require_clean and dirty_count != 0:
            preview = ", ".join(str(item) for item in (git.get("dirty_sample") or [])[:5])
            errors.append(f"working tree is dirty ({dirty_count} modified/untracked files" + (f": {preview})" if preview else ")"))
    resolved_crates = workspace_crates
    crates = payload.get("crates")
    if isinstance(crates, list):
        if not crates or not all(isinstance(c, str) and c for c in crates):
            errors.append("snapshot.crates must be a non-empty list of crate names")
        elif repo_root is not None:
            if resolved_crates is None:
                resolved_crates = parse_crates_fn(repo_root)
            if sorted(crates) != resolved_crates:
                missing = sorted(set(resolved_crates) - set(crates))
                extra = sorted(set(crates) - set(resolved_crates))
                errors.append(f"snapshot.crates does not match Cargo.toml (missing={missing}, extra={extra})")
    elif isinstance(crates, dict):
        count = crates.get("count")
        sha256 = crates.get("sha256")
        valid_count = isinstance(count, int) and not isinstance(count, bool) and count > 0
        valid_sha = (
            isinstance(sha256, str)
            and len(sha256) == 64
            and all(ch in "0123456789abcdef" for ch in sha256)
        )
        if not valid_count or not valid_sha:
            errors.append("snapshot.crates summary must have positive integer 'count' and 64-char hex 'sha256'")
        elif repo_root is not None:
            if resolved_crates is None:
                resolved_crates = parse_crates_fn(repo_root)
            expected_crates = sorted(resolved_crates)
            expected_count = len(expected_crates)
            expected_sha = _sha256("\n".join(expected_crates).encode("utf-8"))
            if count != expected_count or sha256 != expected_sha:
                errors.append(
                    f"snapshot.crates summary does not match Cargo.toml "
                    f"(expected count={expected_count} sha256={expected_sha}, got count={count} sha256={sha256})"
                )
    else:
        errors.append("snapshot.crates must be a non-empty list of crate names or a {count, sha256} summary")
    if (require_spannercg or "spannercg" in payload) and (require_spannercg or payload.get("spannercg") is not None):
        expected_sha = git.get("head_full") if isinstance(git, dict) and isinstance(git.get("head_full"), str) else None
        errors.extend(validate_spannercg_fn(payload.get("spannercg"), expected_commit_sha=expected_sha))
    ord_cli = payload.get("ordCli")
    if not isinstance(ord_cli, dict):
        errors.append("snapshot.ordCli must be an object")
    elif ord_cli.get("available") is True:
        errors.extend(validate_ord_cli_fn(ord_cli.get("version"), "version"))
        errors.extend(validate_ord_cli_fn(ord_cli.get("status"), "status", allow_no_repo_error=allow_no_repo_status))
    if repo_root is not None:
        if doc_drift_errors is not None:
            errors.extend(doc_drift_errors)
        else:
            errors.extend(
                check_doc_drift_fn(
                    repo_root,
                    expected_hashes=payload.get("docHashes"),
                    workspace_crates=resolved_crates,
                    actual_hashes=doc_hashes,
                )
            )
    return errors


def _format_porcelain_v2_entry(line: str) -> str:
    """Convert a `git status --porcelain=v2` entry line to porcelain v1 format."""
    if line.startswith("1 "):
        parts = line.split(" ", 8)
        if len(parts) == 9:
            return f"{parts[1].replace('.', ' ')} {parts[8]}"
    elif line.startswith("2 "):
        parts = line.split(" ", 9)
        if len(parts) == 10:
            xy = parts[1].replace(".", " ")
            if "\t" in parts[9]:
                new_path, orig_path = parts[9].split("\t", 1)
                return f"{xy} {orig_path} -> {new_path}"
            return f"{xy} {parts[9]}"
    elif line.startswith("u "):
        parts = line.split(" ", 10)
        if len(parts) == 11:
            return f"{parts[1].replace('.', ' ')} {parts[10]}"
    elif line.startswith("? "):
        return f"?? {line[2:]}"
    return line


def parse_git_status_v2(raw: str) -> tuple[str, str, list[str]]:
    branch, head_full, porcelain = "", "", []
    for line in raw.splitlines():
        if not line:
            continue
        if line.startswith("# branch.oid "):
            oid = line[13:].strip()
            if oid != "(initial)":
                head_full = oid
        elif line.startswith("# branch.head "):
            head_name = line[14:].strip()
            branch = "HEAD" if head_name == "(detached)" else head_name
        elif not line.startswith("# ") and line.strip():
            porcelain.append(_format_porcelain_v2_entry(line))
    return branch, head_full, porcelain


def _start_ord_json(binary: str, repo_root: str, subcommand: str) -> Any:
    import subprocess

    return subprocess.Popen([binary, subcommand, "--json"], cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _finish_ord_json(proc: Any, subcommand: str) -> dict[str, Any]:
    stdout, stderr = proc.communicate()
    parsed, parse_err = parse_cli_envelope(stdout.strip() if proc.returncode == 0 else stderr.strip())
    if parse_err is not None or parsed is None:
        raise ValueError(f"`ord {subcommand} --json` exited {proc.returncode} with non-envelope output: {(stderr or stdout).strip()!r}")
    return parsed


def start_ord_cli(
    repo_root: str | os.PathLike[str], ord_bin: str | None = None, *,
    resolve_ord_fn: Callable[[Any, str | None], str | None], cleanup_procs_fn: Callable[..., None],
) -> tuple[str | None, Any, Any]:
    root = os.fspath(repo_root)
    binary = resolve_ord_fn(root, ord_bin)
    if binary is None:
        return None, None, None
    version_proc = _start_ord_json(binary, root, "version")
    try:
        status_proc = _start_ord_json(binary, root, "status")
    except BaseException:
        cleanup_procs_fn(version_proc)
        raise
    return binary, version_proc, status_proc


def finish_ord_cli(
    repo_root: str | os.PathLike[str], binary: str | None, version_proc: Any, status_proc: Any, *,
    cleanup_procs_fn: Callable[..., None],
) -> dict[str, Any]:
    if binary is None:
        return {"available": False, "binary": None, "version": None, "status": None}
    try:
        version_env, status_env = _finish_ord_json(version_proc, "version"), _finish_ord_json(status_proc, "status")
    finally:
        cleanup_procs_fn(version_proc, status_proc)
    resolved_bin, resolved_root = os.path.realpath(binary), os.path.realpath(os.fspath(repo_root))
    try:
        inside = os.path.commonpath([resolved_bin, resolved_root]) == resolved_root
    except ValueError:
        inside = False
    rel_binary = os.path.relpath(resolved_bin, resolved_root).replace("\\", "/") if inside and resolved_bin != resolved_root else os.path.basename(binary)
    return {"available": True, "binary": rel_binary, "version": version_env, "status": status_env}


def collect_ord_cli(
    repo_root: str | os.PathLike[str], ord_bin: str | None = None, *,
    resolve_ord_fn: Callable[[Any, str | None], str | None], cleanup_procs_fn: Callable[..., None],
) -> dict[str, Any]:
    binary, version_proc, status_proc = start_ord_cli(repo_root, ord_bin, resolve_ord_fn=resolve_ord_fn, cleanup_procs_fn=cleanup_procs_fn)
    return finish_ord_cli(repo_root, binary, version_proc, status_proc, cleanup_procs_fn=cleanup_procs_fn)
