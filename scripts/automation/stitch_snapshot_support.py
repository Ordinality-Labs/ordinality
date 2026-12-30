"""Support helpers for `scripts/automation/stitch_snapshot.py`."""

from __future__ import annotations

import os

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any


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
    repo_root: str | os.PathLike[str], *, esc_rel_path: str | os.PathLike[str], spannercg_re: Any,
    canonical_repo: str, retired_repos: frozenset[str], spannercg_api_url_re: Any = None,
    stitch_api_key_re: Any = None, placeholder_url_hosts: frozenset[str] = frozenset(),
    placeholder_url_suffixes: tuple[str, ...] = (), placeholder_api_keys: frozenset[str] = frozenset(),
    warnings: list[str] | None = None,
) -> list[str]:
    """Validate `SPANNERCG_REPO_ID` and detect placeholder credentials in `infra/pulumi/esc/ordinality-dev.yaml`."""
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
    spannercg: Any, *, expected_commit_sha: str | None = None, forbidden_keys: frozenset[str],
    canonical_repo: str, retired_repos: frozenset[str], unhealthy_statuses: frozenset[str],
    ready_statuses: frozenset[str],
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
    for sha_field in ("commit_sha", "indexed_commit_sha"):
        if sha_field in spannercg:
            actual_sha = spannercg[sha_field]
            if not isinstance(actual_sha, str) or not actual_sha.strip():
                errors.append(f"spannercg.{sha_field} must be a non-empty string when present")
            elif expected_commit_sha and actual_sha.strip().lower() != expected_commit_sha.strip().lower():
                errors.append(
                    f"spannercg.{sha_field} mismatch (stale index): expected {expected_commit_sha.strip()!r}, got {actual_sha.strip()!r}"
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
    cli_schema: str,
    required_status_data_keys: tuple[str, ...],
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
    repo_root: str | os.PathLike[str], *, check_pulumi_fn: Callable[..., list[str]],
    parse_crates_fn: Callable[[Any], list[str]], collect_doc_hashes_fn: Callable[[Any], dict[str, dict[str, Any]]],
    validate_snapshot_fn: Callable[..., list[str]], snapshot_schema: str, default_repo_name: str,
    cli_schema: str, canonical_spannercg_repo: str, warnings: list[str] | None = None,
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


def _parse_architecture_section(
    arch_doc: str | os.PathLike[str], heading: str, rx_name: str, *, rx_fn: Callable[[str], Any], text: str | None = None
) -> list[str]:
    item_re = rx_fn(rx_name)
    in_section, items = False, []
    if text is None:
        with open(os.fspath(arch_doc), encoding="utf-8") as fh:
            text = fh.read()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_section:
                break
            in_section = stripped == heading
            continue
        if in_section:
            match = item_re.match(line)
            if match:
                items.append(match.group(1))
    return sorted(items)


def parse_architecture_doc_crates(
    arch_doc: str | os.PathLike[str], *, rx_fn: Callable[[str], Any], text: str | None = None
) -> list[str]:
    """Extract crate names listed under `## Crates` in `docs/agent-context/architecture.md`."""
    return _parse_architecture_section(arch_doc, "## Crates", "arch_crate", rx_fn=rx_fn, text=text)


def parse_architecture_doc_sidecars(
    arch_doc: str | os.PathLike[str], *, rx_fn: Callable[[str], Any], text: str | None = None
) -> list[str]:
    """Extract sidecar directory names listed under `## Sidecars` in `docs/agent-context/architecture.md`."""
    return _parse_architecture_section(arch_doc, "## Sidecars", "arch_sidecar", rx_fn=rx_fn, text=text)


def _match_star_pattern(name: str, pat: str) -> bool:
    """Match a `*`-only glob pattern (no `?` or `[`) without importing `fnmatch`."""
    if "*" not in pat:
        return name == pat
    parts = pat.split("*")
    if not name.startswith(parts[0]) or not name.endswith(parts[-1]):
        return False
    pos, end = len(parts[0]), len(name) - len(parts[-1])
    if pos > end:
        return False
    for part in parts[1:-1]:
        if not part:
            continue
        found = name.find(part, pos, end)
        if found == -1:
            return False
        pos = found + len(part)
    return True


def _probe_wildcard_segments(base_dir: str, segments: list[str], idx: int, dir_only: bool) -> bool:
    seg, is_last = segments[idx], idx == len(segments) - 1
    if "*" not in seg:
        next_path = os.path.join(base_dir, seg)
        if is_last:
            return os.path.isdir(next_path) if dir_only else os.path.exists(next_path)
        return os.path.isdir(next_path) and _probe_wildcard_segments(next_path, segments, idx + 1, dir_only)
    allow_hidden = seg.startswith(".")
    try:
        with os.scandir(base_dir) as entries:
            for entry in entries:
                if (not allow_hidden and entry.name.startswith(".")) or not _match_star_pattern(entry.name, seg):
                    continue
                if is_last:
                    if not dir_only or entry.is_dir():
                        return True
                elif entry.is_dir() and _probe_wildcard_segments(entry.path, segments, idx + 1, dir_only):
                    return True
    except OSError:
        return False
    return False


def _probe_wildcard_path(repo_root: str, candidate: str) -> bool | None:
    """Probe `*`-only path patterns via `os.scandir`; return `None` when `glob` fallback is required."""
    if "**" in candidate or "?" in candidate or "[" in candidate:
        return None
    segments = [seg for seg in candidate.rstrip("/").split("/") if seg]
    if not segments:
        return False
    return _probe_wildcard_segments(repo_root, segments, 0, candidate.endswith("/"))


def _expand_braces(pattern: str, *, rx_fn: Callable[[str], Any], max_results: int = 256) -> list[str]:
    """Expand shell-style `{a,b}` brace expressions in a repository path."""
    match = rx_fn("brace_group").search(pattern)
    if not match:
        return [pattern]
    prefix, suffix = pattern[: match.start()], pattern[match.end() :]
    expanded: list[str] = []
    for option in match.group(1).split(","):
        for item in _expand_braces(f"{prefix}{option}{suffix}", rx_fn=rx_fn, max_results=max_results):
            expanded.append(item)
            if len(expanded) >= max_results:
                return expanded
    return expanded


def _is_repo_path_token(
    token: str, repo_root: str, *, repo_path_roots: frozenset[str], isdir_cache: dict[str, bool] | None = None
) -> bool:
    if "/" not in token or token[0] in "/-~#" or "<" in token or ">" in token or ":" in token or "=" in token or len(token.split()) != 1:
        return False
    normalized = token[2:] if token.startswith("./") else token
    slash = normalized.find("/")
    if slash <= 0:
        return False
    first = normalized[:slash]
    if first in (".", ".."):
        return False
    if first in repo_path_roots:
        return True
    target = os.path.join(repo_root, first)
    if isdir_cache is None:
        return os.path.isdir(target)
    if target not in isdir_cache:
        isdir_cache[target] = os.path.isdir(target)
    return isdir_cache[target]


def _check_context_doc_paths(
    repo_root: str, *, workspace_crates: list[str], rx_fn: Callable[[str], Any], repo_path_roots: frozenset[str],
    doc_texts: dict[str, str] | None = None,
) -> list[str]:
    """Check relative Markdown links, backticked repo paths, and crate tokens in `docs/agent-context/*.md`."""
    errors: list[str] = []
    context_dir = os.path.join(repo_root, "docs", "agent-context")
    if not os.path.isdir(context_dir):
        return errors
    crate_set = set(workspace_crates)
    md_link_re, inline_code_re, crate_token_re = rx_fn("md_link"), rx_fn("inline_code"), rx_fn("crate_token")
    exists_cache, isdir_cache, link_cache, glob_cache = {}, {}, {}, {}
    glob_mod = fnmatch_mod = None
    with os.scandir(context_dir) as entries:
        md_entries = sorted((e.name, e.path) for e in entries if e.name.endswith(".md") and e.is_file())
    for md_name, md_path in md_entries:
        rel_md, in_fence = f"docs/agent-context/{md_name}", False
        cached_text = doc_texts.get(rel_md) if doc_texts is not None else None
        if cached_text is not None:
            lines = cached_text.splitlines()
        else:
            with open(md_path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        for line_no, line in enumerate(lines, start=1):
            if line.lstrip().startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            if "](" in line:
                for match in md_link_re.finditer(line):
                    raw_target = match.group(1).strip()
                    if not raw_target:
                        continue
                    target = raw_target.split()[0].strip("<>")
                    if target.startswith(("http://", "https://", "mailto:", "#")):
                        continue
                    target_path = target.split("#", 1)[0].split("?", 1)[0]
                    if target_path:
                        if target_path not in link_cache:
                            link_cache[target_path] = os.path.exists(os.path.realpath(os.path.join(context_dir, target_path)))
                        if not link_cache[target_path]:
                            errors.append(f"{rel_md}:{line_no}: broken relative link '{raw_target}' (target does not exist)")
            if "`" not in line:
                continue
            for match in inline_code_re.finditer(line):
                token = match.group(1).strip()
                if _is_repo_path_token(token, repo_root, repo_path_roots=repo_path_roots, isdir_cache=isdir_cache):
                    normalized = token[2:] if token.startswith("./") else token
                    for candidate in (_expand_braces(normalized, rx_fn=rx_fn) if "{" in normalized else (normalized,)):
                        if "*" in candidate or "?" in candidate:
                            if candidate not in glob_cache:
                                probed = _probe_wildcard_path(repo_root, candidate)
                                if probed is not None:
                                    glob_cache[candidate] = probed
                                else:
                                    if glob_mod is None:
                                        import glob as glob_mod
                                    glob_cache[candidate] = next(glob_mod.iglob(os.path.join(repo_root, candidate), recursive=True), None) is not None
                            if not glob_cache[candidate]:
                                errors.append(f"{rel_md}:{line_no}: broken path pattern '{candidate}' (no matching files or directories)")
                        else:
                            target = os.path.join(repo_root, candidate.rstrip("/"))
                            cache, probe = (isdir_cache, os.path.isdir) if candidate.endswith("/") else (exists_cache, os.path.exists)
                            if target not in cache:
                                cache[target] = probe(target)
                            if not cache[target]:
                                errors.append(f"{rel_md}:{line_no}: missing repository path '{candidate}'")
                    continue
                if token.startswith("pqvcs-") and crate_token_re.match(token):
                    candidate = token.rstrip("/")
                    if "*" in candidate or "?" in candidate:
                        if "?" in candidate or "[" in candidate:
                            if fnmatch_mod is None:
                                import fnmatch as fnmatch_mod
                            matched = any(fnmatch_mod.fnmatchcase(crate, candidate) for crate in workspace_crates)
                        else:
                            matched = any(_match_star_pattern(crate, candidate) for crate in workspace_crates)
                        if not matched:
                            errors.append(f"{rel_md}:{line_no}: unknown workspace crate pattern '{candidate}' (matches no workspace crates)")
                    elif candidate not in crate_set:
                        errors.append(f"{rel_md}:{line_no}: unknown workspace crate '{candidate}'")
    return errors


def _extract_at_includes(path: str, *, rx_fn: Callable[[str], Any], text: str | None = None) -> list[tuple[int, str]]:
    """Extract normalized `@`-include targets outside fenced and inline code."""
    inline_code_re, at_include_re = rx_fn("inline_code"), rx_fn("at_include")
    includes, in_fence = [], False
    if text is None:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or "@" not in line:
            continue
        for match in at_include_re.finditer(inline_code_re.sub("", line)):
            raw_target = match.group(1)
            includes.append((line_no, raw_target[2:] if raw_target.startswith("./") else raw_target))
    return includes


def _check_duplicate_agent_includes(
    repo_root: str, *, rx_fn: Callable[[str], Any], doc_texts: dict[str, str] | None = None
) -> list[str]:
    """Detect duplicate `@`-includes within or across `CLAUDE.md` and `AGENTS.md`."""
    errors: list[str] = []
    seen_by_file: dict[str, dict[str, int]] = {}
    for rel_name in ("CLAUDE.md", "AGENTS.md"):
        doc_path = os.path.join(repo_root, rel_name)
        cached_text = doc_texts.get(rel_name) if doc_texts is not None else None
        if cached_text is None and not os.path.isfile(doc_path):
            continue
        seen: dict[str, int] = {}
        for line_no, target in _extract_at_includes(doc_path, rx_fn=rx_fn, text=cached_text):
            if target in seen:
                errors.append(f"duplicate @-include '{target}' in {rel_name}:{line_no} (already included at {rel_name}:{seen[target]})")
            else:
                seen[target] = line_no
        seen_by_file[rel_name] = seen
    claude_includes, agents_includes = seen_by_file.get("CLAUDE.md", {}), seen_by_file.get("AGENTS.md", {})
    for target in sorted(set(claude_includes) & set(agents_includes)):
        errors.append(f"duplicate @-include '{target}' across CLAUDE.md:{claude_includes[target]} and AGENTS.md:{agents_includes[target]}")
    return errors


def check_context_doc_drift(
    repo_root: str | os.PathLike[str], expected_hashes: dict[str, dict[str, Any]] | None = None, *,
    workspace_crates: list[str] | None = None, actual_hashes: dict[str, dict[str, Any]] | None = None,
    doc_texts: dict[str, str] | None = None,
    parse_crates_fn: Callable[[Any], list[str]], parse_sidecars_fn: Callable[[Any], list[str]] | None = None,
    collect_doc_hashes_fn: Callable[[Any], dict[str, dict[str, Any]]], rx_fn: Callable[[str], Any],
    repo_path_roots: frozenset[str],
) -> list[str]:
    """Verify `docs/agent-context/architecture.md` crate/sidecar coverage, doc links/paths, and hashes."""
    errors: list[str] = []
    root = os.fspath(repo_root)
    if workspace_crates is None:
        workspace_crates = parse_crates_fn(root)
    workspace_sidecars = parse_sidecars_fn(root) if parse_sidecars_fn is not None else []
    arch_rel = "docs/agent-context/architecture.md"
    arch_doc = os.path.join(root, "docs", "agent-context", "architecture.md")
    arch_text = doc_texts.get(arch_rel) if doc_texts is not None else None
    if arch_text is None and os.path.isfile(arch_doc):
        with open(arch_doc, encoding="utf-8") as fh:
            arch_text = fh.read()
    if arch_text is None:
        errors.append("missing docs/agent-context/architecture.md")
    else:
        doc_crates = parse_architecture_doc_crates(arch_doc, rx_fn=rx_fn, text=arch_text)
        missing, extra = sorted(set(workspace_crates) - set(doc_crates)), sorted(set(doc_crates) - set(workspace_crates))
        if missing:
            errors.append("docs/agent-context/architecture.md is missing workspace crates: " + ", ".join(missing))
        if extra:
            errors.append("docs/agent-context/architecture.md lists unknown crates not in Cargo.toml: " + ", ".join(extra))
        if parse_sidecars_fn is not None:
            doc_sidecars = parse_architecture_doc_sidecars(arch_doc, rx_fn=rx_fn, text=arch_text)
            missing_sc = sorted(set(workspace_sidecars) - set(doc_sidecars))
            extra_sc = sorted(set(doc_sidecars) - set(workspace_sidecars))
            if missing_sc:
                errors.append("docs/agent-context/architecture.md is missing standalone sidecars under ## Sidecars: " + ", ".join(missing_sc))
            if extra_sc:
                errors.append("docs/agent-context/architecture.md lists unknown sidecars not in sidecars/*/Cargo.toml: " + ", ".join(extra_sc))
    effective_texts = doc_texts if doc_texts is not None else ({arch_rel: arch_text} if arch_text is not None else None)
    errors.extend(_check_context_doc_paths(root, workspace_crates=workspace_crates, rx_fn=rx_fn, repo_path_roots=repo_path_roots, doc_texts=effective_texts))
    errors.extend(_check_duplicate_agent_includes(root, rx_fn=rx_fn, doc_texts=effective_texts))
    if actual_hashes is None:
        actual_hashes = collect_doc_hashes_fn(root)
    if "AGENTS.md" not in actual_hashes:
        errors.append("missing AGENTS.md")
    if not any(path.startswith("docs/agent-context/") for path in actual_hashes):
        errors.append("missing docs/agent-context/ files")
    if expected_hashes is not None:
        if not isinstance(expected_hashes, dict):
            return [*errors, "docHashes must be an object mapping relative paths to byte/sha256"]
        expected_paths, actual_paths = set(expected_hashes), set(actual_hashes)
        errors.extend(f"context doc drift: expected {p} is missing from checkout" for p in sorted(expected_paths - actual_paths))
        errors.extend(f"context doc drift: {p} is missing from snapshot docHashes" for p in sorted(actual_paths - expected_paths))
        for rel in sorted(expected_paths & actual_paths):
            exp, act = expected_hashes[rel], actual_hashes[rel]
            if not isinstance(exp, dict):
                errors.append(f"context doc drift: invalid hash entry for {rel}")
            elif exp.get("bytes") != act["bytes"] or exp.get("sha256") != act["sha256"]:
                errors.append(
                    f"context doc drift in {rel}: snapshot has bytes={exp.get('bytes')} "
                    f"sha256={exp.get('sha256')}, checkout has bytes={act['bytes']} sha256={act['sha256']}"
                )
    return errors


def validate_snapshot(
    payload: Any, repo_root: str | os.PathLike[str] | None = None, *, require_clean: bool = True,
    require_spannercg: bool = True, allow_no_repo_status: bool = True, workspace_crates: list[str] | None = None,
    doc_hashes: dict[str, dict[str, Any]] | None = None, doc_drift_errors: list[str] | None = None,
    snapshot_schema: str, parse_crates_fn: Callable[[Any], list[str]],
    validate_spannercg_fn: Callable[..., list[str]], validate_ord_cli_fn: Callable[..., list[str]],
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
            import hashlib

            if resolved_crates is None:
                resolved_crates = parse_crates_fn(repo_root)
            expected_crates = sorted(resolved_crates)
            expected_count = len(expected_crates)
            expected_sha = hashlib.sha256("\n".join(expected_crates).encode("utf-8")).hexdigest()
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
