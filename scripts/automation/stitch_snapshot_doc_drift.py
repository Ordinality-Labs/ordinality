"""Context documentation drift checks for `scripts/automation/stitch_snapshot.py`."""

from __future__ import annotations

import os

TYPE_CHECKING = False
if TYPE_CHECKING:
    from collections.abc import Callable
    from typing import Any

REPO_PATH_ROOTS = frozenset({
    "crates", "docs", "scripts", "infra", "artifacts", "actions", "examples",
    "sidecars", "supply-chain", "src", ".github", ".githooks", ".cargo", ".config",
})

_RE_PATTERNS: dict[str, str] = {
    "arch_crate": r"^\s*-\s+`crates/([A-Za-z0-9_-]+)/`",
    "arch_sidecar": r"^\s*-\s+`sidecars/([A-Za-z0-9_-]+)/`",
    "md_link": r"\[[^\]]*\]\(([^)]+)\)",
    "inline_code": r"(?<!`)`([^`\n]+)`(?!`)",
    "brace_group": r"\{([^{}]+,[^{}]+)\}",
    "crate_token": r"^pqvcs-[A-Za-z0-9_*?-]+/?$",
    "at_include": r"(?<![A-Za-z0-9_./-])@(\.?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]+)",
    "conventions_default_members": r"\b(\d+)\s+`default-members`",
    "conventions_routes": (
        r"\ball\s+(\d+)\s+routes"
        r"(?:\s*\((\d+)\s+non-static\s+(?:plus|\+)\s+(\d+)\s+(?:fingerprinted\s+)?static(?:\s+assets?)?\))?"
    ),
    "smoke_routes": (
        r"assert\.equal\(\s*Object\.keys\(routes\)\.length\s*,\s*(\d+)\s*,"
        r"\s*['\"][^'\"]*?\((\d+)\s+non-static\s*\+\s*(\d+)\s+[^)]*static[^)]*\)"
    ),
}
_RE_CACHE: dict[str, Any] = {}


def _rx(name: str) -> Any:
    compiled = _RE_CACHE.get(name)
    if compiled is None:
        import re

        compiled = re.compile(_RE_PATTERNS[name])
        _RE_CACHE[name] = compiled
    return compiled


def walk_files(base_dir: str, rel_prefix: str) -> list[tuple[str, str]]:
    """Recursively collect `(rel_posix, full_path)` for regular files under `base_dir`."""
    collected: list[tuple[str, str]] = []
    stack: list[tuple[str, str]] = [(base_dir, rel_prefix)]
    while stack:
        cur_dir, cur_rel = stack.pop()
        with os.scandir(cur_dir) as entries:
            for entry in entries:
                rel = f"{cur_rel}/{entry.name}" if cur_rel else entry.name
                if entry.is_dir(follow_symlinks=False):
                    stack.append((entry.path, rel))
                elif entry.is_file():
                    collected.append((rel, entry.path))
    collected.sort(key=lambda item: item[0])
    return collected


def parse_workspace_sidecars(repo_root: str | os.PathLike[str]) -> list[str]:
    """Discover standalone sidecar directory names declaring `sidecars/<name>/Cargo.toml`."""
    sidecars_dir = os.path.join(os.fspath(repo_root), "sidecars")
    if not os.path.isdir(sidecars_dir):
        return []
    sidecars: list[str] = []
    with os.scandir(sidecars_dir) as entries:
        for entry in entries:
            if entry.is_dir() and os.path.isfile(os.path.join(entry.path, "Cargo.toml")):
                sidecars.append(entry.name)
    return sorted(sidecars)


def collect_doc_hashes(
    repo_root: str | os.PathLike[str], *, doc_texts_out: dict[str, str] | None = None
) -> dict[str, dict[str, Any]]:
    """Compute byte sizes and SHA-256 digests for `AGENTS.md` and `docs/agent-context/*`."""
    import hashlib

    root = os.fspath(repo_root)
    tracked: list[tuple[str, str]] = []
    agents_md = os.path.join(root, "AGENTS.md")
    if os.path.isfile(agents_md):
        tracked.append(("AGENTS.md", agents_md))
    context_dir = os.path.join(root, "docs", "agent-context")
    if os.path.isdir(context_dir):
        tracked.extend(walk_files(context_dir, "docs/agent-context"))

    hashes: dict[str, dict[str, Any]] = {}
    for rel, full_path in tracked:
        with open(full_path, "rb") as fh:
            raw = fh.read()
        hashes[rel] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        if doc_texts_out is not None and rel.endswith(".md"):
            try:
                doc_texts_out[rel] = raw.decode("utf-8")
            except UnicodeDecodeError:
                pass
    return hashes


def _parse_architecture_section(
    arch_doc: str | os.PathLike[str],
    heading: str,
    rx_name: str,
    *,
    rx_fn: Callable[[str], Any] = _rx,
    text: str | None = None,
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
    arch_doc: str | os.PathLike[str], *, rx_fn: Callable[[str], Any] = _rx, text: str | None = None
) -> list[str]:
    """Extract crate names listed under `## Crates` in `docs/agent-context/architecture.md`."""
    return _parse_architecture_section(arch_doc, "## Crates", "arch_crate", rx_fn=rx_fn, text=text)


def parse_architecture_doc_sidecars(
    arch_doc: str | os.PathLike[str], *, rx_fn: Callable[[str], Any] = _rx, text: str | None = None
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


def _expand_braces(pattern: str, *, rx_fn: Callable[[str], Any] = _rx, max_results: int = 256) -> list[str]:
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
    token: str,
    repo_root: str,
    *,
    repo_path_roots: frozenset[str] = REPO_PATH_ROOTS,
    isdir_cache: dict[str, bool] | None = None,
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
    repo_root: str,
    *,
    workspace_crates: list[str],
    rx_fn: Callable[[str], Any] = _rx,
    repo_path_roots: frozenset[str] = REPO_PATH_ROOTS,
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


def _extract_at_includes(
    path: str, *, rx_fn: Callable[[str], Any] = _rx, text: str | None = None
) -> list[tuple[int, str]]:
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
    repo_root: str, *, rx_fn: Callable[[str], Any] = _rx, doc_texts: dict[str, str] | None = None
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


def _parse_workspace_default_members(repo_root: str) -> list[str] | None:
    """Parse `[workspace].default-members` from root `Cargo.toml`, or `None` if absent."""
    cargo_toml = os.path.join(repo_root, "Cargo.toml")
    if not os.path.isfile(cargo_toml):
        return None
    with open(cargo_toml, encoding="utf-8") as fh:
        raw = fh.read()
    in_ws, buf = False, None
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if buf is None:
            if s.startswith("["):
                in_ws = s == "[workspace]" or s.startswith(("[workspace] ", "[workspace]#"))
            elif in_ws and s.startswith("default-members") and "=" in s:
                key, rhs = s.split("=", 1)
                if key.strip() == "default-members":
                    rhs = rhs.strip()
                    if not rhs.startswith("["):
                        break
                    buf = [rhs[1:]]
                    if "]" in rhs:
                        break
        else:
            buf.append(s)
            if "]" in s:
                break
    if buf is None:
        return None
    body = " ".join(buf)
    if "]" in body and "\\" not in body and "'" not in body:
        members: list[str] = []
        valid = True
        for item in body.split("]", 1)[0].split(","):
            tok = item.strip()
            if not tok or tok.startswith("#"):
                continue
            if not (len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"' and '"' not in tok[1:-1]):
                valid = False
                break
            members.append(tok[1:-1])
        if valid:
            return members
    import tomllib

    workspace = tomllib.loads(raw).get("workspace")
    if not isinstance(workspace, dict) or not isinstance(workspace.get("default-members"), list):
        return None
    return [str(m) for m in workspace["default-members"]]


def _parse_site_smoke_route_counts(
    repo_root: str, *, rx_fn: Callable[[str], Any] = _rx
) -> tuple[int, int, int] | None:
    """Extract `(total, non_static, static)` route counts from `site/smoke.mjs`, or `None`."""
    smoke_path = os.path.join(repo_root, "site", "smoke.mjs")
    if not os.path.isfile(smoke_path):
        return None
    with open(smoke_path, encoding="utf-8") as fh:
        text = fh.read()
    match = rx_fn("smoke_routes").search(text)
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _check_conventions_counts(
    repo_root: str, *, rx_fn: Callable[[str], Any] = _rx, doc_texts: dict[str, str] | None = None
) -> list[str]:
    """Verify `docs/agent-context/conventions.md` crate and route counts match `Cargo.toml` and `site/smoke.mjs`."""
    errors: list[str] = []
    conv_rel = "docs/agent-context/conventions.md"
    conv_path = os.path.join(repo_root, "docs", "agent-context", "conventions.md")
    conv_text = doc_texts.get(conv_rel) if doc_texts is not None else None
    if conv_text is None:
        if not os.path.isfile(conv_path):
            return errors
        with open(conv_path, encoding="utf-8") as fh:
            conv_text = fh.read()

    default_members = _parse_workspace_default_members(repo_root)
    if default_members is not None:
        expected_dm = len(default_members)
        for match in rx_fn("conventions_default_members").finditer(conv_text):
            reported = int(match.group(1))
            if reported != expected_dm:
                errors.append(
                    f"{conv_rel} reports {reported} `default-members`, "
                    f"but Cargo.toml defines {expected_dm}"
                )

    smoke_counts = _parse_site_smoke_route_counts(repo_root, rx_fn=rx_fn)
    if smoke_counts is not None:
        exp_total, exp_non_static, exp_static = smoke_counts
        for match in rx_fn("conventions_routes").finditer(conv_text):
            rep_total = int(match.group(1))
            rep_non_static = int(match.group(2)) if match.group(2) is not None else None
            rep_static = int(match.group(3)) if match.group(3) is not None else None
            if (
                rep_total != exp_total
                or rep_non_static != exp_non_static
                or rep_static != exp_static
            ):
                reported_desc = (
                    f"{rep_total} routes ({rep_non_static} non-static + {rep_static} static)"
                    if rep_non_static is not None and rep_static is not None
                    else f"{rep_total} routes"
                )
                errors.append(
                    f"{conv_rel} reports {reported_desc}, but site/smoke.mjs asserts "
                    f"{exp_total} routes ({exp_non_static} non-static + {exp_static} static)"
                )
    return errors


def _check_format_spec_index(
    repo_root: str, *, rx_fn: Callable[[str], Any] = _rx
) -> list[str]:
    """Verify every markdown spec file in `docs/format-spec/` appears in `docs/format-spec/README.md` `## Contents`."""
    errors: list[str] = []
    spec_dir = os.path.join(repo_root, "docs", "format-spec")
    if not os.path.isdir(spec_dir):
        return errors
    with os.scandir(spec_dir) as entries:
        spec_files = sorted(
            e.name for e in entries if e.is_file() and e.name.endswith(".md") and e.name != "README.md"
        )
    if not spec_files:
        return errors
    readme_path = os.path.join(spec_dir, "README.md")
    if not os.path.isfile(readme_path):
        return ["missing docs/format-spec/README.md"]
    with open(readme_path, encoding="utf-8") as fh:
        readme_text = fh.read()
    in_contents = False
    indexed: set[str] = set()
    md_link_re = rx_fn("md_link")
    for line in readme_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_contents:
                break
            in_contents = stripped == "## Contents"
            continue
        if in_contents and "](" in line:
            for match in md_link_re.finditer(line):
                target = match.group(1).strip().split()[0].strip("<>")
                target = target.split("#", 1)[0].split("?", 1)[0]
                if target.startswith("./"):
                    target = target[2:]
                if target.endswith(".md") and "/" not in target:
                    indexed.add(target)
    spec_set = set(spec_files)
    missing = sorted(spec_set - indexed)
    extra = sorted(indexed - spec_set)
    if missing:
        errors.append(
            "docs/format-spec/README.md ## Contents is missing spec file(s): " + ", ".join(missing)
        )
    if extra:
        errors.append(
            "docs/format-spec/README.md ## Contents links missing spec file(s): " + ", ".join(extra)
        )
    return errors


def check_context_doc_drift(
    repo_root: str | os.PathLike[str],
    expected_hashes: dict[str, dict[str, Any]] | None = None,
    *,
    workspace_crates: list[str] | None = None,
    actual_hashes: dict[str, dict[str, Any]] | None = None,
    doc_texts: dict[str, str] | None = None,
    parse_crates_fn: Callable[[Any], list[str]],
    parse_sidecars_fn: Callable[[Any], list[str]] | None = parse_workspace_sidecars,
    collect_doc_hashes_fn: Callable[[Any], dict[str, dict[str, Any]]] = collect_doc_hashes,
    rx_fn: Callable[[str], Any] = _rx,
    repo_path_roots: frozenset[str] = REPO_PATH_ROOTS,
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
    errors.extend(_check_conventions_counts(root, rx_fn=rx_fn, doc_texts=effective_texts))
    errors.extend(_check_format_spec_index(root, rx_fn=rx_fn))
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
