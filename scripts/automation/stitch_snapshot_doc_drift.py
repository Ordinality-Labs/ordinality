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

_ASCII_ALNUM = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_NAME_CHARS = _ASCII_ALNUM | frozenset("_-")
_CRATE_TOKEN_CHARS = _NAME_CHARS | frozenset("*?")
_AT_PREV_CHARS = _NAME_CHARS | frozenset("./")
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


def _skip_ws(text: str, idx: int) -> tuple[int, int]:
    start, n = idx, len(text)
    while idx < n and text[idx].isspace():
        idx += 1
    return idx, idx - start


def _read_digits(text: str, idx: int) -> tuple[int, int | None]:
    start, n = idx, len(text)
    while idx < n and "0" <= text[idx] <= "9":
        idx += 1
    return (idx, int(text[start:idx])) if idx > start else (idx, None)


def _match_lit(text: str, idx: int, lit: str, *, req_ws: bool = False) -> int | None:
    p, ws = _skip_ws(text, idx)
    return (p + len(lit)) if (not req_ws or ws > 0) and text.startswith(lit, p) else None


def _extract_arch_bullet(line: str, prefix: str) -> str | None:
    s = line.lstrip()
    if not s.startswith("-") or len(s) < 2 or not s[1].isspace():
        return None
    rest, lead = s[1:].lstrip(), f"`{prefix}"
    if not rest.startswith(lead):
        return None
    tail = rest[len(lead) :]
    end = tail.find("/`")
    return tail[:end] if end > 0 and all(ch in _NAME_CHARS for ch in tail[:end]) else None


def _iter_md_links(line: str) -> list[str]:
    links, pos = [], 0
    while (mid := line.find("](", pos)) != -1:
        open_br = line.rfind("[", pos, mid)
        if open_br == -1 or line.find("]", open_br + 1, mid) != -1:
            pos = mid + 2
            continue
        close_paren = line.find(")", mid + 2)
        if close_paren == -1:
            break
        if close_paren > mid + 2:
            links.append(line[mid + 2 : close_paren])
            pos = close_paren + 1
        else:
            pos = mid + 2
    return links


def _iter_inline_code_spans(line: str) -> list[tuple[int, int]]:
    spans, n, pos = [], len(line), 0
    while pos < n and (start := line.find("`", pos)) != -1:
        run_end = start + 1
        while run_end < n and line[run_end] == "`":
            run_end += 1
        if run_end - start > 1:
            pos = run_end
            continue
        if (close := line.find("`", start + 1)) == -1:
            break
        close_end = close + 1
        while close_end < n and line[close_end] == "`":
            close_end += 1
        if close_end - close > 1:
            pos = close_end
            continue
        spans.append((start, close + 1))
        pos = close + 1
    return spans


def _strip_inline_code(line: str) -> str:
    if "`" not in line or not (spans := _iter_inline_code_spans(line)):
        return line
    parts, last = [], 0
    for start, end in spans:
        parts.append(line[last:start])
        last = end
    parts.append(line[last:])
    return "".join(parts)


def _find_brace_group(pattern: str) -> tuple[int, int] | None:
    pos = 0
    while (open_idx := pattern.find("{", pos)) != -1:
        if (close_idx := pattern.find("}", open_idx + 1)) == -1:
            return None
        if (next_open := pattern.find("{", open_idx + 1, close_idx)) != -1:
            pos = next_open
            continue
        if "," in pattern[open_idx + 2 : close_idx - 1]:
            return open_idx, close_idx + 1
        pos = close_idx + 1
    return None


def _is_crate_token(token: str) -> bool:
    if not token.startswith("pqvcs-"):
        return False
    body = token[6:-1] if token.endswith("/") else token[6:]
    return bool(body) and all(ch in _CRATE_TOKEN_CHARS for ch in body)


def _iter_at_includes(line: str) -> list[str]:
    targets, n, pos = [], len(line), 0
    while (at := line.find("@", pos)) != -1:
        if at > 0 and line[at - 1] in _AT_PREV_CHARS:
            pos = at + 1
            continue
        end = at + 1
        while end < n and line[end] in _AT_PREV_CHARS:
            end += 1
        cand = line[at + 1 : end]
        if not cand or cand[0] == "/":
            pos = at + 1
            continue
        if (dbl := cand.find("//")) != -1:
            cand = cand[:dbl]
        matched, limit = None, len(cand)
        while limit > 0 and (dot := cand.rfind(".", 0, limit)) > 0:
            if cand[dot - 1] != "/":
                ext_end = dot + 1
                while ext_end < len(cand) and cand[ext_end] in _ASCII_ALNUM:
                    ext_end += 1
                if ext_end > dot + 1:
                    matched = cand[:ext_end]
                    break
            limit = dot
        if matched is not None:
            targets.append(matched)
            pos = at + 1 + len(matched)
        else:
            pos = at + 1
    return targets


def _iter_conventions_default_members(text: str) -> list[int]:
    needle, counts, pos = "`default-members`", [], 0
    while (idx := text.find(needle, pos)) != -1:
        pos, j = idx + len(needle), idx - 1
        while j >= 0 and text[j].isspace():
            j -= 1
        if j == idx - 1:
            continue
        d_end = j + 1
        while j >= 0 and "0" <= text[j] <= "9":
            j -= 1
        if j + 1 < d_end and not (j >= 0 and (text[j].isalnum() or text[j] == "_")):
            counts.append(int(text[j + 1 : d_end]))
    return counts


def _parse_optional_route_breakdown(text: str, pos: int) -> tuple[int, int, int] | None:
    p = _match_lit(text, pos, "(")
    if p is None:
        return None
    p, non_static = _read_digits(text, p)
    p = _match_lit(text, p, "non-static", req_ws=True) if non_static is not None else None
    if p is None or non_static is None:
        return None
    p = _match_lit(text, p, "plus", req_ws=True) or _match_lit(text, p, "+", req_ws=True)
    if p is None:
        return None
    p, ws = _skip_ws(text, p)
    p, static = _read_digits(text, p) if ws > 0 else (p, None)
    if static is None:
        return None
    p_fp = _match_lit(text, p, "fingerprinted", req_ws=True)
    p = _match_lit(text, p_fp if p_fp is not None else p, "static", req_ws=True)
    if p is None:
        return None
    p_a = _match_lit(text, p, "assets", req_ws=True) or _match_lit(text, p, "asset", req_ws=True)
    p = p_a if p_a is not None else p
    return (p + 1, non_static, static) if p < len(text) and text[p] == ")" else None


def _iter_conventions_routes(text: str) -> list[tuple[int, int | None, int | None]]:
    results: list[tuple[int, int | None, int | None]] = []
    pos = 0
    while (idx := text.find("all", pos)) != -1:
        pos = idx + 3
        if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
            continue
        p, ws = _skip_ws(text, pos)
        p, total = _read_digits(text, p) if ws > 0 else (p, None)
        p = _match_lit(text, p, "routes", req_ws=True) if total is not None else None
        if p is None or total is None:
            continue
        if (breakdown := _parse_optional_route_breakdown(text, p)) is not None:
            pos, non_static, static = breakdown
            results.append((total, non_static, static))
        else:
            pos = p
            results.append((total, None, None))
    return results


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
        hashes[rel] = {"bytes": len(raw), "sha256": _sha256(raw)}
        if doc_texts_out is not None and rel.endswith(".md"):
            try:
                doc_texts_out[rel] = raw.decode("utf-8")
            except UnicodeDecodeError:
                pass
    return hashes


def _parse_architecture_section(
    arch_doc: str | os.PathLike[str],
    heading: str,
    prefix: str,
    *,
    text: str | None = None,
) -> list[str]:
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
            item = _extract_arch_bullet(line, prefix)
            if item is not None:
                items.append(item)
    return sorted(items)


def parse_architecture_doc_crates(
    arch_doc: str | os.PathLike[str], *, text: str | None = None
) -> list[str]:
    """Extract crate names listed under `## Crates` in `docs/agent-context/architecture.md`."""
    return _parse_architecture_section(arch_doc, "## Crates", "crates/", text=text)


def parse_architecture_doc_sidecars(
    arch_doc: str | os.PathLike[str], *, text: str | None = None
) -> list[str]:
    """Extract sidecar directory names listed under `## Sidecars` in `docs/agent-context/architecture.md`."""
    return _parse_architecture_section(arch_doc, "## Sidecars", "sidecars/", text=text)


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


def _expand_braces(pattern: str, *, max_results: int = 256) -> list[str]:
    """Expand shell-style `{a,b}` brace expressions in a repository path."""
    span = _find_brace_group(pattern)
    if span is None:
        return [pattern]
    start, end = span
    prefix, suffix = pattern[:start], pattern[end:]
    expanded: list[str] = []
    for option in pattern[start + 1 : end - 1].split(","):
        for item in _expand_braces(f"{prefix}{option}{suffix}", max_results=max_results):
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
    repo_path_roots: frozenset[str] = REPO_PATH_ROOTS,
    doc_texts: dict[str, str] | None = None,
) -> list[str]:
    """Check relative Markdown links, backticked repo paths, and crate tokens in `docs/agent-context/*.md`."""
    errors: list[str] = []
    context_dir = os.path.join(repo_root, "docs", "agent-context")
    if not os.path.isdir(context_dir):
        return errors
    crate_set = set(workspace_crates)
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
                for raw_link in _iter_md_links(line):
                    raw_target = raw_link.strip()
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
            for span_start, span_end in _iter_inline_code_spans(line):
                token = line[span_start + 1 : span_end - 1].strip()
                if _is_repo_path_token(token, repo_root, repo_path_roots=repo_path_roots, isdir_cache=isdir_cache):
                    normalized = token[2:] if token.startswith("./") else token
                    for candidate in (_expand_braces(normalized) if "{" in normalized else (normalized,)):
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
                if _is_crate_token(token):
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
    path: str, *, text: str | None = None
) -> list[tuple[int, str]]:
    """Extract normalized `@`-include targets outside fenced and inline code."""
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
        for raw_target in _iter_at_includes(_strip_inline_code(line)):
            includes.append((line_no, raw_target[2:] if raw_target.startswith("./") else raw_target))
    return includes


def _check_duplicate_agent_includes(
    repo_root: str, *, doc_texts: dict[str, str] | None = None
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
        for line_no, target in _extract_at_includes(doc_path, text=cached_text):
            if target in seen:
                errors.append(f"duplicate @-include '{target}' in {rel_name}:{line_no} (already included at {rel_name}:{seen[target]})")
            else:
                seen[target] = line_no
        seen_by_file[rel_name] = seen
    claude_includes, agents_includes = seen_by_file.get("CLAUDE.md", {}), seen_by_file.get("AGENTS.md", {})
    for target in sorted(set(claude_includes) & set(agents_includes)):
        errors.append(f"duplicate @-include '{target}' across CLAUDE.md:{claude_includes[target]} and AGENTS.md:{agents_includes[target]}")
    return errors


def _parse_workspace_default_members(repo_root: str, *, raw: str | None = None) -> list[str] | None:
    """Parse `[workspace].default-members` from root `Cargo.toml`, or `None` if absent."""
    if raw is None:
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


def _parse_site_smoke_route_counts(repo_root: str) -> tuple[int, int, int] | None:
    """Extract `(total, non_static, static)` route counts from `site/smoke.mjs`, or `None`."""
    smoke_path = os.path.join(repo_root, "site", "smoke.mjs")
    if not os.path.isfile(smoke_path):
        return None
    with open(smoke_path, encoding="utf-8") as fh:
        text = fh.read()
    pos = 0
    while (idx := text.find("assert.equal(", pos)) != -1:
        pos = idx + 13
        p = _match_lit(text, pos, "Object.keys(routes).length")
        p = _match_lit(text, p, ",") if p is not None else None
        if p is None:
            continue
        p, total = _read_digits(text, _skip_ws(text, p)[0])
        p = _match_lit(text, p, ",") if total is not None else None
        if p is None or total is None:
            continue
        p, _ = _skip_ws(text, p)
        if p >= len(text) or text[p] not in ("'", '"'):
            continue
        q_end = min(q for q in (text.find("'", p + 1), text.find('"', p + 1), len(text)) if q != -1)
        seg, lp = text[p + 1 : q_end], 0
        while (lp := seg.find("(", lp)) != -1:
            lp += 1
            sp, non_static = _read_digits(seg, lp)
            sp = _match_lit(seg, sp, "non-static", req_ws=True) if non_static is not None else None
            sp = _match_lit(seg, sp, "+") if sp is not None else None
            if sp is None or non_static is None:
                continue
            sp, static = _read_digits(seg, _skip_ws(seg, sp)[0])
            if static is None:
                continue
            sp, ws = _skip_ws(seg, sp)
            rp = seg.find(")", sp) if ws > 0 else -1
            if rp != -1 and "static" in seg[sp:rp]:
                return total, non_static, static
    return None


def _check_conventions_counts(
    repo_root: str, *, doc_texts: dict[str, str] | None = None,
    default_members: list[str] | None = None, cargo_toml_text: str | None = None,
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
    if default_members is None:
        default_members = _parse_workspace_default_members(repo_root, raw=cargo_toml_text)
    if default_members is not None:
        expected_dm = len(default_members)
        for reported in _iter_conventions_default_members(conv_text):
            if reported != expected_dm:
                errors.append(f"{conv_rel} reports {reported} `default-members`, but Cargo.toml defines {expected_dm}")
    smoke_counts = _parse_site_smoke_route_counts(repo_root)
    if smoke_counts is not None:
        exp_total, exp_non_static, exp_static = smoke_counts
        for rep_total, rep_non_static, rep_static in _iter_conventions_routes(conv_text):
            if (rep_total, rep_non_static, rep_static) != (exp_total, exp_non_static, exp_static):
                reported_desc = (
                    f"{rep_total} routes ({rep_non_static} non-static + {rep_static} static)"
                    if rep_non_static is not None and rep_static is not None else f"{rep_total} routes"
                )
                errors.append(
                    f"{conv_rel} reports {reported_desc}, but site/smoke.mjs asserts "
                    f"{exp_total} routes ({exp_non_static} non-static + {exp_static} static)"
                )
    return errors


def _check_format_spec_index(repo_root: str) -> list[str]:
    """Verify every markdown spec file in `docs/format-spec/` appears in `docs/format-spec/README.md` `## Contents`."""
    errors: list[str] = []
    spec_dir = os.path.join(repo_root, "docs", "format-spec")
    if not os.path.isdir(spec_dir):
        return errors
    with os.scandir(spec_dir) as entries:
        spec_files = sorted(e.name for e in entries if e.is_file() and e.name.endswith(".md") and e.name != "README.md")
    if not spec_files:
        return errors
    readme_path = os.path.join(spec_dir, "README.md")
    if not os.path.isfile(readme_path):
        return ["missing docs/format-spec/README.md"]
    with open(readme_path, encoding="utf-8") as fh:
        readme_text = fh.read()
    in_contents, indexed = False, set()
    for line in readme_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_contents:
                break
            in_contents = stripped == "## Contents"
            continue
        if in_contents and "](" in line:
            for raw_link in _iter_md_links(line):
                parts = raw_link.strip().split()
                if not parts:
                    continue
                target = parts[0].strip("<>").split("#", 1)[0].split("?", 1)[0]
                target = target[2:] if target.startswith("./") else target
                if target.endswith(".md") and "/" not in target:
                    indexed.add(target)
    spec_set = set(spec_files)
    missing, extra = sorted(spec_set - indexed), sorted(indexed - spec_set)
    if missing:
        errors.append("docs/format-spec/README.md ## Contents is missing spec file(s): " + ", ".join(missing))
    if extra:
        errors.append("docs/format-spec/README.md ## Contents links missing spec file(s): " + ", ".join(extra))
    return errors


def check_context_doc_drift(
    repo_root: str | os.PathLike[str], expected_hashes: dict[str, dict[str, Any]] | None = None, *,
    workspace_crates: list[str] | None = None, actual_hashes: dict[str, dict[str, Any]] | None = None,
    doc_texts: dict[str, str] | None = None, default_members: list[str] | None = None,
    cargo_toml_text: str | None = None, parse_crates_fn: Callable[[Any], list[str]],
    parse_sidecars_fn: Callable[[Any], list[str]] | None = parse_workspace_sidecars,
    collect_doc_hashes_fn: Callable[[Any], dict[str, dict[str, Any]]] = collect_doc_hashes,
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
        doc_crates = parse_architecture_doc_crates(arch_doc, text=arch_text)
        missing, extra = sorted(set(workspace_crates) - set(doc_crates)), sorted(set(doc_crates) - set(workspace_crates))
        if missing:
            errors.append("docs/agent-context/architecture.md is missing workspace crates: " + ", ".join(missing))
        if extra:
            errors.append("docs/agent-context/architecture.md lists unknown crates not in Cargo.toml: " + ", ".join(extra))
        if parse_sidecars_fn is not None:
            doc_sidecars = parse_architecture_doc_sidecars(arch_doc, text=arch_text)
            missing_sc, extra_sc = sorted(set(workspace_sidecars) - set(doc_sidecars)), sorted(set(doc_sidecars) - set(workspace_sidecars))
            if missing_sc:
                errors.append("docs/agent-context/architecture.md is missing standalone sidecars under ## Sidecars: " + ", ".join(missing_sc))
            if extra_sc:
                errors.append("docs/agent-context/architecture.md lists unknown sidecars not in sidecars/*/Cargo.toml: " + ", ".join(extra_sc))
    effective_texts = doc_texts if doc_texts is not None else ({arch_rel: arch_text} if arch_text is not None else None)
    errors.extend(_check_context_doc_paths(root, workspace_crates=workspace_crates, repo_path_roots=repo_path_roots, doc_texts=effective_texts))
    errors.extend(_check_duplicate_agent_includes(root, doc_texts=effective_texts))
    errors.extend(_check_conventions_counts(root, doc_texts=effective_texts, default_members=default_members, cargo_toml_text=cargo_toml_text))
    errors.extend(_check_format_spec_index(root))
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
