"""Pure-stdlib helpers for agent navigation hygiene checks (hooks, .ignore, and guides)."""

from __future__ import annotations

import fnmatch
import functools
import json
import os
import re
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

try:
    from scripts.automation.agent_corpus_budget_support import (
        MAX_UNIGNORED_REPO_CORPUS_BYTES,
        WARN_UNIGNORED_REPO_CORPUS_RATIO,
        format_repo_corpus_headroom_warning,
        format_repo_corpus_over_cap_error,
        summarize_top_contributing_dirs,
    )
except ModuleNotFoundError:
    from agent_corpus_budget_support import (
        MAX_UNIGNORED_REPO_CORPUS_BYTES,
        WARN_UNIGNORED_REPO_CORPUS_RATIO,
        format_repo_corpus_headroom_warning,
        format_repo_corpus_over_cap_error,
        summarize_top_contributing_dirs,
    )

HYGIENE_SCAN_DIRS: tuple[str, ...] = (
    "docs",
    "artifacts",
    "supply-chain",
    ".config",
    "editors",
    "infra",
    "sidecars",
    "scripts",
    "site",
)
BINARY_MEDIA_EXTENSIONS = frozenset(
    {
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".woff",
        ".woff2",
    }
)
DATA_PAYLOAD_EXTENSIONS = frozenset({".json", ".toml"}) | BINARY_MEDIA_EXTENSIONS
PACKAGE_MANIFEST_NAMES = frozenset({"package.json", "Cargo.toml"})
LOCKFILE_NAMES = frozenset(
    {
        "Cargo.lock",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
    }
)
HYGIENE_PRUNED_DIRS = frozenset(
    {
        ".git",
        ".worktrees",
        ".wrangler",
        "dist",
        "node_modules",
        "target",
        "__pycache__",
    }
)
SPANNERCG_IGNORE_FILE_RE = re.compile(r"^\s*SPANNERCG_IGNORE_FILE\s*:\s*(.*?)\s*$")

TOOL_HOOK_EVENTS = frozenset({"pretooluse", "posttooluse", "preinvocation"})
UNSCOPED_MATCHERS = frozenset({"", "*", ".*"})
WINDOWS_ONLY_SHELL_TOKENS = ("cmd.exe", "where.exe", "%systemroot%")
HOOK_COMMAND_KEYS = ("command", "bash")
MAX_UNIGNORED_DOCS_BYTES = 200 * 1024
MAX_UNIGNORED_DOCS_DIR_BYTES = 640 * 1024
MAX_UNIGNORED_DOCS_TOTAL_BYTES = 1024 * 1024
MAX_UNIGNORED_DATA_PAYLOAD_BYTES = 16 * 1024

REQUIRED_COPILOT_LIFECYCLE_HOOKS = (
    "agentStop",
    "errorOccurred",
    "sessionEnd",
    "sessionStart",
    "subagentStart",
    "subagentStop",
    "userPromptSubmitted",
)

REQUIRED_CLAUDE_LIFECYCLE_HOOKS = (
    "SessionStart",
    "SessionEnd",
    "Stop",
    "PostToolUse",
)
CLAUDE_EDIT_MATCHER_TOKENS = frozenset({"Edit", "Write", "MultiEdit", "NotebookEdit"})
ASYNC_TOOL_MATCHER_TOKENS = CLAUDE_EDIT_MATCHER_TOKENS | frozenset(
    {"Agent", "Skill", "Task", "Bash"}
)
CLAUDE_POST_TOOL_EXTENDED_MATCHERS = frozenset({"Agent", "Skill"})
CLAUDE_STOP_HOOK_EVENTS = frozenset({"Stop", "StopFailure", "SubagentStop"})
MAX_CLAUDE_EDIT_HOOK_TIMEOUT = 10
MAX_CLAUDE_SESSION_START_TIMEOUT = 5
MAX_CLAUDE_COMMAND_HOOK_TIMEOUT = 30

FORBIDDEN_STREAM_GUIDE_PHRASES: tuple[str, ...] = (
    "ask to run them outside it",
    "ask to run it outside the sandbox",
    "don't try it there first",
    "proposing the prefix",
    "proposing the command prefix",
    "at the start of a task, run `entire stream list",
    "before editing files, run `entire stream list",
)
FORBIDDEN_AGENT_GUIDE_PHRASES: tuple[str, ...] = (
    "for that query only",
    "one failure does not retire the tool",
    "run it before deciding the task does not need it",
)
EAGER_ENTIRE_INCLUDE_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])@(?:\./)?\.entire/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*",
    re.IGNORECASE,
)


def _iter_hook_maps(payload: Any) -> list[dict[str, Any]]:
    maps: list[dict[str, Any]] = []
    if not isinstance(payload, dict):
        return maps
    for key in ("hooks", "entire"):
        candidate = payload.get(key)
        if isinstance(candidate, dict):
            maps.append(candidate)
    if not maps:
        maps.append(payload)
    return maps


def find_unscoped_tool_hooks(payload: dict[str, Any], source: str) -> list[str]:
    """Return violation messages for any unscoped preToolUse/postToolUse/preInvocation entries."""
    violations: list[str] = []
    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or event_name.lower() not in TOOL_HOOK_EVENTS:
                continue
            if not isinstance(entries, list):
                violations.append(
                    f"{source}: {event_name!r} must be a list of hook entries, got {type(entries).__name__}"
                )
                continue
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    violations.append(
                        f"{source}: {event_name}[{idx}] must be an object with an explicit matcher"
                    )
                    continue
                matcher = entry.get("matcher")
                if not isinstance(matcher, str) or matcher.strip() in UNSCOPED_MATCHERS:
                    violations.append(
                        f"{source}: {event_name}[{idx}] defines an unscoped tool hook "
                        f"(matcher={matcher!r})"
                    )
    return violations


def _iter_hook_commands(payload: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (location, command_text) pairs for all hook commands in payload."""
    commands: list[tuple[str, str]] = []
    for hook_map in _iter_hook_maps(payload):
        for event_name, entries in hook_map.items():
            if not isinstance(event_name, str) or not isinstance(entries, list):
                continue
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    continue
                for key in HOOK_COMMAND_KEYS:
                    value = entry.get(key)
                    if isinstance(value, str):
                        commands.append((f"{event_name}[{idx}].{key}", value))
                nested = entry.get("hooks")
                if isinstance(nested, list):
                    for nested_idx, nested_entry in enumerate(nested):
                        if not isinstance(nested_entry, dict):
                            continue
                        for key in HOOK_COMMAND_KEYS:
                            value = nested_entry.get(key)
                            if isinstance(value, str):
                                commands.append(
                                    (f"{event_name}[{idx}].hooks[{nested_idx}].{key}", value)
                                )
    return commands


def find_windows_only_hook_commands(payload: dict[str, Any], source: str) -> list[str]:
    """Return violation messages for any hook commands using Windows-only shell tokens."""
    violations: list[str] = []
    for location, command in _iter_hook_commands(payload):
        lowered = command.lower()
        matched_tokens = [token for token in WINDOWS_ONLY_SHELL_TOKENS if token in lowered]
        if matched_tokens:
            tokens_str = ", ".join(matched_tokens)
            violations.append(
                f"{source}: {location} uses Windows-only shell token(s) ({tokens_str}): {command!r}"
            )
    return violations


def parse_ignore_patterns(text: str) -> list[str]:
    """Parse non-empty, non-comment patterns from a .ignore file."""
    patterns: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


@functools.lru_cache(maxsize=None)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a gitignore/ripgrep glob pattern to an anchored regex."""
    parts: list[str] = ["^"]
    idx = 0
    length = len(pattern)
    while idx < length:
        if pattern.startswith("**/", idx):
            parts.append("(?:.*/)?")
            idx += 3
        elif pattern.startswith("**", idx):
            parts.append(".*")
            idx += 2
        elif pattern[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif pattern[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(pattern[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _never_match(_normalized_path: str) -> bool:
    return False


@functools.lru_cache(maxsize=None)
def _compile_single_pattern(pattern: str) -> Callable[[str], bool]:
    pat = pattern.strip().lstrip("/")
    if not pat:
        return _never_match

    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        if "*" not in prefix and "?" not in prefix:
            prefix_slash = prefix + "/"

            def _match_literal_subtree(normalized_path: str) -> bool:
                return normalized_path == prefix or normalized_path.startswith(prefix_slash)

            return _match_literal_subtree
        regex = _glob_to_regex(pat)

        def _match_glob_subtree(normalized_path: str) -> bool:
            return regex.match(normalized_path) is not None

        return _match_glob_subtree

    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        if "/" not in prefix:

            def _match_dir_name(normalized_path: str) -> bool:
                parts = normalized_path.split("/")
                return any(
                    fnmatch.fnmatchcase(part, prefix) for part in parts[:-1]
                ) or fnmatch.fnmatchcase(normalized_path, prefix)

            return _match_dir_name
        if "*" not in prefix and "?" not in prefix:
            prefix_slash = prefix + "/"

            def _match_literal_dir(normalized_path: str) -> bool:
                return normalized_path == prefix or normalized_path.startswith(prefix_slash)

            return _match_literal_dir
        regex = _glob_to_regex(prefix + "/**")

        def _match_glob_dir(normalized_path: str) -> bool:
            return regex.match(normalized_path) is not None

        return _match_glob_dir

    if "/" not in pat:

        def _match_basename(normalized_path: str) -> bool:
            basename = normalized_path.rsplit("/", 1)[-1]
            return fnmatch.fnmatchcase(normalized_path, pat) or fnmatch.fnmatchcase(basename, pat)

        return _match_basename

    regex = _glob_to_regex(pat)

    def _match_path_glob(normalized_path: str) -> bool:
        return regex.match(normalized_path) is not None

    return _match_path_glob


@functools.lru_cache(maxsize=None)
def _parse_ignore_rule(raw_pattern: str) -> tuple[bool, Callable[[str], bool]]:
    negated = raw_pattern.startswith("!")
    pattern = raw_pattern[1:] if negated else raw_pattern
    return negated, _compile_single_pattern(pattern)


def _match_single_pattern(rel_path: str, pattern: str) -> bool:
    normalized_path = rel_path.replace("\\", "/").lstrip("/")
    return _compile_single_pattern(pattern)(normalized_path)


def is_ignored_by_patterns(rel_path: str, patterns: Sequence[str]) -> bool:
    """Evaluate .ignore patterns in order (gitignore/ripgrep last-match-wins semantics)."""
    normalized_path = rel_path.replace("\\", "/").lstrip("/")
    ignored = False
    for raw_pattern in patterns:
        negated, matcher = _parse_ignore_rule(raw_pattern)
        if matcher(normalized_path):
            ignored = not negated
    return ignored


def parse_spannercg_json_excludes(text: str) -> list[str]:
    """Parse and validate ordered exclusion patterns from root spannercg.json."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in spannercg.json: {exc.msg}") from None
    if not isinstance(payload, dict):
        raise ValueError("spannercg.json must contain a top-level JSON object")
    exclude = payload.get("exclude")
    if not isinstance(exclude, list) or not exclude:
        raise ValueError("spannercg.json must define a non-empty 'exclude' array of strings")
    patterns: list[str] = []
    for idx, entry in enumerate(exclude):
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(
                f"spannercg.json 'exclude'[{idx}] must be a non-empty pattern string"
            )
        patterns.append(entry.strip())
    return patterns


def find_missing_spannercg_patterns(
    ignore_patterns: Sequence[str],
    spannercg_patterns: Sequence[str],
) -> list[str]:
    """Return patterns from .ignore that are absent from the SpannerCG exclusion file."""
    spannercg_set = set(spannercg_patterns)
    return [pattern for pattern in ignore_patterns if pattern not in spannercg_set]


def parse_esc_spannercg_ignore_file(esc_text: str) -> str | None:
    """Extract SPANNERCG_IGNORE_FILE from Pulumi ESC YAML without external dependencies."""
    for raw_line in esc_text.splitlines():
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        match = SPANNERCG_IGNORE_FILE_RE.match(raw_line)
        if match:
            value = match.group(1).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1].strip()
            else:
                value = value.split("#", 1)[0].strip()
            return value
    return None


def find_large_unignored_data_files(
    repo_root: Path,
    patterns: Sequence[str],
    *,
    scan_dirs: Sequence[str] = HYGIENE_SCAN_DIRS,
    max_bytes: int = MAX_UNIGNORED_DOCS_BYTES,
    max_data_bytes: int = MAX_UNIGNORED_DATA_PAYLOAD_BYTES,
    pruned_dirs: frozenset[str] = HYGIENE_PRUNED_DIRS,
) -> list[tuple[str, int]]:
    """Return sorted (rel_path, size_bytes) for unignored files exceeding size thresholds.

    Files under scan_dirs with data or binary media extensions
    (DATA_PAYLOAD_EXTENSIONS), excluding active package manifests
    (PACKAGE_MANIFEST_NAMES), are checked against max_data_bytes; all other
    files (including active package manifests) are checked against max_bytes.
    Untracked build/vendor directories in pruned_dirs are skipped during
    traversal.
    """
    offenders: list[tuple[str, int]] = []
    for scan_dir in scan_dirs:
        root_dir = repo_root / scan_dir
        if not root_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in pruned_dirs)
            dir_path = Path(dirpath)
            for filename in sorted(filenames):
                path = dir_path / filename
                if not path.is_file():
                    continue
                rel_path = path.relative_to(repo_root).as_posix()
                if is_ignored_by_patterns(rel_path, patterns):
                    continue
                size = path.stat().st_size
                limit = (
                    max_data_bytes
                    if path.suffix.lower() in DATA_PAYLOAD_EXTENSIONS
                    and filename not in PACKAGE_MANIFEST_NAMES
                    else max_bytes
                )
                if size > limit:
                    offenders.append((rel_path, size))
    return sorted(offenders)


def find_unignored_lockfiles(
    repo_root: Path,
    patterns: Sequence[str],
    *,
    lockfile_names: frozenset[str] = LOCKFILE_NAMES,
    pruned_dirs: frozenset[str] = HYGIENE_PRUNED_DIRS,
) -> list[str]:
    """Return sorted relative POSIX paths for any unignored lockfiles in the repository."""
    offenders: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in pruned_dirs)
        dir_path = Path(dirpath)
        for filename in sorted(filenames):
            if filename not in lockfile_names:
                continue
            path = dir_path / filename
            if not path.is_file():
                continue
            rel_path = path.relative_to(repo_root).as_posix()
            if not is_ignored_by_patterns(rel_path, patterns):
                offenders.append(rel_path)
    return sorted(offenders)


def find_large_unignored_docs(
    repo_root: Path,
    patterns: Sequence[str],
    max_bytes: int = MAX_UNIGNORED_DOCS_BYTES,
) -> list[tuple[str, int]]:
    """Return sorted (rel_path, size_bytes) pairs for docs/ files exceeding max_bytes."""
    return find_large_unignored_data_files(
        repo_root,
        patterns,
        scan_dirs=("docs",),
        max_bytes=max_bytes,
        max_data_bytes=max_bytes,
    )


def find_large_unignored_docs_dirs(
    repo_root: Path,
    patterns: Sequence[str],
    max_dir_bytes: int = MAX_UNIGNORED_DOCS_DIR_BYTES,
) -> list[tuple[str, int]]:
    """Return sorted (dir_rel_path, total_bytes) for docs/ subtrees exceeding max_dir_bytes.

    Aggregates all unignored files under each immediate docs/<subdir> subtree (and
    files directly under docs/) so static asset trees cannot slip past the per-file
    threshold by splitting across many files under MAX_UNIGNORED_DOCS_BYTES.
    """
    docs_dir = repo_root / "docs"
    if not docs_dir.is_dir():
        return []
    dir_totals: dict[str, int] = {}
    for path in sorted(docs_dir.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(repo_root).as_posix()
        if is_ignored_by_patterns(rel_path, patterns):
            continue
        parts = rel_path.split("/")
        bucket = "/".join(parts[:2]) if len(parts) > 2 else "docs"
        dir_totals[bucket] = dir_totals.get(bucket, 0) + path.stat().st_size
    return sorted(
        (dir_path, total)
        for dir_path, total in dir_totals.items()
        if total > max_dir_bytes
    )


def total_unignored_docs_bytes(
    repo_root: Path,
    patterns: Sequence[str],
) -> int:
    """Return total byte size of all unignored files under docs/."""
    docs_dir = repo_root / "docs"
    if not docs_dir.is_dir():
        return 0
    total = 0
    for path in sorted(docs_dir.rglob("*")):
        if not path.is_file():
            continue
        rel_path = path.relative_to(repo_root).as_posix()
        if is_ignored_by_patterns(rel_path, patterns):
            continue
        total += path.stat().st_size
    return total


def _iter_repo_candidate_rel_paths(
    repo_root: Path,
    pruned_dirs: frozenset[str],
) -> list[str]:
    """Return sorted non-hidden relative POSIX paths across the repository.

    Uses `git ls-files -z` when `repo_root` is a Git checkout so untracked
    build/scratch files are excluded; falls back to `os.walk` for synthetic
    non-Git test directories or environments without `git`.
    """
    if (repo_root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "ls-files", "-z"],
                cwd=repo_root,
                check=True,
                capture_output=True,
            )
        except (OSError, subprocess.CalledProcessError):
            pass
        else:
            rel_paths: list[str] = []
            for raw_entry in proc.stdout.split(b"\0"):
                if not raw_entry:
                    continue
                rel_path = raw_entry.decode("utf-8", errors="surrogateescape").replace("\\", "/")
                parts = rel_path.split("/")
                if any(part.startswith(".") for part in parts):
                    continue
                if any(part in pruned_dirs for part in parts[:-1]):
                    continue
                rel_paths.append(rel_path)
            return sorted(rel_paths)

    rel_paths = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(
            d for d in dirnames if d not in pruned_dirs and not d.startswith(".")
        )
        dir_path = Path(dirpath)
        for filename in sorted(filenames):
            if filename.startswith("."):
                continue
            path = dir_path / filename
            if not path.is_file():
                continue
            rel_paths.append(path.relative_to(repo_root).as_posix())
    return sorted(rel_paths)


def collect_unignored_repo_files(
    repo_root: Path,
    patterns: Sequence[str],
    *,
    pruned_dirs: frozenset[str] = HYGIENE_PRUNED_DIRS,
) -> list[tuple[str, int]]:
    """Return sorted (rel_path, size_bytes) for all unignored searchable files across repo_root.

    Covers the entire repository including `crates/` (unlike `HYGIENE_SCAN_DIRS`)
    using pure Python stdlib without requiring `rg` on PATH.
    """
    collected: list[tuple[str, int]] = []
    for rel_path in _iter_repo_candidate_rel_paths(repo_root, pruned_dirs):
        if is_ignored_by_patterns(rel_path, patterns):
            continue
        path = repo_root / rel_path
        if not path.is_file():
            continue
        collected.append((rel_path, path.stat().st_size))
    return collected


def total_unignored_repo_bytes(
    repo_root: Path,
    patterns: Sequence[str],
    *,
    pruned_dirs: frozenset[str] = HYGIENE_PRUNED_DIRS,
) -> int:
    """Return total byte size of all unignored searchable files across the repository."""
    return sum(
        size for _, size in collect_unignored_repo_files(repo_root, patterns, pruned_dirs=pruned_dirs)
    )


def _is_valid_bounded_timeout(value: Any, max_seconds: int) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 < value <= max_seconds
    )


def find_claude_hook_hygiene_violations(payload: dict[str, Any], source: str) -> list[str]:
    """Validate .claude/settings.json tool/stop/prompt hooks are async and command hooks are bounded."""
    violations: list[str] = []
    hooks_map = payload.get("hooks")
    if not isinstance(hooks_map, dict):
        return [f"{source}: top-level 'hooks' must be an object"]

    for event in REQUIRED_CLAUDE_LIFECYCLE_HOOKS:
        entries = hooks_map.get(event)
        if not isinstance(entries, list) or not entries:
            violations.append(f"{source}: missing required lifecycle hook event {event!r}")

    saw_edit_pretool_hook = False
    for event_name, entries in hooks_map.items():
        if not isinstance(event_name, str) or not isinstance(entries, list):
            continue
        is_stop_event = event_name in CLAUDE_STOP_HOOK_EVENTS
        is_prompt_submit_event = event_name == "UserPromptSubmit"
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            matcher_tokens = (
                {tok.strip() for tok in matcher.split("|") if tok.strip()}
                if isinstance(matcher, str)
                else set()
            )
            is_edit_pretool = event_name == "PreToolUse" and bool(
                matcher_tokens & CLAUDE_EDIT_MATCHER_TOKENS
            )
            is_async_tool_hook = event_name in {"PreToolUse", "PostToolUse"} and bool(
                matcher_tokens & ASYNC_TOOL_MATCHER_TOKENS
            )
            is_short_tool_hook = is_async_tool_hook and (
                event_name == "PreToolUse"
                or not (matcher_tokens & CLAUDE_POST_TOOL_EXTENDED_MATCHERS)
            )
            nested = entry.get("hooks")
            hook_items: list[tuple[str, dict[str, Any]]] = []
            if isinstance(nested, list):
                for n_idx, nested_entry in enumerate(nested):
                    if isinstance(nested_entry, dict):
                        hook_items.append((f"{event_name}[{idx}].hooks[{n_idx}]", nested_entry))
            elif entry.get("type") == "command" or any(k in entry for k in HOOK_COMMAND_KEYS):
                hook_items.append((f"{event_name}[{idx}]", entry))

            for loc, hook in hook_items:
                is_command = hook.get("type") == "command" or any(
                    isinstance(hook.get(k), str) for k in HOOK_COMMAND_KEYS
                )
                if not is_command:
                    continue
                timeout = hook.get("timeout")
                if not _is_valid_bounded_timeout(timeout, MAX_CLAUDE_COMMAND_HOOK_TIMEOUT):
                    violations.append(
                        f"{source}: {loc} must set a bounded positive numeric 'timeout' "
                        f"<= {MAX_CLAUDE_COMMAND_HOOK_TIMEOUT}s (got {timeout!r})"
                    )
                if event_name == "SessionStart" and not _is_valid_bounded_timeout(
                    timeout, MAX_CLAUDE_SESSION_START_TIMEOUT
                ):
                    violations.append(
                        f"{source}: {loc} SessionStart timeout must be <= "
                        f"{MAX_CLAUDE_SESSION_START_TIMEOUT}s (got {timeout!r})"
                    )
                if is_edit_pretool:
                    saw_edit_pretool_hook = True
                if is_async_tool_hook and hook.get("async") is not True:
                    violations.append(
                        f"{source}: {loc} {event_name} tool hook must set 'async': true "
                        f"(got {hook.get('async')!r})"
                    )
                if is_short_tool_hook and not _is_valid_bounded_timeout(
                    timeout, MAX_CLAUDE_EDIT_HOOK_TIMEOUT
                ):
                    violations.append(
                        f"{source}: {loc} {event_name} tool hook timeout must be <= "
                        f"{MAX_CLAUDE_EDIT_HOOK_TIMEOUT}s (got {timeout!r})"
                    )
                if is_stop_event and hook.get("async") is not True:
                    violations.append(
                        f"{source}: {loc} {event_name} hook must set 'async': true "
                        f"(got {hook.get('async')!r})"
                    )
                if is_prompt_submit_event and hook.get("async") is not True:
                    violations.append(
                        f"{source}: {loc} {event_name} hook must set 'async': true "
                        f"(got {hook.get('async')!r})"
                    )

    if not saw_edit_pretool_hook:
        violations.append(
            f"{source}: expected a PreToolUse hook matching Edit|Write|MultiEdit|NotebookEdit"
        )
    return violations


def find_entire_guide_hygiene_violations(guide_texts: dict[str, str]) -> list[str]:
    """Validate Entire guides are capability-gated, allow retirement, and avoid eager @.entire/ includes."""
    violations: list[str] = []
    for rel_path, text in guide_texts.items():
        if rel_path in {"AGENTS.md", "CLAUDE.md"}:
            for match in EAGER_ENTIRE_INCLUDE_RE.finditer(text):
                violations.append(
                    f"{rel_path}: contains eager Entire include {match.group(0)!r}; "
                    f"use a plain-text pointer instead of an @-include"
                )
        normalized = " ".join(text.lower().split())
        if rel_path == ".entire/agent-guide.md":
            forbidden = FORBIDDEN_AGENT_GUIDE_PHRASES
        else:
            forbidden = FORBIDDEN_STREAM_GUIDE_PHRASES
        for phrase in forbidden:
            if phrase in normalized:
                violations.append(
                    f"{rel_path}: contains forbidden sandbox-blocking or no-retire phrase {phrase!r}"
                )
        if (
            rel_path == "CLAUDE.md"
            and "@agents.md" in normalized
            and "entire-stream" not in normalized
            and "entire stream" not in normalized
        ):
            continue
        if "path" not in normalized or "retire" not in normalized:
            violations.append(
                f"{rel_path}: must document PATH capability gating and session retirement on failure"
            )
    return violations


def _extract_markdown_section(text: str, heading: str) -> str:
    """Return the body lines under an exact `## ...` Markdown heading."""
    in_section = False
    collected: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            if in_section:
                break
            in_section = stripped == heading
            continue
        if in_section:
            collected.append(line)
    return "\n".join(collected)


def find_zero_download_orientation_violations(agents_text: str) -> list[str]:
    """Validate AGENTS.md retains the zero-download orientation rule under `## Hard rules`."""
    hard_rules = _extract_markdown_section(agents_text, "## Hard rules")
    if not hard_rules.strip():
        return ["AGENTS.md: missing '## Hard rules' section"]

    normalized = " ".join(hard_rules.lower().split())
    violations: list[str] = []
    required_snippets = (
        ("bare `cargo`", "warning against bare `cargo` commands during read-only orientation"),
        ("rust-toolchain.toml", "reference to pinned toolchain in rust-toolchain.toml"),
        ("cargo.toml", "zero-download primary path via Cargo.toml"),
        (
            "docs/agent-context/architecture.md",
            "zero-download primary path via docs/agent-context/architecture.md",
        ),
        (
            "scripts/automation/stitch_snapshot.py workspace-map",
            "offline workspace-map fast path",
        ),
        (
            "rustup_toolchain=stable cargo metadata --no-deps --format-version 1",
            "optional RUSTUP_TOOLCHAIN=stable cargo metadata fallback",
        ),
    )
    for snippet, description in required_snippets:
        if snippet not in normalized:
            violations.append(
                f"AGENTS.md (## Hard rules): missing {description} (expected {snippet!r})"
            )
    return violations
