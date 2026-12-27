#!/usr/bin/env python3
"""Verify that all external GitHub Actions in workflows and composite actions
are pinned to full 40-character commit SHAs, and that composite action
directories using external actions are covered by `.github/dependabot.yml`.

Usage:
    python3 scripts/check-action-pins.py [path ...]

Defaults to scanning `.github/workflows`, `.github/actions`, and `actions`
relative to the repository root. Allows local `./` action paths and `docker://`
references pinned by `@sha256:<64-hex>` digest.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIRS = (
    ROOT / ".github" / "workflows",
    ROOT / ".github" / "actions",
    ROOT / "actions",
)
DOCUMENTED_ACTION_PIN_FILES = (
    "actions/sign/README.md",
    "actions/verify-proof/README.md",
    "examples/ci/sign-release.yml",
    "examples/ci/verify-proofs.yml",
    "docs/onramp/README.md",
)
DOC_SELF_ACTION_RE = re.compile(
    r"Ordinality-Labs/ordinality/actions/[A-Za-z0-9_.-]+@([^\s`\"')]+)(?:\s+#\s*(v[0-9]+\.[0-9]+\.[0-9]+(?:[-.][0-9A-Za-z.+-]+)?))?"
)
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

PINNED_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$"
)
PINNED_DOCKER_RE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
USES_LINE_RE = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*(.+)$")
BLOCK_SCALAR_RE = re.compile(r":\s*[|>][+-]?\d*\s*(?:#.*)?$")


def strip_yaml_comment_and_quotes(raw_value: str) -> str:
    """Extract a scalar YAML value, stripping trailing comments and quotes."""
    value = raw_value.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end].strip()
        return value.strip(quote).strip()
    # Unquoted scalar: `#` starts a comment only when preceded by whitespace.
    for idx, ch in enumerate(value):
        if ch == "#" and (idx == 0 or value[idx - 1].isspace()):
            value = value[:idx]
            break
    return value.strip()


def iter_yaml_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_file():
            if path.suffix in (".yml", ".yaml"):
                files.append(path)
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix in (".yml", ".yaml"):
                    files.append(child)
    return files


def check_file(path: Path) -> tuple[int, list[str]]:
    external_count = 0
    errors: list[str] = []
    block_indent: int | None = None

    try:
        rel = path.resolve().relative_to(ROOT)
    except ValueError:
        rel = path

    lines = path.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        indent = len(line) - len(stripped)

        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None

        if not stripped or stripped.startswith("#"):
            continue

        if BLOCK_SCALAR_RE.search(line):
            block_indent = indent
            continue

        match = USES_LINE_RE.match(line)
        if not match:
            continue

        uses_val = strip_yaml_comment_and_quotes(match.group(1))
        if not uses_val:
            errors.append(f"{rel}:{lineno}: empty uses: directive")
            continue

        if uses_val.startswith("./"):
            continue

        if uses_val.startswith("docker://"):
            if not PINNED_DOCKER_RE.match(uses_val):
                errors.append(
                    f"{rel}:{lineno}: unpinned docker action '{uses_val}' "
                    "(must pin to @sha256:<64-hex>)"
                )
            continue

        external_count += 1
        if not PINNED_ACTION_RE.match(uses_val):
            errors.append(
                f"{rel}:{lineno}: unpinned external action '{uses_val}' "
                "(must pin to a 40-character commit SHA)"
            )

    return external_count, errors


def _parse_flow_sequence(raw: str) -> tuple[list[str], bool]:
    """Parse a YAML flow sequence `[...]` into scalar strings.

    Returns `(items, closed)` where `closed` indicates whether a matching `]`
    was encountered outside quotes.
    """
    start = raw.find("[")
    if start == -1:
        return [], False

    items: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    i = start + 1
    while i < len(raw):
        ch = raw[i]
        if in_quote is not None:
            buf.append(ch)
            if ch == in_quote:
                if in_quote == "'" and i + 1 < len(raw) and raw[i + 1] == "'":
                    buf.append(raw[i + 1])
                    i += 2
                    continue
                if in_quote == '"' and i > 0 and raw[i - 1] == "\\":
                    i += 1
                    continue
                in_quote = None
            i += 1
            continue

        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
        elif ch == "#":
            # Comment runs to end of line in flow context.
            newline = raw.find("\n", i)
            if newline == -1:
                break
            i = newline
        elif ch == ",":
            val = strip_yaml_comment_and_quotes("".join(buf))
            if val:
                items.append(val)
            buf = []
        elif ch == "]":
            val = strip_yaml_comment_and_quotes("".join(buf))
            if val:
                items.append(val)
            return items, True
        else:
            buf.append(ch)
        i += 1

    return items, False


def _parse_dependabot_update_entry(entry_lines: list[tuple[int, str]]) -> list[str]:
    """Extract configured directory entries if an update rule targets github-actions."""
    if not entry_lines:
        return []

    key_indent = min(indent for indent, _ in entry_lines)
    ecosystem: str | None = None
    directories: list[str] = []

    idx = 0
    while idx < len(entry_lines):
        indent, text = entry_lines[idx]
        if indent != key_indent:
            idx += 1
            continue

        key_match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", text)
        if not key_match:
            idx += 1
            continue

        key, rest = key_match.group(1), key_match.group(2).strip()
        if key == "package-ecosystem":
            ecosystem = strip_yaml_comment_and_quotes(rest)
            idx += 1
            continue

        if key == "directory":
            val = strip_yaml_comment_and_quotes(rest)
            if val:
                directories.append(val)
            idx += 1
            continue

        if key == "directories":
            if rest.startswith("["):
                combined = rest
                items, closed = _parse_flow_sequence(combined)
                idx += 1
                while not closed and idx < len(entry_lines):
                    combined += "\n" + entry_lines[idx][1]
                    items, closed = _parse_flow_sequence(combined)
                    idx += 1
                directories.extend(items)
                continue

            # Block sequence under `directories:`.
            idx += 1
            while idx < len(entry_lines):
                sub_indent, sub_text = entry_lines[idx]
                if sub_indent < key_indent:
                    break
                if sub_indent == key_indent and not sub_text.startswith("-"):
                    break
                if sub_text.startswith("-"):
                    item_raw = sub_text[1:].strip()
                    val = strip_yaml_comment_and_quotes(item_raw)
                    if val:
                        directories.append(val)
                idx += 1
            continue

        idx += 1

    if ecosystem == "github-actions":
        return directories
    return []


def parse_dependabot_github_actions_directories(path: Path) -> list[str]:
    """Parse `.github/dependabot.yml` and return all directory/glob entries
    configured under `package-ecosystem: "github-actions"`.
    """
    lines = path.read_text(encoding="utf-8").splitlines()
    entries: list[list[tuple[int, str]]] = []
    in_updates = False
    updates_indent = 0
    item_indent: int | None = None
    current_entry: list[tuple[int, str]] | None = None
    block_indent: int | None = None

    for line in lines:
        stripped = line.lstrip()
        indent = len(line) - len(stripped)

        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None

        if not stripped or stripped.startswith("#"):
            continue

        if not in_updates:
            if re.match(r"^updates\s*:\s*(?:#.*)?$", stripped):
                in_updates = True
                updates_indent = indent
                item_indent = None
            continue

        # Check if we left the `updates:` top-level section.
        if indent <= updates_indent and not (
            (item_indent is None or indent == item_indent)
            and (stripped == "-" or stripped.startswith("- "))
        ):
            if current_entry is not None:
                entries.append(current_entry)
                current_entry = None
            in_updates = False
            continue

        if BLOCK_SCALAR_RE.search(line):
            block_indent = indent
            continue

        is_dash = stripped == "-" or stripped.startswith("- ")
        if is_dash and (item_indent is None or indent == item_indent):
            if item_indent is None:
                item_indent = indent
            if current_entry is not None:
                entries.append(current_entry)
            current_entry = []
            after_dash = stripped[1:]
            after_stripped = after_dash.lstrip()
            if after_stripped and not after_stripped.startswith("#"):
                effective_indent = indent + 1 + (len(after_dash) - len(after_stripped))
                current_entry.append((effective_indent, after_stripped))
            continue

        if current_entry is not None:
            current_entry.append((indent, stripped))

    if current_entry is not None:
        entries.append(current_entry)

    result: list[str] = []
    for entry in entries:
        result.extend(_parse_dependabot_update_entry(entry))
    return result


def _normalize_dependabot_dir(raw: str) -> str:
    """Normalize a Dependabot directory or repo-relative path to POSIX without edge slashes."""
    normalized = raw.strip().replace("\\", "/")
    return normalized.strip("/")


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a path-segment-aware glob pattern (`*`, `**`, `?`) into a regex."""
    regex_parts = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            regex_parts.append("(?:.+/)?")
            i += 3
        elif pattern[i : i + 3] == "/**" and i + 3 == n:
            regex_parts.append("(?:/.*)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            regex_parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            regex_parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            regex_parts.append("[^/]")
            i += 1
        else:
            regex_parts.append(re.escape(pattern[i]))
            i += 1
    regex_parts.append("$")
    return re.compile("".join(regex_parts))


def dependabot_pattern_matches(pattern: str, rel_dir: str) -> bool:
    """Return True if a Dependabot `github-actions` directory pattern covers `rel_dir`."""
    norm_pattern = _normalize_dependabot_dir(pattern)
    norm_dir = _normalize_dependabot_dir(rel_dir)
    if not norm_pattern:
        # `"/"` monitors `.github/workflows` at repo root, not action subdirectories.
        return norm_dir == ""
    return _glob_to_regex(norm_pattern).match(norm_dir) is not None


def _composite_action_dir(path: Path) -> str | None:
    """Return the repo-relative directory for a YAML file under `actions/` or `.github/actions/`."""
    try:
        rel = path.resolve().relative_to(ROOT.resolve())
    except ValueError:
        return None
    parts = rel.parts
    if len(parts) >= 2 and parts[0] == "actions":
        return rel.parent.as_posix()
    if len(parts) >= 3 and parts[0] == ".github" and parts[1] == "actions":
        return rel.parent.as_posix()
    return None


def check_dependabot_coverage(action_dirs: set[str], dependabot_path: Path) -> list[str]:
    """Verify every composite action directory with external uses is covered by Dependabot."""
    if not action_dirs:
        return []

    if not dependabot_path.is_file():
        return [
            f"{rel_dir}: composite action uses external GitHub Actions but "
            f".github/dependabot.yml is missing (add '/{rel_dir}' under "
            "package-ecosystem: github-actions)"
            for rel_dir in sorted(action_dirs)
        ]

    patterns = parse_dependabot_github_actions_directories(dependabot_path)
    errors: list[str] = []
    for rel_dir in sorted(action_dirs):
        if not any(dependabot_pattern_matches(pattern, rel_dir) for pattern in patterns):
            errors.append(
                f"{rel_dir}: composite action uses external GitHub Actions but is not "
                f"covered by package-ecosystem: github-actions in .github/dependabot.yml "
                f"(add '/{rel_dir}' or a matching glob)"
            )
    return errors


def _git_output(repo_root: Path, *args: str) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return 127, ""
    return proc.returncode, proc.stdout.strip()


def check_documented_action_pins(
    repo_root: Path,
    rel_paths: tuple[str, ...] = DOCUMENTED_ACTION_PIN_FILES,
    *,
    require_tags: bool = False,
) -> list[str]:
    """Verify documented Ordinality-Labs/ordinality/actions/* pins use 40-char
    commit SHAs and resolve to an existing git tag when release tags exist
    (or when `require_tags=True`).
    """
    existing_files = [repo_root / rel for rel in rel_paths if (repo_root / rel).is_file()]
    if not existing_files:
        return []

    errors: list[str] = []
    rc_git, _ = _git_output(repo_root, "rev-parse", "--git-dir")
    has_git = rc_git == 0
    release_tags: list[str] = []
    if has_git:
        rc_tags, tags_out = _git_output(repo_root, "tag", "-l", "v*")
        if rc_tags == 0 and tags_out:
            release_tags = [t.strip() for t in tags_out.splitlines() if t.strip()]

    enforce_tag_resolution = require_tags or bool(release_tags)

    for path in existing_files:
        rel = path.relative_to(repo_root).as_posix()
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            for match in DOC_SELF_ACTION_RE.finditer(line):
                ref = match.group(1)
                comment_tag = match.group(2)
                if ref in ("…", "..."):
                    continue
                if not FULL_SHA_RE.match(ref):
                    errors.append(
                        f"{rel}:{lineno}: documented action pin '@{ref}' must be a 40-character lowercase commit SHA"
                    )
                    continue
                if not has_git:
                    if require_tags:
                        errors.append(
                            f"{rel}:{lineno}: cannot verify tag resolution for '@{ref}' without a git repository"
                        )
                    continue

                if enforce_tag_resolution:
                    rc_pts, pts_out = _git_output(repo_root, "tag", "--points-at", ref)
                    pointed_tags = [t.strip() for t in pts_out.splitlines() if t.strip()] if rc_pts == 0 else []
                    if not pointed_tags:
                        errors.append(
                            f"{rel}:{lineno}: documented action SHA '{ref}' does not resolve to any existing git tag"
                        )
                        continue
                    if comment_tag and comment_tag not in pointed_tags:
                        errors.append(
                            f"{rel}:{lineno}: documented action SHA '{ref}' is commented as '# {comment_tag}', "
                            f"but points to tags {pointed_tags}"
                        )
                else:
                    rc_obj, _ = _git_output(repo_root, "cat-file", "-e", f"{ref}^{{commit}}")
                    if rc_obj != 0:
                        errors.append(
                            f"{rel}:{lineno}: documented action SHA '{ref}' does not resolve to a commit in this repository"
                        )

    return errors


def main(argv: list[str]) -> int:
    require_doc_tags = False
    positional: list[str] = []
    for arg in argv:
        if arg == "--require-doc-action-tags":
            require_doc_tags = True
        else:
            positional.append(arg)

    check_dependabot = not positional
    targets = [Path(arg) for arg in positional] if positional else list(DEFAULT_DIRS)
    files = iter_yaml_files(targets)

    total_external = 0
    all_errors: list[str] = []
    action_dirs_with_external_uses: set[str] = set()

    for path in files:
        count, errors = check_file(path)
        total_external += count
        all_errors.extend(errors)
        if check_dependabot and count > 0:
            action_dir = _composite_action_dir(path)
            if action_dir is not None:
                action_dirs_with_external_uses.add(action_dir)

    if check_dependabot:
        dependabot_path = ROOT / ".github" / "dependabot.yml"
        all_errors.extend(
            check_dependabot_coverage(action_dirs_with_external_uses, dependabot_path)
        )
        all_errors.extend(
            check_documented_action_pins(ROOT, require_tags=require_doc_tags)
        )

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"Action pin check passed ({total_external} external uses directives "
        f"checked across {len(files)} YAML files)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
