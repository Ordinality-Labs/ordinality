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

import argparse
from dataclasses import dataclass
import re
import subprocess
import sys
from pathlib import Path

try:
    from scripts.audit_root import add_root_arguments, resolve_audit_root
except ModuleNotFoundError:
    from audit_root import add_root_arguments, resolve_audit_root  # type: ignore[import-not-found,no-redef]

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIRS = (
    ROOT / ".github" / "workflows",
    ROOT / ".github" / "actions",
    ROOT / "actions",
)

PINNED_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$"
)
PINNED_DOCKER_RE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
USES_LINE_RE = re.compile(r"^\s*(?:-\s+)?uses\s*:\s*(.+)$")
BLOCK_SCALAR_RE = re.compile(r":\s*[|>][+-]?\d*\s*(?:#.*)?$")
ORDINALITY_ACTION_RE = re.compile(
    r"^Ordinality-Labs/ordinality/actions/([A-Za-z0-9_.-]+)@(.+)$"
)
INLINE_ORDINALITY_USES_RE = re.compile(
    r"uses:\s*Ordinality-Labs/ordinality/actions/([A-Za-z0-9_.-]+)@([^\s`'\"#]+)"
)
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:(?:\s*(.*))?$")
FENCE_START_RE = re.compile(r"^\s*```([A-Za-z0-9_-]*)\s*$")
FENCE_END_RE = re.compile(r"^\s*```\s*$")


@dataclass(frozen=True)
class DocumentedActionPin:
    path: Path
    lineno: int
    action_name: str
    ref: str
    with_inputs: tuple[tuple[int, str], ...]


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


def check_file(path: Path, root: Path | None = None) -> tuple[int, list[str]]:
    external_count = 0
    errors: list[str] = []
    block_indent: int | None = None
    base_root = ROOT if root is None else root

    try:
        rel = path.resolve().relative_to(base_root.resolve())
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


def _composite_action_dir(path: Path, root: Path | None = None) -> str | None:
    """Return the repo-relative directory for a YAML file under `actions/` or `.github/actions/`."""
    base_root = ROOT if root is None else root
    try:
        rel = path.resolve().relative_to(base_root.resolve())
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


def iter_documented_pin_files(root: Path) -> list[Path]:
    """Return documented starter workflows and action/onramp READMEs under `root`."""
    files: list[Path] = []
    examples_ci = root / "examples" / "ci"
    if examples_ci.is_dir():
        files.extend(p for p in sorted(examples_ci.iterdir()) if p.is_file() and p.suffix in (".yml", ".yaml"))
    actions_dir = root / "actions"
    if actions_dir.is_dir():
        files.extend(p for p in sorted(actions_dir.glob("*/README.md")) if p.is_file())
    onramp_readme = root / "docs" / "onramp" / "README.md"
    if onramp_readme.is_file():
        files.append(onramp_readme)
    return files


def _rel_display(path: Path, root: Path) -> Path:
    try:
        return path.resolve().relative_to(root.resolve())
    except ValueError:
        return path


def extract_yaml_step_action_pins(
    lines: list[str], path: Path, root: Path, base_lineno: int = 1
) -> tuple[list[DocumentedActionPin], list[str]]:
    """Parse YAML workflow lines for external SHA pins and Ordinality action `with:` keys."""
    pins: list[DocumentedActionPin] = []
    errors: list[str] = []
    rel = _rel_display(path, root)
    block_indent: int | None = None
    step_dash_indent: int | None = None
    step_key_indent: int | None = None
    step_uses: tuple[int, str, str] | None = None
    step_with_inputs: list[tuple[int, str]] = []
    with_parent_indent: int | None = None
    with_key_indent: int | None = None

    def flush_step() -> None:
        nonlocal step_uses, step_with_inputs, with_parent_indent, with_key_indent
        if step_uses is not None:
            pins.append(DocumentedActionPin(path, step_uses[0], step_uses[1], step_uses[2], tuple(step_with_inputs)))
        step_uses, step_with_inputs, with_parent_indent, with_key_indent = None, [], None, None

    for offset, line in enumerate(lines):
        lineno = base_lineno + offset
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None
        if not stripped or stripped.startswith("#"):
            continue

        is_dash = stripped == "-" or stripped.startswith("- ")
        if step_dash_indent is not None and (indent < step_dash_indent or (indent == step_dash_indent and not is_dash)):
            flush_step()
            step_dash_indent = step_key_indent = None

        if is_dash and (step_dash_indent is None or indent <= step_dash_indent):
            flush_step()
            step_dash_indent = indent
            after_dash = stripped[1:]
            after_stripped = after_dash.lstrip()
            if not after_stripped or after_stripped.startswith("#"):
                step_key_indent = None
                continue
            eff_indent = indent + 1 + (len(after_dash) - len(after_stripped))
            step_key_indent, key_text = eff_indent, after_stripped
        else:
            eff_indent, key_text = indent, stripped
            if step_dash_indent is not None and step_key_indent is None and eff_indent > step_dash_indent:
                step_key_indent = eff_indent

        if with_parent_indent is not None:
            if eff_indent <= with_parent_indent:
                with_parent_indent = with_key_indent = None
            else:
                if with_key_indent is None:
                    with_key_indent = eff_indent
                if eff_indent == with_key_indent:
                    km = YAML_KEY_RE.match(key_text)
                    if km:
                        step_with_inputs.append((lineno, km.group(1)))
                if BLOCK_SCALAR_RE.search(line):
                    block_indent = eff_indent
                continue

        if BLOCK_SCALAR_RE.search(line):
            block_indent = eff_indent
            continue

        uses_match = USES_LINE_RE.match(line)
        if uses_match:
            uses_val = strip_yaml_comment_and_quotes(uses_match.group(1))
            if not uses_val:
                errors.append(f"{rel}:{lineno}: empty uses: directive")
            elif uses_val.startswith("./"):
                continue
            elif uses_val.startswith("docker://"):
                if not PINNED_DOCKER_RE.match(uses_val):
                    errors.append(f"{rel}:{lineno}: unpinned docker action '{uses_val}' (must pin to @sha256:<64-hex>)")
            else:
                if not PINNED_ACTION_RE.match(uses_val):
                    errors.append(
                        f"{rel}:{lineno}: unpinned external action '{uses_val}' (must pin to a 40-character commit SHA)"
                    )
                ord_match = ORDINALITY_ACTION_RE.match(uses_val)
                if ord_match:
                    step_uses = (lineno, ord_match.group(1), ord_match.group(2))
            continue

        if step_dash_indent is not None and step_key_indent is not None and eff_indent == step_key_indent:
            if re.match(r"^with\s*:\s*(?:#.*)?$", key_text):
                with_parent_indent, with_key_indent = eff_indent, None

    flush_step()
    return pins, errors


def extract_markdown_action_pins(path: Path, root: Path) -> tuple[list[DocumentedActionPin], list[str]]:
    """Extract Ordinality action pins from Markdown prose and fenced YAML blocks."""
    pins: list[DocumentedActionPin] = []
    errors: list[str] = []
    rel = _rel_display(path, root)
    in_fence, fence_lang, fence_start = False, "", 0
    fence_lines: list[str] = []

    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not in_fence:
            start_match = FENCE_START_RE.match(line)
            if start_match:
                in_fence, fence_lang, fence_start, fence_lines = True, start_match.group(1).lower(), lineno + 1, []
                continue
            for match in INLINE_ORDINALITY_USES_RE.finditer(line):
                action_name, ref = match.group(1), match.group(2)
                if ref in ("\u2026", "..."):
                    continue
                if not SHA40_RE.match(ref):
                    errors.append(
                        f"{rel}:{lineno}: unpinned external action 'Ordinality-Labs/ordinality/actions/{action_name}@{ref}' "
                        "(must pin to a 40-character commit SHA)"
                    )
                pins.append(DocumentedActionPin(path, lineno, action_name, ref, ()))
        elif FENCE_END_RE.match(line):
            if fence_lang in ("yaml", "yml"):
                block_pins, block_errors = extract_yaml_step_action_pins(fence_lines, path, root, base_lineno=fence_start)
                pins.extend(block_pins)
                errors.extend(block_errors)
            in_fence, fence_lang, fence_lines = False, "", []
        else:
            fence_lines.append(line)
    return pins, errors


def parse_action_manifest_inputs(yaml_text: str) -> set[str]:
    """Parse top-level `inputs:` keys from a composite `action.yml` without PyYAML."""
    declared: set[str] = set()
    in_inputs = False
    input_indent: int | None = None
    block_indent: int | None = None

    for line in yaml_text.splitlines():
        stripped = line.lstrip()
        indent = len(line) - len(stripped)
        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None
        if not stripped or stripped.startswith("#"):
            continue
        if not in_inputs:
            if indent == 0 and re.match(r"^inputs\s*:\s*(?:#.*)?$", stripped):
                in_inputs, input_indent = True, None
            elif BLOCK_SCALAR_RE.search(line):
                block_indent = indent
            continue
        if indent == 0:
            break
        if input_indent is None:
            input_indent = indent
        if indent == input_indent:
            km = YAML_KEY_RE.match(stripped)
            if km:
                declared.add(km.group(1))
        if BLOCK_SCALAR_RE.search(line):
            block_indent = indent
    return declared


def _git_is_shallow(repo_root: Path) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--is-shallow-repository"],
        capture_output=True, text=True, check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip().lower() == "true"


def validate_documented_action_pins(
    repo_root: Path, files: list[Path] | None = None
) -> tuple[int, list[str]]:
    """Verify documented Ordinality action pins resolve their action manifest and inputs in git."""
    target_files = iter_documented_pin_files(repo_root) if files is None else files
    if not target_files:
        return 0, []

    pins: list[DocumentedActionPin] = []
    errors: list[str] = []
    for path in target_files:
        if path.suffix in (".yml", ".yaml"):
            file_pins, file_errors = extract_yaml_step_action_pins(path.read_text(encoding="utf-8").splitlines(), path, repo_root)
        else:
            file_pins, file_errors = extract_markdown_action_pins(path, repo_root)
        pins.extend(file_pins)
        errors.extend(file_errors)

    commit_present_cache: dict[str, str | None] = {}
    action_inputs_cache: dict[tuple[str, str], set[str] | None] = {}
    shallow_checked: bool | None = None

    for pin in pins:
        if not SHA40_RE.match(pin.ref):
            continue
        rel, sha = _rel_display(pin.path, repo_root), pin.ref
        if sha not in commit_present_cache:
            cat_proc = subprocess.run(
                ["git", "-C", str(repo_root), "cat-file", "-t", sha], capture_output=True, text=True, check=False
            )
            if cat_proc.returncode != 0 or cat_proc.stdout.strip() != "commit":
                if shallow_checked is None:
                    shallow_checked = _git_is_shallow(repo_root)
                commit_present_cache[sha] = (
                    f"pinned commit '{sha}' is missing from this shallow git checkout; fetch full history "
                    "(e.g., `fetch-depth: 0` or `git fetch --unshallow`) to validate documented action pins"
                    if shallow_checked
                    else f"pinned commit '{sha}' was not found in local git history "
                    "(if running in a shallow checkout, fetch full history with `fetch-depth: 0`)"
                )
            else:
                commit_present_cache[sha] = None

        if commit_present_cache[sha] is not None:
            errors.append(f"{rel}:{pin.lineno}: {commit_present_cache[sha]}")
            continue

        cache_key = (sha, pin.action_name)
        if cache_key not in action_inputs_cache:
            manifest_text: str | None = None
            for manifest_name in ("action.yml", "action.yaml"):
                show_proc = subprocess.run(
                    ["git", "-C", str(repo_root), "show", f"{sha}:actions/{pin.action_name}/{manifest_name}"],
                    capture_output=True, text=True, check=False,
                )
                if show_proc.returncode == 0:
                    manifest_text = show_proc.stdout
                    break
            action_inputs_cache[cache_key] = (
                parse_action_manifest_inputs(manifest_text) if manifest_text is not None else None
            )

        declared_inputs = action_inputs_cache[cache_key]
        if declared_inputs is None:
            errors.append(f"{rel}:{pin.lineno}: pinned commit '{sha}' does not contain 'actions/{pin.action_name}/action.yml'")
            continue
        for input_lineno, input_key in pin.with_inputs:
            if input_key not in declared_inputs:
                errors.append(
                    f"{rel}:{input_lineno}: input '{input_key}' is not declared in 'actions/{pin.action_name}/action.yml' at pinned commit '{sha}'"
                )

    return len(pins), errors


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify GitHub Action SHA pins, Dependabot coverage, and documented action pins."
    )
    add_root_arguments(parser, default=None)
    parser.add_argument(
        "paths",
        nargs="*",
        help="Optional YAML files or directories to scan (defaults to .github/workflows, .github/actions, and actions).",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    parsed = _parse_args(argv)
    if parsed.root is not None:
        try:
            repo_root = resolve_audit_root(parsed.root, ROOT)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        default_dirs = [
            repo_root / ".github" / "workflows",
            repo_root / ".github" / "actions",
            repo_root / "actions",
        ]
    else:
        repo_root = ROOT
        default_dirs = list(DEFAULT_DIRS)

    check_dependabot = not parsed.paths
    if parsed.paths:
        targets = [
            (repo_root / Path(arg)) if (parsed.root is not None and not Path(arg).is_absolute()) else Path(arg)
            for arg in parsed.paths
        ]
    else:
        targets = default_dirs
    files = iter_yaml_files(targets)

    total_external = 0
    all_errors: list[str] = []
    action_dirs_with_external_uses: set[str] = set()

    for path in files:
        count, errors = check_file(path, root=repo_root)
        total_external += count
        all_errors.extend(errors)
        if check_dependabot and count > 0:
            action_dir = _composite_action_dir(path, root=repo_root)
            if action_dir is not None:
                action_dirs_with_external_uses.add(action_dir)

    doc_pin_count = 0
    if check_dependabot:
        dependabot_path = repo_root / ".github" / "dependabot.yml"
        all_errors.extend(
            check_dependabot_coverage(action_dirs_with_external_uses, dependabot_path)
        )
        doc_pin_count, doc_pin_errors = validate_documented_action_pins(repo_root)
        all_errors.extend(doc_pin_errors)

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    doc_summary = f" and {doc_pin_count} documented Ordinality action pins" if doc_pin_count else ""
    print(
        f"Action pin check passed ({total_external} external uses directives "
        f"checked across {len(files)} YAML files{doc_summary})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
