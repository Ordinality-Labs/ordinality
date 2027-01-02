#!/usr/bin/env python3
"""Sync Python Pyright and JS SCIP tsconfig exclusions from `spannercg.json`.

Derives:
- `[tool.pyright]` `exclude` in `pyproject.toml`
- `exclude` in `.github/scip/js/tsconfig.json`

Usage:
    python3 scripts/automation/sync_scip_ignores.py           # write updates
    python3 scripts/automation/sync_scip_ignores.py --check   # fail on drift
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path

try:
    from scripts.automation.agent_navigation_hygiene_support import (
        is_ignored_by_patterns,
        parse_spannercg_json_excludes,
    )
    from scripts.automation.scip_index_helper import list_tracked_files, normalize_rel_path
except ModuleNotFoundError:
    from agent_navigation_hygiene_support import (
        is_ignored_by_patterns,
        parse_spannercg_json_excludes,
    )
    from scip_index_helper import list_tracked_files, normalize_rel_path

JS_TSCONFIG_REL = Path(".github/scip/js/tsconfig.json")
JS_TSCONFIG_PREFIX = "../../../"

_PY_SCOPE_PREFIXES = ("scripts/", "docs/", "site/", "**/")
_JS_SCOPE_PREFIXES = ("site/", "editors/vscode/media/", "actions/", "**/")

_NON_PY_EXTENSIONS = frozenset(
    {
        ".json", ".md", ".rs", ".ts", ".tsx", ".mjs", ".js", ".cjs", ".sh",
        ".log", ".exit", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico",
        ".pdf", ".woff", ".woff2", ".svg", ".toml", ".yaml", ".yml", ".lock",
        ".css", ".html",
    }
)
_NON_JS_EXTENSIONS = frozenset(
    {
        ".json", ".md", ".rs", ".ts", ".tsx", ".py", ".sh", ".log", ".exit",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico", ".pdf", ".woff",
        ".woff2", ".svg", ".toml", ".yaml", ".yml", ".lock", ".css", ".html",
    }
)
_EXACT_NON_CODE_NAMES = frozenset({"NOTICE", "LICENSE", "Cargo.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"})


def _literal_extension(pattern: str) -> str:
    clean = pattern.rstrip("/")
    if clean.endswith("/**") or clean.endswith("/*"):
        return ""
    last_seg = clean.rsplit("/", 1)[-1]
    if last_seg in _EXACT_NON_CODE_NAMES:
        return "__non_code__"
    if "." not in last_seg:
        return ""
    ext = "." + last_seg.rsplit(".", 1)[-1].lower()
    if any(ch in ext for ch in "*?[]"):
        return ""
    return ext


def _normalize_dir_pattern(pattern: str) -> str:
    clean = pattern.lstrip("/")
    if clean.endswith("/"):
        inner = clean.rstrip("/")
        if "/" in inner:
            return f"{inner}/**"
        return f"**/{inner}/**"
    return clean


def derive_pyright_excludes(spannercg_patterns: Sequence[str]) -> list[str]:
    """Derive ordered, deduplicated `[tool.pyright].exclude` globs from `spannercg.json`."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in spannercg_patterns:
        pat = raw.strip()
        if not pat or pat.startswith("!"):
            continue
        clean = pat.lstrip("/")
        is_unanchored_dir = clean.endswith("/") and "/" not in clean.rstrip("/")
        if not is_unanchored_dir and not clean.startswith(_PY_SCOPE_PREFIXES):
            continue
        ext = _literal_extension(clean)
        if ext == "__non_code__" or ext in _NON_PY_EXTENSIONS:
            continue
        normalized = _normalize_dir_pattern(clean)
        if normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def derive_js_tsconfig_excludes(spannercg_patterns: Sequence[str]) -> list[str]:
    """Derive ordered, deduplicated `.github/scip/js/tsconfig.json` `exclude` entries."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in spannercg_patterns:
        pat = raw.strip()
        if not pat or pat.startswith("!"):
            continue
        clean = pat.lstrip("/")
        if not clean.startswith(_JS_SCOPE_PREFIXES):
            continue
        ext = _literal_extension(clean)
        if ext == "__non_code__" or ext in _NON_JS_EXTENSIONS:
            continue
        if clean.startswith("**/") and ext not in {".js", ".mjs"}:
            continue
        normalized = _normalize_dir_pattern(clean)
        prefixed = f"{JS_TSCONFIG_PREFIX}{normalized}"
        if prefixed not in seen:
            seen.add(prefixed)
            out.append(prefixed)
    return out


def render_pyproject_with_pyright_excludes(pyproject_text: str, excludes: Sequence[str]) -> str:
    """Update `[tool.pyright]` `exclude = [...]` in `pyproject.toml` idempotently."""
    lines = pyproject_text.splitlines()
    sec_start = next((i for i, line in enumerate(lines) if line.strip() == "[tool.pyright]"), None)
    if sec_start is None:
        raise ValueError("missing [tool.pyright] section in pyproject.toml")
    sec_end = len(lines)
    for i in range(sec_start + 1, len(lines)):
        if lines[i].strip().startswith("[") and lines[i].strip().endswith("]"):
            sec_end = i
            break

    section_lines = lines[sec_start + 1 : sec_end]
    filtered: list[str] = []
    idx = 0
    while idx < len(section_lines):
        stripped = section_lines[idx].strip()
        if re.match(r"^exclude\s*=", stripped):
            if "[" in stripped and "]" not in stripped:
                idx += 1
                while idx < len(section_lines) and "]" not in section_lines[idx]:
                    idx += 1
            idx += 1
            continue
        filtered.append(section_lines[idx])
        idx += 1

    exclude_block = ["exclude = [", *(f'    "{entry}",' for entry in excludes), "]"]

    insert_at = 0
    for i, line in enumerate(filtered):
        if re.match(r"^include\s*=", line.strip()):
            insert_at = i + 1
            break
    new_section = [*filtered[:insert_at], *exclude_block, *filtered[insert_at:]]
    new_lines = [*lines[: sec_start + 1], *new_section, *lines[sec_end:]]
    return "\n".join(new_lines) + "\n"


def render_js_tsconfig_with_excludes(tsconfig_text: str, excludes: Sequence[str]) -> str:
    """Update `exclude` in `.github/scip/js/tsconfig.json` preserving other fields."""
    payload = json.loads(tsconfig_text)
    if not isinstance(payload, dict):
        raise ValueError("tsconfig.json must be a JSON object")
    payload["exclude"] = list(excludes)
    return json.dumps(payload, indent=2) + "\n"


def _strip_js_prefix(pattern: str) -> str:
    return pattern[len(JS_TSCONFIG_PREFIX) :] if pattern.startswith(JS_TSCONFIG_PREFIX) else pattern


def find_scip_ignore_parity_violations(
    repo_root: Path,
    *,
    tracked_files: set[str] | None = None,
) -> list[str]:
    """Return parity violations between `spannercg.json` and Python/JS SCIP configs."""
    violations: list[str] = []
    spannercg_pats = parse_spannercg_json_excludes(
        (repo_root / "spannercg.json").read_text(encoding="utf-8")
    )
    tracked = tracked_files if tracked_files is not None else list_tracked_files(repo_root)

    pyproject_data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    pyright_cfg = pyproject_data.get("tool", {}).get("pyright", {})
    pyright_excludes = list(pyright_cfg.get("exclude") or [])
    if not pyright_excludes:
        violations.append("pyproject.toml [tool.pyright] defines no exclude patterns")

    py_in_scope = sorted(
        f
        for f in tracked
        if f.endswith(".py")
        and (f.startswith(("scripts/", "docs/")) or f == "site/deploy_alert_issue.py")
    )
    py_leaked = [
        f
        for f in py_in_scope
        if is_ignored_by_patterns(f, spannercg_pats)
        and not is_ignored_by_patterns(f, pyright_excludes)
    ]
    py_over_excluded = [
        f
        for f in py_in_scope
        if not is_ignored_by_patterns(f, spannercg_pats)
        and is_ignored_by_patterns(f, pyright_excludes)
    ]
    if py_leaked:
        violations.append(
            f"pyproject.toml [tool.pyright].exclude misses {len(py_leaked)} Python file(s) "
            f"excluded by spannercg.json (sample: {', '.join(py_leaked[:5])})"
        )
    if py_over_excluded:
        violations.append(
            f"pyproject.toml [tool.pyright].exclude over-excludes {len(py_over_excluded)} active "
            f"Python file(s) not ignored by spannercg.json (sample: {', '.join(py_over_excluded[:5])})"
        )

    js_tsconfig = json.loads((repo_root / JS_TSCONFIG_REL).read_text(encoding="utf-8"))
    js_include_pats = [_strip_js_prefix(p) for p in js_tsconfig.get("include") or []]
    js_exclude_pats = [_strip_js_prefix(p) for p in js_tsconfig.get("exclude") or []]
    js_in_scope = sorted(
        normalize_rel_path(f)
        for f in tracked
        if Path(f).suffix in {".js", ".mjs"} and is_ignored_by_patterns(f, js_include_pats)
    )
    js_leaked = [
        f
        for f in js_in_scope
        if is_ignored_by_patterns(f, spannercg_pats)
        and not is_ignored_by_patterns(f, js_exclude_pats)
    ]
    js_over_excluded = [
        f
        for f in js_in_scope
        if not is_ignored_by_patterns(f, spannercg_pats)
        and is_ignored_by_patterns(f, js_exclude_pats)
    ]
    if js_leaked:
        violations.append(
            f"{JS_TSCONFIG_REL.as_posix()} exclude misses {len(js_leaked)} JS file(s) "
            f"excluded by spannercg.json: {', '.join(js_leaked)}"
        )
    if js_over_excluded:
        violations.append(
            f"{JS_TSCONFIG_REL.as_posix()} exclude over-excludes {len(js_over_excluded)} active "
            f"JS file(s) not ignored by spannercg.json: {', '.join(js_over_excluded)}"
        )
    return violations


def sync_scip_ignores(repo_root: Path, *, check: bool = False) -> tuple[bool, list[str]]:
    """Sync or check `pyproject.toml` and `.github/scip/js/tsconfig.json` against `spannercg.json`."""
    spannercg_pats = parse_spannercg_json_excludes(
        (repo_root / "spannercg.json").read_text(encoding="utf-8")
    )
    py_excludes = derive_pyright_excludes(spannercg_pats)
    js_excludes = derive_js_tsconfig_excludes(spannercg_pats)

    pyproject_path = repo_root / "pyproject.toml"
    js_tsconfig_path = repo_root / JS_TSCONFIG_REL

    orig_pyproject = pyproject_path.read_text(encoding="utf-8")
    orig_js_tsconfig = js_tsconfig_path.read_text(encoding="utf-8")
    new_pyproject = render_pyproject_with_pyright_excludes(orig_pyproject, py_excludes)
    new_js_tsconfig = render_js_tsconfig_with_excludes(orig_js_tsconfig, js_excludes)

    changed: list[str] = []
    if new_pyproject != orig_pyproject:
        changed.append("pyproject.toml")
        if not check:
            pyproject_path.write_text(new_pyproject, encoding="utf-8")
    if new_js_tsconfig != orig_js_tsconfig:
        changed.append(JS_TSCONFIG_REL.as_posix())
        if not check:
            js_tsconfig_path.write_text(new_js_tsconfig, encoding="utf-8")

    return (len(changed) == 0 if check else True), changed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync Python Pyright and JS SCIP tsconfig exclusions from spannercg.json."
    )
    parser.add_argument("--repo", type=Path, default=Path("."), help="Repository root path.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify configs are in sync without modifying files; exit non-zero on drift.",
    )
    args = parser.parse_args(argv)

    ok, changed = sync_scip_ignores(args.repo, check=args.check)
    if args.check:
        violations = find_scip_ignore_parity_violations(args.repo)
        if not ok or violations:
            if changed:
                print(
                    "SCIP ignore config drift detected in: " + ", ".join(changed),
                    file=sys.stderr,
                )
            for msg in violations:
                print(f"SCIP ignore parity violation: {msg}", file=sys.stderr)
            return 1
        print("SCIP ignore configs are in sync with spannercg.json.")
        return 0

    if changed:
        print("Updated SCIP ignore configs: " + ", ".join(changed))
    else:
        print("SCIP ignore configs already up to date.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
