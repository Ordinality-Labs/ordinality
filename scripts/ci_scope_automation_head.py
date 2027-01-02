#!/usr/bin/env python3
"""Safe read-only PR head inspection for newly added scripts/automation/ files.

Used by `scripts/ci_scope_helper.py` on pull requests when `check (scope)` runs
on a `pull_request.base.sha` checkout. Never imports or executes code from
`HEAD_SHA`: verifies new files via `git ls-tree` and extracts literal
`EXACT_PATH_MODULES` entries for newly added helpers from
`HEAD_SHA:scripts/automation/path_maps.py` using `git show` + `ast.parse` +
`ast.literal_eval`.
"""

from __future__ import annotations

import ast
import re
import subprocess
from collections.abc import Iterable, Sequence
from pathlib import Path

from scripts.automation import run_tests as _run_tests_mod

MAX_PATH_MAPS_BYTES = 512 * 1024  # 512 KiB hard cap on HEAD path_maps.py blob.
PATH_MAPS_REL_PATH = "scripts/automation/path_maps.py"
RUN_TESTS_REL_PATH = "scripts/automation/run_tests.py"
NEW_TEST_MODULE_RE = re.compile(r"^test_[A-Za-z0-9_]+$")

_REGULAR_FILE_MODES = frozenset({"100644", "100755"})
_FORBIDDEN_EXPR_NODES = (
    ast.Call,
    ast.Lambda,
    ast.JoinedStr,
    ast.FormattedValue,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.Await,
    ast.Yield,
    ast.YieldFrom,
    ast.NamedExpr,
    ast.IfExp,
)


def _is_valid_oid(value: str) -> bool:
    return len(value) in (40, 64) and all(c in "0123456789abcdefABCDEF" for c in value)


def _ls_tree_entries(
    repo_root: Path,
    commit: str,
    paths: Sequence[str],
    *,
    regular_blobs_only: bool,
) -> set[str] | None:
    """Return paths present in `commit`'s tree, or None on git failure."""
    if not paths:
        return set()
    try:
        proc = subprocess.run(
            ["git", "ls-tree", "--full-tree", "-z", commit, "--", *paths],
            cwd=repo_root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    found: set[str] = set()
    for record in proc.stdout.split(b"\x00"):
        if not record:
            continue
        header, sep, raw_path = record.partition(b"\t")
        if not sep:
            return None
        parts = header.split(b" ")
        if len(parts) != 3:
            return None
        mode = parts[0].decode("ascii", errors="replace")
        obj_type = parts[1].decode("ascii", errors="replace")
        if regular_blobs_only and (mode not in _REGULAR_FILE_MODES or obj_type != "blob"):
            continue
        try:
            path_str = raw_path.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
        found.add(_run_tests_mod.normalize_repo_path(path_str))
    return found


def _resolve_head_oid(repo_root: Path) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD^{commit}"],
            cwd=repo_root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    oid = proc.stdout.strip()
    return oid if _is_valid_oid(oid) else None


def _read_head_path_maps(
    repo_root: Path,
    head_sha: str,
    *,
    max_bytes: int = MAX_PATH_MAPS_BYTES,
) -> str | None:
    """Read `HEAD_SHA:scripts/automation/path_maps.py` via `git show` with a byte cap."""
    try:
        proc = subprocess.Popen(
            ["git", "show", f"{head_sha}:{PATH_MAPS_REL_PATH}"],
            cwd=repo_root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        return None
    assert proc.stdout is not None
    try:
        raw = proc.stdout.read(max_bytes + 1)
        if len(raw) > max_bytes:
            proc.kill()
            proc.wait()
            return None
        rc = proc.wait()
    finally:
        proc.stdout.close()
    if rc != 0 or b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def _validate_path_maps_ast(tree: ast.Module) -> ast.Dict | None:
    """Validate that `path_maps.py` is static data only and return `EXACT_PATH_MODULES`."""
    exact_dict: ast.Dict | None = None
    exact_assignments = 0

    for stmt in tree.body:
        if isinstance(stmt, ast.Expr):
            if not (isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)):
                return None
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.level != 0 or stmt.module != "__future__":
                return None
        elif isinstance(stmt, ast.Assign):
            if not stmt.targets or not all(isinstance(t, ast.Name) for t in stmt.targets):
                return None
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id == "EXACT_PATH_MODULES":
                    exact_assignments += 1
                    if isinstance(stmt.value, ast.Dict):
                        exact_dict = stmt.value
                    else:
                        return None
        elif isinstance(stmt, ast.AnnAssign):
            if not isinstance(stmt.target, ast.Name) or stmt.value is None:
                return None
            if stmt.target.id == "EXACT_PATH_MODULES":
                exact_assignments += 1
                if isinstance(stmt.value, ast.Dict):
                    exact_dict = stmt.value
                else:
                    return None
        else:
            return None

    if exact_assignments != 1 or exact_dict is None:
        return None

    for node in ast.walk(tree):
        if isinstance(node, _FORBIDDEN_EXPR_NODES):
            return None

    return exact_dict


def extract_new_exact_path_modules(
    source: str,
    new_paths: Iterable[str],
    *,
    max_bytes: int = MAX_PATH_MAPS_BYTES,
) -> dict[str, tuple[str, ...]] | None:
    """Statically parse `EXACT_PATH_MODULES` entries for `new_paths` only.

    Returns a mapping for every path in `new_paths`, or `None` if the source is
    oversized, malformed, contains dynamic expressions, has duplicate keys, or
    is missing a literal tuple mapping for any path in `new_paths`.
    """
    target_paths = {_run_tests_mod.normalize_repo_path(p) for p in new_paths if p}
    if not target_paths:
        return {}
    if "\x00" in source or len(source.encode("utf-8")) > max_bytes:
        return None
    try:
        tree = ast.parse(source, filename=PATH_MAPS_REL_PATH, mode="exec")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    exact_dict = _validate_path_maps_ast(tree)
    if exact_dict is None:
        return None

    extracted: dict[str, tuple[str, ...]] = {}
    for key_node, value_node in zip(exact_dict.keys, exact_dict.values):
        if key_node is None:
            return None
        try:
            key = ast.literal_eval(key_node)
        except (ValueError, TypeError):
            return None
        if not isinstance(key, str):
            return None
        norm_key = _run_tests_mod.normalize_repo_path(key)
        if norm_key not in target_paths:
            continue
        if norm_key in extracted:
            return None
        try:
            value = ast.literal_eval(value_node)
        except (ValueError, TypeError):
            return None
        if (
            not isinstance(value, tuple)
            or not value
            or not all(isinstance(mod, str) and NEW_TEST_MODULE_RE.fullmatch(mod) for mod in value)
        ):
            return None
        extracted[norm_key] = value

    if not target_paths.issubset(extracted):
        return None
    return extracted


def inspect_head_automation_additions(
    repo_root: Path,
    head_sha: str,
    paths: Sequence[str],
    discovered_modules: Sequence[str],
    *,
    base_sha: str = "",
) -> tuple[frozenset[str], dict[str, tuple[str, ...]]]:
    """Inspect `HEAD_SHA` for verified new automation test files and new helper mappings."""
    if not _is_valid_oid(head_sha) or not repo_root.is_dir():
        return frozenset(), {}

    normalized = [p for raw in paths if (p := _run_tests_mod.normalize_repo_path(raw))]
    if not normalized:
        return frozenset(), {}

    normalized_set = set(normalized)
    path_maps_modified = PATH_MAPS_REL_PATH in normalized_set
    discovered_set = set(discovered_modules)
    base_exact = _run_tests_mod.EXACT_PATH_MODULES

    candidate_new_tests: dict[str, str] = {}
    candidate_new_helpers: list[str] = []

    for path in normalized_set:
        if not path.startswith("scripts/automation/") or path in base_exact:
            continue
        rel = path[len("scripts/automation/") :]
        if rel.endswith(".md") or path in (RUN_TESTS_REL_PATH, PATH_MAPS_REL_PATH):
            continue
        if "/" not in rel and rel.startswith("test_") and rel.endswith(".py"):
            stem = rel[:-3]
            if stem not in discovered_set and NEW_TEST_MODULE_RE.fullmatch(stem):
                candidate_new_tests[path] = stem
        elif path_maps_modified:
            candidate_new_helpers.append(path)

    if not candidate_new_tests and not candidate_new_helpers:
        return frozenset(), {}

    paths_to_check = sorted(set(candidate_new_tests) | set(candidate_new_helpers))
    head_check_paths = (
        sorted(set(paths_to_check) | {PATH_MAPS_REL_PATH})
        if candidate_new_helpers
        else paths_to_check
    )
    head_blobs = _ls_tree_entries(repo_root, head_sha, head_check_paths, regular_blobs_only=True)
    if head_blobs is None:
        return frozenset(), {}

    base_entries: set[str] | None
    if _is_valid_oid(base_sha):
        base_entries = _ls_tree_entries(repo_root, base_sha, paths_to_check, regular_blobs_only=False)
    else:
        head_oid = _resolve_head_oid(repo_root)
        if head_oid is not None and head_oid.lower() != head_sha.lower():
            base_entries = _ls_tree_entries(repo_root, "HEAD", paths_to_check, regular_blobs_only=False)
        else:
            automation_dir = _run_tests_mod.AUTOMATION_DIR
            base_entries = {
                p for p in paths_to_check if (automation_dir / p[len("scripts/automation/") :]).exists()
            }
    if base_entries is None:
        return frozenset(), {}

    verified_new_tests = frozenset(
        stem
        for path, stem in candidate_new_tests.items()
        if path in head_blobs and path not in base_entries
    )
    verified_new_helpers = {
        path for path in candidate_new_helpers if path in head_blobs and path not in base_entries
    }

    new_exact_path_modules: dict[str, tuple[str, ...]] = {}
    if path_maps_modified and verified_new_helpers:
        if PATH_MAPS_REL_PATH in head_blobs:
            source = _read_head_path_maps(repo_root, head_sha)
            if source is not None:
                parsed = extract_new_exact_path_modules(source, verified_new_helpers)
                if parsed is not None:
                    new_exact_path_modules = parsed

    return verified_new_tests, new_exact_path_modules
