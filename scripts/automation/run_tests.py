#!/usr/bin/env python3
"""Zero-dependency stdlib parallel, path-aware unittest runner for scripts/automation.

Discovers unittest cases and executes balanced batches across worker processes
using concurrent.futures.ProcessPoolExecutor. Only plain picklable values
(strings, lists, dicts) cross process boundaries so both POSIX `fork` and
cross-platform `spawn` start methods work identically.

Supports `--paths-stdin` to run only the automation test modules owning a set
of changed repo-relative paths (failing open to all discovered modules on
unknown automation paths, `scripts/automation/run_tests.py`, or empty input).

Usage:
    python3 scripts/automation/run_tests.py [-j N] [-s DIR] [-p PATTERN] [--paths-stdin] [-v]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import fnmatch
import multiprocessing
import os
import re
import shutil
import site
import subprocess
import sys
import tempfile
import time
import traceback
import unittest
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

AUTOMATION_DIR = Path(__file__).resolve().parent
CARGO_METADATA_ENV_VAR = "ORD_AUTOMATION_CARGO_METADATA_FILE"
CI_SCOPE_FIXTURES_ENV_VAR = "ORD_AUTOMATION_CI_SCOPE_FIXTURES_DIR"
GITHOOKS_TEMPLATE_ENV_VAR = "ORD_AUTOMATION_GITHOOKS_TEMPLATE_DIR"
PARALLEL_RUNNER_ENV_VAR = "ORD_AUTOMATION_PARALLEL_RUNNER"
ISOLATED_TIMING_SUFFIXES = (
    ".test_live_repo_compact_build_median_latency_under_80ms",
    ".test_live_repo_compact_cli_median_latency_under_80ms",
)
CARGO_METADATA_MODULES: frozenset[str] = frozenset(
    {"test_check_ps1", "test_enterprise_license_manifests", "test_githooks_worker"}
)
MAX_AUTOMATION_MODULES_OUTPUT_LEN = 4096
_NEW_TEST_MODULE_RE = re.compile(r"^test_[A-Za-z0-9_]+$")

try:
    from scripts.automation.path_maps import (
        CI_SCOPE_MODULES, EXACT_PATH_MODULES, GITHOOKS_MODULES, GLOB_PATH_MODULES, PREFIX_PATH_MODULES,
    )
    from scripts.automation.run_tests_batching import (
        _DEFAULT_TEST_WEIGHT, _MAX_BATCH_CHUNK, _MAX_FAST_BATCH_CHUNK, _MODULE_TEST_WEIGHTS,
        _SLOW_METHOD_WEIGHTS, _batch_priority, _batch_weight, _build_batches, _is_singleton_test,
        _module_name, _test_weight,
    )
except ModuleNotFoundError:
    from path_maps import (
        CI_SCOPE_MODULES, EXACT_PATH_MODULES, GITHOOKS_MODULES, GLOB_PATH_MODULES, PREFIX_PATH_MODULES,
    )
    from run_tests_batching import (
        _DEFAULT_TEST_WEIGHT, _MAX_BATCH_CHUNK, _MAX_FAST_BATCH_CHUNK, _MODULE_TEST_WEIGHTS,
        _SLOW_METHOD_WEIGHTS, _batch_priority, _batch_weight, _build_batches, _is_singleton_test,
        _module_name, _test_weight,
    )

CI_SCOPE_FIXTURE_MODULES: frozenset[str] = frozenset(
    (*CI_SCOPE_MODULES, "test_ci_scope_push_doctest", "test_ci_scope_sentry_sidecar", "test_windows_secondary_sharding")
)
TRACKED_NON_CRATE_SCOPE_MODULES: frozenset[str] = frozenset(
    {"test_ci_scope", "test_ci_scope_workflow_contracts"}
)
REFERENCED_REPO_PATHS_MODULES: frozenset[str] = frozenset({"test_ci_scope_automation_runner"})


def normalize_repo_path(raw: str) -> str:
    path = raw.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


_RATCHET_CLASSIFY_SOURCE: Any = None
_RATCHET_CLASSIFY_LOADED = False
_NON_RUST_ALLOWLIST_PATTERNS: tuple[str, ...] | None = None
_NON_RUST_ALLOWLIST_LOADED = False


def _load_classify_source() -> Any:
    global _RATCHET_CLASSIFY_SOURCE, _RATCHET_CLASSIFY_LOADED
    if _RATCHET_CLASSIFY_LOADED:
        return _RATCHET_CLASSIFY_SOURCE
    _RATCHET_CLASSIFY_LOADED = True
    try:
        from scripts.check_file_size_ratchet import classify_source
    except ModuleNotFoundError:
        repo_root = AUTOMATION_DIR.parents[1] if len(AUTOMATION_DIR.parents) >= 2 else None
        if (
            repo_root is not None
            and (repo_root / "scripts" / "check_file_size_ratchet.py").is_file()
        ):
            site.addsitedir(str(repo_root))
            try:
                from scripts.check_file_size_ratchet import classify_source
            except ModuleNotFoundError:
                classify_source = None
        else:
            classify_source = None
    _RATCHET_CLASSIFY_SOURCE = classify_source
    return classify_source


def _load_non_rust_allowlist_patterns() -> tuple[str, ...] | None:
    global _NON_RUST_ALLOWLIST_PATTERNS, _NON_RUST_ALLOWLIST_LOADED
    if _NON_RUST_ALLOWLIST_LOADED:
        return _NON_RUST_ALLOWLIST_PATTERNS
    _NON_RUST_ALLOWLIST_LOADED = True
    try:
        from scripts.ci_scope_graph import NON_RUST_ALLOWLIST_PATTERNS
    except ModuleNotFoundError:
        repo_root = AUTOMATION_DIR.parents[1] if len(AUTOMATION_DIR.parents) >= 2 else None
        if (
            repo_root is not None
            and (repo_root / "scripts" / "ci_scope_graph.py").is_file()
        ):
            site.addsitedir(str(repo_root))
            try:
                from scripts.ci_scope_graph import NON_RUST_ALLOWLIST_PATTERNS
            except ModuleNotFoundError:
                NON_RUST_ALLOWLIST_PATTERNS = None
        else:
            NON_RUST_ALLOWLIST_PATTERNS = None
    _NON_RUST_ALLOWLIST_PATTERNS = NON_RUST_ALLOWLIST_PATTERNS
    return NON_RUST_ALLOWLIST_PATTERNS


def discover_test_modules(automation_dir: Path = AUTOMATION_DIR) -> list[str]:
    return sorted(
        path.stem
        for path in automation_dir.glob("test_*.py")
        if path.is_file()
    )


def select_modules_for_paths(
    paths: Iterable[str],
    discovered: Sequence[str] | None = None,
    *,
    new_test_modules: Iterable[str] | None = None,
    new_exact_path_modules: Mapping[str, Sequence[str]] | None = None,
) -> list[str]:
    all_modules = sorted(discovered) if discovered is not None else discover_test_modules()
    discovered_set = set(all_modules)
    allowed_new_tests = frozenset(m for m in (new_test_modules or ()) if isinstance(m, str) and _NEW_TEST_MODULE_RE.fullmatch(m))
    valid_modules = discovered_set | allowed_new_tests
    classify_source = _load_classify_source() if "test_file_size_ratchet" in discovered_set else None
    non_rust_allowlist = _load_non_rust_allowlist_patterns() if "test_ci_scope_workflow_contracts" in discovered_set else None
    selected: set[str] = set()
    saw_path = False

    for raw in paths:
        path = normalize_repo_path(raw)
        if not path:
            continue
        saw_path = True

        from_head_new_file = False
        mapped: tuple[str, ...] | None = EXACT_PATH_MODULES.get(path)
        if mapped is None:
            for prefix, modules in PREFIX_PATH_MODULES:
                if path.startswith(prefix):
                    mapped = modules
                    break

        if mapped is None:
            for pattern, modules in GLOB_PATH_MODULES:
                if fnmatch.fnmatchcase(path, pattern):
                    mapped = modules
                    break

        if mapped is None and path.startswith("crates/") and path.endswith("/Cargo.toml"):
            mapped = ("test_bencher_paths", "test_ci_scope", "test_enterprise_license_manifests", "test_manifest_bench_harness", "test_repro_paths")

        if mapped is None and path.startswith("scripts/automation/"):
            rel = path[len("scripts/automation/") :]
            if rel.endswith(".md"):
                continue
            if "/" not in rel and rel.startswith("test_") and rel.endswith(".py"):
                stem = rel[:-3]
                if stem in discovered_set:
                    mapped = (stem,)
                elif stem in allowed_new_tests:
                    mapped, from_head_new_file = (stem,), True
                else:
                    return all_modules
            elif path != "scripts/automation/run_tests.py" and new_exact_path_modules and path in new_exact_path_modules:
                extra = tuple(new_exact_path_modules[path])
                if not extra:
                    return all_modules
                mapped, from_head_new_file = extra, True
            else:
                return all_modules

        if mapped is not None:
            allowed_targets = valid_modules if from_head_new_file else discovered_set
            for module in mapped:
                if module not in allowed_targets:
                    return all_modules
                selected.add(module)
        elif (
            not path.startswith("crates/")
            and "test_ci_scope_workflow_contracts" in discovered_set
            and (
                non_rust_allowlist is None
                or not any(fnmatch.fnmatchcase(path, pat) for pat in non_rust_allowlist)
            )
        ):
            selected.add("test_ci_scope_workflow_contracts")

        if classify_source is not None and classify_source(path) is not None:
            selected.add("test_file_size_ratchet")

    if not saw_path or not selected:
        return all_modules
    return sorted(selected)


def format_selected_modules(
    selected: Sequence[str],
    discovered: Sequence[str],
    *,
    max_length: int = MAX_AUTOMATION_MODULES_OUTPUT_LEN,
) -> str:
    all_modules = sorted(discovered)
    unique_selected = sorted(set(selected))
    if not unique_selected or unique_selected == all_modules:
        return "all"
    joined = ",".join(unique_selected)
    if len(joined) > max_length:
        return "all"
    return joined


def parse_modules_arg(
    spec: str,
    discovered: Sequence[str] | None = None,
) -> list[str]:
    all_modules = sorted(discovered) if discovered is not None else discover_test_modules()
    discovered_set = set(all_modules)
    trimmed = spec.strip()
    if not trimmed or trimmed == "all":
        return all_modules
    selected: set[str] = set()
    for token in trimmed.replace(",", " ").split():
        if token == "all" or token not in discovered_set:
            return all_modules
        selected.add(token)
    return sorted(selected) if selected else all_modules


class _BatchResult(unittest.TestResult):
    """Collects test outcomes as plain picklable tuples."""

    def __init__(self) -> None:
        super().__init__()
        self.passed: list[str] = []

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.passed.append(test.id())

    def to_payload(self) -> dict[str, Any]:
        return {
            "tests_run": self.testsRun,
            "passed": list(self.passed),
            "failures": [(str(test), tb) for test, tb in self.failures],
            "errors": [(str(test), tb) for test, tb in self.errors],
            "skipped": [(str(test), reason) for test, reason in self.skipped],
            "expected_failures": [(str(test), tb) for test, tb in self.expectedFailures],
            "unexpected_successes": [str(test) for test in self.unexpectedSuccesses],
        }


def _iter_test_cases(suite: unittest.TestSuite | unittest.TestCase):
    if isinstance(suite, unittest.TestSuite):
        for item in suite:
            yield from _iter_test_cases(item)
    else:
        yield suite


def _is_failed_discovery_test(case: unittest.TestCase) -> bool:
    return case.__class__.__name__ == "_FailedTest"


def _run_batch(start_dir: str, test_ids: list[str]) -> dict[str, Any]:
    _ = start_dir
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromNames(test_ids)
    result = _BatchResult()
    suite.run(result)
    return result.to_payload()


def _run_batches(
    start_dir: str, batches: list[list[str]], isolated_test_ids: list[str],
    workers: int, start_method: str | None,
) -> Iterator[dict[str, Any]]:
    if workers <= 1:
        yield from (_run_batch(start_dir, batch) for batch in batches)
    else:
        with concurrent.futures.ProcessPoolExecutor(
            max_workers=workers,
            mp_context=multiprocessing.get_context(start_method),
        ) as executor:
            futures = [executor.submit(_run_batch, start_dir, batch) for batch in batches]
            yield from (future.result() for future in concurrent.futures.as_completed(futures))
    if isolated_test_ids:
        yield _run_batch(start_dir, isolated_test_ids)


def _batches_need_module(batches: Sequence[Sequence[str]], modules: frozenset[str]) -> bool:
    return any(_module_name(test_id) in modules for batch in batches for test_id in batch)


def _needs_cargo_metadata(batches: Sequence[Sequence[str]]) -> bool:
    """Return True if any scheduled test ID belongs to a registered cargo metadata consumer."""
    return _batches_need_module(batches, CARGO_METADATA_MODULES)


def _needs_ci_scope_fixtures(batches: Sequence[Sequence[str]]) -> bool:
    """Return True if any scheduled test ID belongs to a CI scope fixture consumer."""
    return _batches_need_module(batches, CI_SCOPE_FIXTURE_MODULES)


def _needs_tracked_non_crate_scopes(batches: Sequence[Sequence[str]]) -> bool:
    """Return True if any scheduled test ID belongs to a tracked non-crate scope consumer."""
    return _batches_need_module(batches, TRACKED_NON_CRATE_SCOPE_MODULES)


def _needs_referenced_repo_paths(batches: Sequence[Sequence[str]]) -> bool:
    """Return True if any scheduled test ID belongs to a referenced repo paths consumer."""
    return _batches_need_module(batches, REFERENCED_REPO_PATHS_MODULES)


def _needs_githooks_template(batches: Sequence[Sequence[str]]) -> bool:
    return _batches_need_module(batches, GITHOOKS_MODULES)


def _is_valid_githooks_template_dir(path: Path) -> bool:
    try:
        from scripts.automation.githooks_template_cache import is_valid_githooks_template_dir
    except ModuleNotFoundError:
        try:
            from githooks_template_cache import is_valid_githooks_template_dir
        except ModuleNotFoundError:
            return False
    return is_valid_githooks_template_dir(path)


def _precompute_githooks_template() -> Path | None:
    try:
        from scripts.automation.githooks_template_cache import precompute_shared_githooks_template
    except ModuleNotFoundError:
        try:
            from githooks_template_cache import precompute_shared_githooks_template
        except ModuleNotFoundError:
            return None
    return precompute_shared_githooks_template()


def _is_valid_ci_scope_fixtures_dir(path: Path) -> bool:
    try:
        from scripts.automation.ci_scope_shared_fixtures import load_shared_ci_scope_fixtures_manifest
    except ModuleNotFoundError:
        try:
            from ci_scope_shared_fixtures import load_shared_ci_scope_fixtures_manifest
        except ModuleNotFoundError:
            return False
    return load_shared_ci_scope_fixtures_manifest(path) is not None


def _precompute_ci_scope_fixtures(
    start_dir: Path | None = None,
    *,
    workers: int = 1,
    include_tracked_non_crate_scopes: bool = True,
    include_referenced_repo_paths: bool = True,
) -> Path | None:
    if start_dir is not None and not (start_dir / "ci_scope_shared_fixtures.py").is_file():
        return None
    try:
        from scripts.automation.ci_scope_shared_fixtures import precompute_shared_ci_scope_fixtures
    except ModuleNotFoundError:
        try:
            from ci_scope_shared_fixtures import precompute_shared_ci_scope_fixtures
        except ModuleNotFoundError:
            return None
    return precompute_shared_ci_scope_fixtures(
        workers=workers,
        include_tracked_non_crate_scopes=include_tracked_non_crate_scopes,
        include_referenced_repo_paths=include_referenced_repo_paths,
    )


def _is_readable_nonempty_file(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return bool(handle.read(1))
    except OSError:
        return False


def _resolve_preinstalled_rustup_toolchain() -> str | None:
    try:
        from scripts.automation.githooks_test_support import resolve_preinstalled_rustup_toolchain
    except ModuleNotFoundError:
        try:
            from githooks_test_support import resolve_preinstalled_rustup_toolchain
        except ModuleNotFoundError:
            return None
    return resolve_preinstalled_rustup_toolchain()


def _restore_env_var(name: str, previous: str | None) -> None:
    if previous is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = previous


def _precompute_cargo_metadata(repo_root: Path) -> Path | None:
    if not (repo_root / "Cargo.toml").is_file():
        return None
    real_cargo = shutil.which("cargo")
    if not real_cargo:
        return None
    env = os.environ.copy()
    if not env.get("RUSTUP_TOOLCHAIN"):
        preinstalled_tc = _resolve_preinstalled_rustup_toolchain()
        if preinstalled_tc:
            env["RUSTUP_TOOLCHAIN"] = preinstalled_tc
    base_cmd = [real_cargo, "metadata", "--locked", "--format-version", "1", "--all-features"]
    try:
        proc = subprocess.run(
            [*base_cmd, "--offline"], cwd=repo_root, env=env, capture_output=True, text=True, check=False
        )
        if proc.returncode != 0:
            proc = subprocess.run(
                base_cmd, cwd=repo_root, env=env, capture_output=True, text=True, check=False
            )
    except OSError:
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix="ord-automation-cargo-metadata-",
            suffix=".json",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(proc.stdout)
    except OSError:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        return None
    return temp_path


def main(argv: list[str] | None = None) -> int:
    default_start = AUTOMATION_DIR
    default_jobs = max(1, min(os.cpu_count() or 1, 8))

    parser = argparse.ArgumentParser(description="Run automation unittest suite in parallel using Python stdlib.")
    parser.add_argument("-s", "--start-directory", type=Path, default=default_start, help=f"Directory to start discovery (default: {default_start}).")
    parser.add_argument("-p", "--pattern", default="test_*.py", help="Pattern to match test files (default: test_*.py).")
    scope_group = parser.add_mutually_exclusive_group()
    scope_group.add_argument("--paths-stdin", action="store_true", help="Read newline-delimited repo-relative paths from stdin and run owning automation test modules.")
    scope_group.add_argument("--modules", default=None, help="Comma-separated automation test module names to run, or 'all' for the full discovered suite.")
    parser.add_argument("--print-modules", action="store_true", help="Print selected module names (comma-separated, or 'all') to stdout and exit.")
    parser.add_argument("-j", "--jobs", type=int, default=default_jobs, help=f"Number of parallel worker processes (default: {default_jobs}).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print each executed test ID.")
    parser.add_argument("--start-method", choices=("fork", "spawn", "forkserver"), default=None, help="Optional multiprocessing start method override.")
    args = parser.parse_args(argv)

    start_dir = args.start_directory.resolve()
    start_dir_str = str(start_dir)
    repo_root = AUTOMATION_DIR.parents[1]
    use_repo_top_level = (
        start_dir == AUTOMATION_DIR.resolve()
        and (repo_root / "scripts" / "__init__.py").is_file()
    )
    top_level_dir = str(repo_root) if use_repo_top_level else None

    # Prevent temporary test Git repositories from spawning detached
    # fsmonitor--daemon background processes when a developer enables
    # core.fsmonitor globally (e.g. on Windows).
    if "GIT_CONFIG_COUNT" not in os.environ:
        os.environ["GIT_CONFIG_COUNT"] = "1"
        os.environ["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
        os.environ["GIT_CONFIG_VALUE_0"] = "false"

    workers = max(1, args.jobs)
    t0 = time.monotonic()

    loader = unittest.TestLoader()
    total_run = 0
    passed: list[str] = []
    failures: list[tuple[str, str]] = []
    errors: list[tuple[str, str]] = []
    skipped: list[tuple[str, str]] = []
    expected_failures: list[tuple[str, str]] = []
    unexpected_successes: list[str] = []

    if args.print_modules:
        discovered_modules = discover_test_modules(start_dir)
        if args.paths_stdin:
            try:
                raw_stdin = sys.stdin.read()
            except OSError:
                selected_modules = discovered_modules
            else:
                selected_modules = select_modules_for_paths(
                    raw_stdin.splitlines(), discovered_modules
                )
        elif args.modules is not None:
            selected_modules = parse_modules_arg(args.modules, discovered_modules)
        else:
            selected_modules = discovered_modules
        print(format_selected_modules(selected_modules, discovered_modules))
        return 0

    if args.paths_stdin or args.modules is not None:
        discovered_modules = discover_test_modules(start_dir)
        if args.paths_stdin:
            try:
                raw_stdin = sys.stdin.read()
            except OSError:
                selected_modules = discovered_modules
            else:
                selected_modules = select_modules_for_paths(
                    raw_stdin.splitlines(), discovered_modules
                )
        else:
            selected_modules = parse_modules_arg(args.modules or "", discovered_modules)
        discovered = unittest.TestSuite()
        for mod_name in selected_modules:
            try:
                if top_level_dir is not None:
                    discovered.addTest(
                        loader.discover(
                            start_dir=start_dir_str,
                            pattern=f"{mod_name}.py",
                            top_level_dir=top_level_dir,
                        )
                    )
                else:
                    discovered.addTest(loader.loadTestsFromName(mod_name))
            except BaseException:
                total_run += 1
                errors.append((mod_name, traceback.format_exc()))
    else:
        discovered = loader.discover(
            start_dir=start_dir_str,
            pattern=args.pattern,
            top_level_dir=top_level_dir,
        )

    test_ids: list[str] = []
    isolated_test_ids: list[str] = []
    discovery_failures: list[unittest.TestCase] = []
    for case in _iter_test_cases(discovered):
        if _is_failed_discovery_test(case):
            discovery_failures.append(case)
        else:
            test_id = case.id()
            target_ids = isolated_test_ids if test_id.endswith(ISOLATED_TIMING_SUFFIXES) else test_ids
            target_ids.append(test_id)

    if discovery_failures:
        res = _BatchResult()
        unittest.TestSuite(discovery_failures).run(res)
        payload = res.to_payload()
        total_run += payload["tests_run"]
        errors.extend(payload["errors"])
        failures.extend(payload["failures"])

    batches = _build_batches(test_ids, workers)
    effective_workers = min(workers, len(batches)) if batches else 1

    shared_metadata_path: Path | None = None
    previous_metadata_env = os.environ.get(CARGO_METADATA_ENV_VAR)
    has_existing_metadata = bool(previous_metadata_env and _is_readable_nonempty_file(Path(previous_metadata_env)))
    need_cargo = bool(batches and not has_existing_metadata and _needs_cargo_metadata(batches))

    shared_ci_scope_fixtures_dir: Path | None = None
    previous_ci_scope_fixtures_env = os.environ.get(CI_SCOPE_FIXTURES_ENV_VAR)
    has_existing_ci_scope = bool(
        previous_ci_scope_fixtures_env and _is_valid_ci_scope_fixtures_dir(Path(previous_ci_scope_fixtures_env))
    )
    need_ci_scope = bool(
        workers > 1
        and batches
        and not has_existing_ci_scope
        and (start_dir / "ci_scope_shared_fixtures.py").is_file()
        and _needs_ci_scope_fixtures(batches)
    )

    shared_githooks_template_dir: Path | None = None
    previous_githooks_template_env = os.environ.get(GITHOOKS_TEMPLATE_ENV_VAR)
    has_existing_githooks = bool(
        previous_githooks_template_env and _is_valid_githooks_template_dir(Path(previous_githooks_template_env))
    )
    need_githooks = bool(workers > 1 and batches and not has_existing_githooks and _needs_githooks_template(batches))

    precompute_count = int(need_cargo) + int(need_ci_scope) + int(need_githooks)
    if precompute_count >= 2:
        include_tracked = _needs_tracked_non_crate_scopes(batches) if need_ci_scope else False
        include_ref_paths = _needs_referenced_repo_paths(batches) if need_ci_scope else False
        with concurrent.futures.ThreadPoolExecutor(max_workers=precompute_count) as pre_exec:
            meta_fut = pre_exec.submit(_precompute_cargo_metadata, repo_root) if need_cargo else None
            ci_fut = (
                pre_exec.submit(
                    _precompute_ci_scope_fixtures,
                    start_dir,
                    workers=workers,
                    include_tracked_non_crate_scopes=include_tracked,
                    include_referenced_repo_paths=include_ref_paths,
                )
                if need_ci_scope else None
            )
            gh_fut = pre_exec.submit(_precompute_githooks_template) if need_githooks else None
            shared_metadata_path = meta_fut.result() if meta_fut is not None else None
            shared_ci_scope_fixtures_dir = ci_fut.result() if ci_fut is not None else None
            shared_githooks_template_dir = gh_fut.result() if gh_fut is not None else None
    else:
        if need_cargo:
            shared_metadata_path = _precompute_cargo_metadata(repo_root)
        if need_ci_scope:
            shared_ci_scope_fixtures_dir = _precompute_ci_scope_fixtures(
                start_dir,
                workers=workers,
                include_tracked_non_crate_scopes=_needs_tracked_non_crate_scopes(batches),
                include_referenced_repo_paths=_needs_referenced_repo_paths(batches),
            )
        if need_githooks:
            shared_githooks_template_dir = _precompute_githooks_template()

    if shared_metadata_path is not None:
        os.environ[CARGO_METADATA_ENV_VAR] = str(shared_metadata_path)
    if shared_ci_scope_fixtures_dir is not None:
        os.environ[CI_SCOPE_FIXTURES_ENV_VAR] = str(shared_ci_scope_fixtures_dir)
    if shared_githooks_template_dir is not None:
        os.environ[GITHOOKS_TEMPLATE_ENV_VAR] = str(shared_githooks_template_dir)

    previous_parallel_runner_env = os.environ.get(PARALLEL_RUNNER_ENV_VAR)
    set_parallel_runner_env = workers > 1 and len(batches) + len(isolated_test_ids) > 1
    if set_parallel_runner_env:
        os.environ[PARALLEL_RUNNER_ENV_VAR] = "1"

    try:
        for payload in _run_batches(
            start_dir_str, batches, isolated_test_ids, effective_workers, args.start_method
        ):
            total_run += payload["tests_run"]
            passed.extend(payload["passed"])
            failures.extend(payload["failures"])
            errors.extend(payload["errors"])
            skipped.extend(payload["skipped"])
            expected_failures.extend(payload["expected_failures"])
            unexpected_successes.extend(payload["unexpected_successes"])
    finally:
        if set_parallel_runner_env:
            _restore_env_var(PARALLEL_RUNNER_ENV_VAR, previous_parallel_runner_env)
        if shared_githooks_template_dir is not None:
            _restore_env_var(GITHOOKS_TEMPLATE_ENV_VAR, previous_githooks_template_env)
            shutil.rmtree(shared_githooks_template_dir, ignore_errors=True)
        if shared_ci_scope_fixtures_dir is not None:
            _restore_env_var(CI_SCOPE_FIXTURES_ENV_VAR, previous_ci_scope_fixtures_env)
            shutil.rmtree(shared_ci_scope_fixtures_dir, ignore_errors=True)
        if shared_metadata_path is not None:
            _restore_env_var(CARGO_METADATA_ENV_VAR, previous_metadata_env)
            try:
                shared_metadata_path.unlink(missing_ok=True)
            except OSError:
                pass

    elapsed = time.monotonic() - t0

    failures.sort(key=lambda item: item[0])
    errors.sort(key=lambda item: item[0])
    skipped.sort(key=lambda item: item[0])
    expected_failures.sort(key=lambda item: item[0])
    unexpected_successes.sort()

    out = sys.stderr
    if args.verbose:
        for test_id in sorted(passed):
            out.write(f"{test_id} ... ok\n")
        for test_id, reason in skipped:
            out.write(f"{test_id} ... skipped {reason!r}\n")
        for test_id, _ in failures:
            out.write(f"{test_id} ... FAIL\n")
        for test_id, _ in errors:
            out.write(f"{test_id} ... ERROR\n")
        for test_id in unexpected_successes:
            out.write(f"{test_id} ... unexpected success\n")
    else:
        dots = (
            "." * len(passed)
            + "s" * len(skipped)
            + "x" * len(expected_failures)
            + "u" * len(unexpected_successes)
            + "F" * len(failures)
            + "E" * len(errors)
        )
        out.write(dots + "\n")

    for label, tb in errors:
        out.write("=" * 70 + "\n")
        out.write(f"ERROR: {label}\n")
        out.write("-" * 70 + "\n")
        out.write(tb)
        if not tb.endswith("\n"):
            out.write("\n")

    for label, tb in failures:
        out.write("=" * 70 + "\n")
        out.write(f"FAIL: {label}\n")
        out.write("-" * 70 + "\n")
        out.write(tb)
        if not tb.endswith("\n"):
            out.write("\n")

    for label in unexpected_successes:
        out.write("=" * 70 + "\n")
        out.write(f"UNEXPECTED SUCCESS: {label}\n")

    out.write("-" * 70 + "\n")
    out.write(
        f"Ran {total_run} {'test' if total_run == 1 else 'tests'} in {elapsed:.3f}s "
        f"({effective_workers} {'worker' if effective_workers == 1 else 'workers'})\n\n"
    )

    was_successful = (
        len(failures) == 0
        and len(errors) == 0
        and len(unexpected_successes) == 0
        and total_run > 0
    )

    infos: list[str] = []
    if failures:
        infos.append(f"failures={len(failures)}")
    if errors:
        infos.append(f"errors={len(errors)}")
    if skipped:
        infos.append(f"skipped={len(skipped)}")
    if expected_failures:
        infos.append(f"expected failures={len(expected_failures)}")
    if unexpected_successes:
        infos.append(f"unexpected successes={len(unexpected_successes)}")
    suffix = f" ({', '.join(infos)})" if infos else ""

    if was_successful:
        out.write(f"OK{suffix}\n")
        return 0
    if total_run == 0 and not infos:
        out.write("FAILED (no tests discovered)\n")
        return 1
    out.write(f"FAILED{suffix}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
