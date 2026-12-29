import re
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

from scripts import ci_scope_graph as _ci_scope_graph

try:
    from scripts.automation.harness_helpers import (
        extract_indented_block as _extract_indented_block,
        extract_workflow_job_body as _extract_workflow_job_body,
        strip_yaml_scalar as _strip_yaml_scalar,
    )
except ModuleNotFoundError:
    from harness_helpers import (
        extract_indented_block as _extract_indented_block,
        extract_workflow_job_body as _extract_workflow_job_body,
        strip_yaml_scalar as _strip_yaml_scalar,
    )

ROOT = Path(__file__).resolve().parents[2]
BENCHER_WORKFLOW = ROOT / ".github" / "workflows" / "bencher.yml"

BENCHER_ROOTS = ("pqvcs-bench",)


def _load_ci_scope_graph() -> ModuleType:
    return _ci_scope_graph


def extract_trigger_paths(workflow_text: str) -> dict[str, list[str]]:
    """Extract `paths:` lists under `on.push` and `on.pull_request`."""
    lines = workflow_text.splitlines()
    on_block: list[str] | None = None
    for idx, line in enumerate(lines):
        if re.match(r"^on:\s*(?:#.*)?$", line):
            on_block = _extract_indented_block(lines, idx, 0)
            break

    if on_block is None:
        return {}

    triggers: dict[str, list[str]] = {}
    for idx, line in enumerate(on_block):
        event_match = re.match(r"^  (?P<event>[A-Za-z0-9_]+):\s*(?:#.*)?$", line)
        if not event_match:
            continue
        event = event_match.group("event")
        event_block = _extract_indented_block(on_block, idx, 2)
        for sub_idx, sub_line in enumerate(event_block):
            inline_match = re.match(r"^\s+paths:\s*\[(?P<items>[^\]]*)\]\s*(?:#.*)?$", sub_line)
            if inline_match:
                triggers[event] = [
                    _strip_yaml_scalar(item)
                    for item in inline_match.group("items").split(",")
                    if item.strip()
                ]
                break
            block_match = re.match(r"^(?P<indent>\s+)paths:\s*(?:#.*)?$", sub_line)
            if block_match:
                paths_block = _extract_indented_block(
                    event_block, sub_idx, len(block_match.group("indent"))
                )
                triggers[event] = [
                    _strip_yaml_scalar(item_line.strip()[2:])
                    for item_line in paths_block
                    if item_line.strip().startswith("- ")
                ]
                break

    return triggers


def extract_target_cache_primary_key(workflow_text: str) -> str | None:
    """Extract the primary `key:` value for the `target_cache` step in the `bench` job."""
    try:
        bench_body = _extract_workflow_job_body(
            workflow_text,
            "bench",
            workflow_label="bencher.yml",
        )
    except AssertionError:
        return None

    step_match = re.search(
        r"      - name: Restore target cache\n(.*?)(?=      - |\Z)",
        bench_body,
        flags=re.DOTALL,
    )
    if step_match is None:
        return None

    key_match = re.search(r"^\s+key:\s*(.+)$", step_match.group(1), flags=re.MULTILINE)
    if key_match is None:
        return None
    return _strip_yaml_scalar(key_match.group(1))


def extract_target_cache_hash_files(workflow_text: str) -> set[str]:
    """Extract all quoted path arguments passed to `hashFiles(...)` in the `target_cache` primary key."""
    primary_key = extract_target_cache_primary_key(workflow_text)
    if primary_key is None:
        return set()

    hashed_paths: set[str] = set()
    for expr in re.findall(r"hashFiles\(([^)]*)\)", primary_key):
        for raw_arg in re.findall(r"'([^']+)'|\"([^\"]+)\"", expr):
            path = raw_arg[0] or raw_arg[1]
            if path:
                hashed_paths.add(path)
    return hashed_paths


def compute_bencher_closure_paths(
    repo_root: Path,
    roots: tuple[str, ...] = BENCHER_ROOTS,
) -> tuple[frozenset[str], set[str], set[str]]:
    """Return (closure_packages, required_trigger_globs, required_cache_manifests) excluding dev-dependencies."""
    graph_mod = _load_ci_scope_graph()
    member_dir_to_pkg, closures = graph_mod.load_workspace_closures(
        repo_root,
        roots=roots,
        include_root_dev=False,
    )
    root_pkgs, non_root_deps = closures["custom"]
    closure_pkgs = root_pkgs | non_root_deps
    pkg_to_member_dir = {pkg: member_dir for member_dir, pkg in member_dir_to_pkg.items()}
    required_trigger_globs = {f"{pkg_to_member_dir[pkg]}/**" for pkg in closure_pkgs}
    required_cache_manifests = {f"{pkg_to_member_dir[pkg]}/Cargo.toml" for pkg in closure_pkgs}
    return closure_pkgs, required_trigger_globs, required_cache_manifests


def find_missing_bencher_paths(
    workflow_text: str,
    repo_root: Path,
    roots: tuple[str, ...] = BENCHER_ROOTS,
) -> dict[str, list[str]]:
    """Return missing closure entries for `push`, `pull_request`, and `target_cache`."""
    _, required_trigger_globs, required_cache_manifests = compute_bencher_closure_paths(
        repo_root, roots=roots
    )
    trigger_paths = extract_trigger_paths(workflow_text)
    missing: dict[str, list[str]] = {}
    for event in ("push", "pull_request"):
        configured = set(trigger_paths.get(event, ()))
        absent = sorted(required_trigger_globs - configured)
        if absent:
            missing[event] = absent

    hashed_cache_paths = extract_target_cache_hash_files(workflow_text)
    absent_cache = sorted(required_cache_manifests - hashed_cache_paths)
    if absent_cache:
        missing["target_cache"] = absent_cache

    return missing


def _write_manifest(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class BencherWorkflowPathsTest(unittest.TestCase):
    def test_bencher_workflow_push_and_pull_request_paths_are_identical(self) -> None:
        text = BENCHER_WORKFLOW.read_text(encoding="utf-8")
        triggers = extract_trigger_paths(text)

        self.assertIn("push", triggers, ".github/workflows/bencher.yml must define on.push.paths")
        self.assertIn(
            "pull_request",
            triggers,
            ".github/workflows/bencher.yml must define on.pull_request.paths",
        )
        self.assertEqual(
            triggers["push"],
            triggers["pull_request"],
            "on.push.paths and on.pull_request.paths in .github/workflows/bencher.yml must stay identical",
        )

    def test_bencher_workflow_covers_non_dev_closure_of_pqvcs_bench(self) -> None:
        closure_pkgs, required_trigger_globs, required_cache_manifests = (
            compute_bencher_closure_paths(ROOT)
        )
        self.assertNotIn(
            "pqvcs-dev-feature-unify",
            closure_pkgs,
            "dev-dependencies must be excluded from the bencher workflow closure",
        )
        self.assertEqual(
            closure_pkgs,
            frozenset(
                {
                    "pqvcs-bench",
                    "pqvcs-kernel",
                    "pqvcs-kernel-store",
                    "pqvcs-path-guard",
                }
            ),
        )

        text = BENCHER_WORKFLOW.read_text(encoding="utf-8")
        missing = find_missing_bencher_paths(text, ROOT)
        self.assertEqual(
            missing,
            {},
            ".github/workflows/bencher.yml is missing required workspace crate paths "
            f"for {BENCHER_ROOTS}: {missing} "
            f"(required triggers: {sorted(required_trigger_globs)}, "
            f"required target_cache manifests: {sorted(required_cache_manifests)})",
        )

    def test_drift_check_fails_when_any_closure_crate_is_omitted(self) -> None:
        text = BENCHER_WORKFLOW.read_text(encoding="utf-8")
        _, required_trigger_globs, required_cache_manifests = compute_bencher_closure_paths(ROOT)

        for crate_glob in sorted(required_trigger_globs):
            with self.subTest(omitted_trigger_path=crate_glob):
                mutated_lines = [
                    line for line in text.splitlines() if f"'{crate_glob}'" not in line
                ]
                mutated_text = "\n".join(mutated_lines) + "\n"
                missing = find_missing_bencher_paths(mutated_text, ROOT)
                self.assertEqual(
                    missing,
                    {
                        "push": [crate_glob],
                        "pull_request": [crate_glob],
                    },
                )

        for manifest_path in sorted(required_cache_manifests):
            with self.subTest(omitted_cache_manifest=manifest_path):
                mutated_text = text.replace(f", '{manifest_path}'", "").replace(
                    f"'{manifest_path}', ", ""
                )
                self.assertNotEqual(mutated_text, text)
                missing = find_missing_bencher_paths(mutated_text, ROOT)
                self.assertEqual(
                    missing,
                    {
                        "target_cache": [manifest_path],
                    },
                )

    def test_closure_excludes_dev_dependencies_and_tracks_transitive_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write_manifest(
                repo / "Cargo.toml",
                """[workspace]
members = [
  "crates/pqvcs-bench",
  "crates/pqvcs-mid",
  "crates/pqvcs-leaf",
  "crates/pqvcs-dev-only",
  "crates/pqvcs-unrelated",
]

[workspace.dependencies]
pqvcs-dev-only = { path = "crates/pqvcs-dev-only" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-bench" / "Cargo.toml",
                """[package]
name = "pqvcs-bench"
version = "0.1.0"

[dependencies]
pqvcs-mid = { path = "../pqvcs-mid" }

[dev-dependencies]
pqvcs-dev-only.workspace = true
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-mid" / "Cargo.toml",
                """[package]
name = "pqvcs-mid"
version = "0.1.0"

[dependencies]
pqvcs-leaf = { path = "../pqvcs-leaf" }
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-leaf" / "Cargo.toml",
                """[package]
name = "pqvcs-leaf"
version = "0.1.0"
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-dev-only" / "Cargo.toml",
                """[package]
name = "pqvcs-dev-only"
version = "0.1.0"
""",
            )
            _write_manifest(
                repo / "crates" / "pqvcs-unrelated" / "Cargo.toml",
                """[package]
name = "pqvcs-unrelated"
version = "0.1.0"
""",
            )

            closure_pkgs, required_trigger_globs, required_cache_manifests = (
                compute_bencher_closure_paths(repo)
            )
            self.assertEqual(
                closure_pkgs,
                frozenset({"pqvcs-bench", "pqvcs-mid", "pqvcs-leaf"}),
            )
            self.assertEqual(
                required_trigger_globs,
                {
                    "crates/pqvcs-bench/**",
                    "crates/pqvcs-mid/**",
                    "crates/pqvcs-leaf/**",
                },
            )
            self.assertEqual(
                required_cache_manifests,
                {
                    "crates/pqvcs-bench/Cargo.toml",
                    "crates/pqvcs-mid/Cargo.toml",
                    "crates/pqvcs-leaf/Cargo.toml",
                },
            )

            workflow = """name: Bencher
on:
  push:
    branches: [main]
    paths:
      - 'crates/pqvcs-bench/**'
      - 'crates/pqvcs-mid/**'
  pull_request:
    branches: [main]
    paths:
      - 'crates/pqvcs-bench/**'
      - 'crates/pqvcs-mid/**'
jobs:
  bench:
    steps:
      - name: Restore target cache
        id: target_cache
        with:
          key: rust-target-bench-${{ hashFiles('Cargo.toml', 'crates/pqvcs-bench/Cargo.toml', 'crates/pqvcs-mid/Cargo.toml') }}
"""
            self.assertEqual(
                find_missing_bencher_paths(workflow, repo),
                {
                    "push": ["crates/pqvcs-leaf/**"],
                    "pull_request": ["crates/pqvcs-leaf/**"],
                    "target_cache": ["crates/pqvcs-leaf/Cargo.toml"],
                },
            )

    def test_run_tests_maps_bencher_workflow_and_manifests_to_this_module(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        discovered = run_tests.discover_test_modules(automation_dir)
        for path in (
            ".github/workflows/bencher.yml",
            "Cargo.toml",
            "scripts/ci_scope_graph.py",
            "scripts/ci-scope-graph.py",
            "scripts/automation/harness_helpers.py",
            "crates/pqvcs-bench/Cargo.toml",
            "crates/pqvcs-kernel-store/Cargo.toml",
            "crates/pqvcs-path-guard/Cargo.toml",
        ):
            with self.subTest(path=path):
                selected = run_tests.select_modules_for_paths([path], discovered)
                self.assertIn("test_bencher_paths", selected)


if __name__ == "__main__":
    unittest.main()
