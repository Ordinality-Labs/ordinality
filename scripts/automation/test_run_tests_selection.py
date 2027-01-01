"""Tests for automation module selection on mixed paths."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import run_tests
except ModuleNotFoundError:
    import run_tests


AUTOMATION_DIR = Path(__file__).resolve().parent


class SelectWorkflowContractsTest(unittest.TestCase):
    def test_wildcard_unmapped_paths_select_ci_scope_workflow_contracts(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        self.assertIn("test_ci_scope_workflow_contracts", discovered)

        # Unmapped path alongside an allowlisted non-Rust path must select workflow contracts.
        selected_mixed = run_tests.select_modules_for_paths(
            ["README.md", "new_unmapped_dir/foo.txt"],
            discovered,
        )
        self.assertIn("test_ci_scope_workflow_contracts", selected_mixed)

        # Unmapped path alongside a mapped automation path must also include workflow contracts.
        selected_mapped_plus_unmapped = run_tests.select_modules_for_paths(
            ["AGENTS.md", "new_unmapped_dir/foo.txt"],
            discovered,
        )
        self.assertIn("test_ci_scope_workflow_contracts", selected_mapped_plus_unmapped)
        self.assertIn("test_agent_navigation_hygiene", selected_mapped_plus_unmapped)

        # Allowlisted site/* paths alongside mapped paths must select file-size ratchet without adding workflow contracts.
        selected_site_plus_agents = run_tests.select_modules_for_paths(
            ["AGENTS.md", "site/build.mjs"],
            discovered,
        )
        self.assertEqual(
            selected_site_plus_agents,
            [
                "test_agent_navigation_hygiene",
                "test_file_size_ratchet",
                "test_site_audit",
                "test_static_guardrail_parity",
                "test_stitch_snapshot",
            ],
        )

        # Crate paths alongside mapped paths must not spuriously add workflow contracts.
        selected_crate_plus_agents = run_tests.select_modules_for_paths(
            ["AGENTS.md", "crates/pqvcs-cli/src/main.rs"],
            discovered,
        )
        self.assertNotIn("test_ci_scope_workflow_contracts", selected_crate_plus_agents)
        self.assertIn("test_agent_navigation_hygiene", selected_crate_plus_agents)

    def test_site_paths_select_agent_navigation_hygiene(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        self.assertIn("test_agent_navigation_hygiene", discovered)

        for path, expected_extra in (
            ("site/build.mjs", ("test_file_size_ratchet", "test_site_audit")),
            ("site/docs.html", ("test_file_size_ratchet", "test_site_audit", "test_site_try_smoke")),
            ("site/try.html", ("test_file_size_ratchet", "test_site_audit", "test_site_try_smoke")),
        ):
            with self.subTest(site_path=path):
                selected = run_tests.select_modules_for_paths([path], discovered)
                self.assertIn("test_agent_navigation_hygiene", selected)
                self.assertEqual(
                    selected,
                    sorted({"test_agent_navigation_hygiene", *expected_extra}),
                )


class SelectModulesRatchetTest(unittest.TestCase):
    def test_selects_file_size_ratchet_for_tracked_automation_test_and_source_files(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        self.assertIn("test_file_size_ratchet", discovered)

        self.assertEqual(
            run_tests.select_modules_for_paths(
                ["scripts/automation/test_agent_navigation_hygiene.py"],
                discovered,
            ),
            ["test_agent_navigation_hygiene", "test_file_size_ratchet"],
        )
        self.assertEqual(
            run_tests.select_modules_for_paths(
                ["scripts/automation/agent_navigation_hygiene_support.py"],
                discovered,
            ),
            ["test_agent_navigation_hygiene", "test_file_size_ratchet"],
        )
        for path in (
            "editors/vscode/test/extensionRuntime.test.mjs",
            "crates/pqvcs-hosted-net/examples/keep_alive_bench.rs",
            "crates/demo/benches/perf.rs",
            "crates/pqvcs-cli/build.rs",
        ):
            with self.subTest(newly_classified=path):
                self.assertIn(
                    "test_file_size_ratchet",
                    run_tests.select_modules_for_paths([path], discovered),
                )

    def test_omits_file_size_ratchet_for_untracked_paths(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        selected_docs = run_tests.select_modules_for_paths(
            ["README.md", "AGENTS.md"],
            discovered,
        )
        self.assertNotIn("test_file_size_ratchet", selected_docs)
        self.assertEqual(
            selected_docs,
            [
                "test_agent_navigation_hygiene",
                "test_static_guardrail_parity",
                "test_stitch_snapshot",
            ],
        )

        selected_workflow = run_tests.select_modules_for_paths(
            ["README.md", ".github/workflows/privacy-guard.yml"],
            discovered,
        )
        self.assertNotIn("test_file_size_ratchet", selected_workflow)
        self.assertEqual(
            selected_workflow,
            [
                "test_required_checks",
                "test_workflow_concurrency",
            ],
        )

    def test_does_not_fail_open_when_file_size_ratchet_not_in_discovered(self) -> None:
        synthetic_discovered = ["test_one", "test_two"]
        self.assertEqual(
            run_tests.select_modules_for_paths(
                ["scripts/automation/test_one.py"],
                synthetic_discovered,
            ),
            ["test_one"],
        )

    def test_preserves_fail_open_behavior(self) -> None:
        discovered = run_tests.discover_test_modules(AUTOMATION_DIR)
        for paths in (
            [],
            [""],
            ["scripts/automation/run_tests.py"],
            ["scripts/automation/unmapped_helper.py"],
            ["scripts/automation/test_deleted_module.py"],
            ["docs/architecture.md"],
        ):
            with self.subTest(paths=paths):
                self.assertEqual(
                    run_tests.select_modules_for_paths(paths, discovered),
                    discovered,
                )

    def test_runner_cli_paths_stdin_and_failure_reporting_intact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            suite_dir = Path(tmp)
            for name in ("run_tests.py", "run_tests_batching.py", "path_maps.py"):
                shutil.copy2(AUTOMATION_DIR / name, suite_dir / name)
            (suite_dir / "test_one.py").write_text(
                "import unittest\n\n\nclass OneTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (suite_dir / "test_two.py").write_text(
                "import unittest\n\n\nclass TwoTest(unittest.TestCase):\n    def test_fail(self):\n        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )

            targeted = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--paths-stdin", "-j", "2"],
                input="scripts/automation/test_one.py\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(targeted.returncode, 0, targeted.stdout + targeted.stderr)
            self.assertIn("OK", targeted.stderr)
            self.assertIn("Ran 1 test", targeted.stderr)

            printed = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--paths-stdin", "--print-modules"],
                input="scripts/automation/test_one.py\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(printed.returncode, 0, printed.stdout + printed.stderr)
            self.assertEqual(printed.stdout.strip(), "test_one")

            by_modules = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--modules", "test_one", "-j", "2"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(by_modules.returncode, 0, by_modules.stdout + by_modules.stderr)
            self.assertIn("OK", by_modules.stderr)
            self.assertIn("Ran 1 test", by_modules.stderr)

            failing = subprocess.run(
                [sys.executable, str(suite_dir / "run_tests.py"), "--start-method", "spawn", "-j", "2"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(failing.returncode, 0)
            self.assertIn("FAIL: test_fail", failing.stderr)
            self.assertIn("FAILED (failures=1)", failing.stderr)

    def test_path_maps_reexport_and_module_formatting_and_parsing(self) -> None:
        try:
            from scripts.automation import path_maps
        except ModuleNotFoundError:
            import path_maps

        self.assertIs(run_tests.CI_SCOPE_MODULES, path_maps.CI_SCOPE_MODULES)
        self.assertIs(run_tests.GITHOOKS_MODULES, path_maps.GITHOOKS_MODULES)
        self.assertIs(run_tests.EXACT_PATH_MODULES, path_maps.EXACT_PATH_MODULES)
        self.assertIs(run_tests.PREFIX_PATH_MODULES, path_maps.PREFIX_PATH_MODULES)

        discovered = ["test_a", "test_b", "test_c"]
        self.assertEqual(run_tests.format_selected_modules(["test_a"], discovered), "test_a")
        self.assertEqual(run_tests.format_selected_modules(["test_b", "test_a"], discovered), "test_a,test_b")
        self.assertEqual(run_tests.format_selected_modules(discovered, discovered), "all")
        self.assertEqual(run_tests.format_selected_modules([], discovered), "all")
        self.assertEqual(
            run_tests.format_selected_modules(["test_a", "test_b"], discovered, max_length=10),
            "all",
        )

        self.assertEqual(run_tests.parse_modules_arg("test_b,test_a", discovered), ["test_a", "test_b"])
        self.assertEqual(run_tests.parse_modules_arg("all", discovered), discovered)
        self.assertEqual(run_tests.parse_modules_arg("", discovered), discovered)
        self.assertEqual(run_tests.parse_modules_arg("test_a,test_missing", discovered), discovered)


if __name__ == "__main__":
    unittest.main()
