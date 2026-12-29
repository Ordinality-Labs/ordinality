"""Tests for automation module selection on mixed paths."""

from __future__ import annotations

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

        # Allowlisted site/* paths alongside mapped paths must not spuriously add workflow contracts.
        selected_site_plus_agents = run_tests.select_modules_for_paths(
            ["AGENTS.md", "site/build.mjs"],
            discovered,
        )
        self.assertEqual(
            selected_site_plus_agents,
            ["test_agent_navigation_hygiene", "test_site_audit", "test_stitch_snapshot"],
        )

        # Crate paths alongside mapped paths must not spuriously add workflow contracts.
        selected_crate_plus_agents = run_tests.select_modules_for_paths(
            ["AGENTS.md", "crates/pqvcs-cli/src/main.rs"],
            discovered,
        )
        self.assertNotIn("test_ci_scope_workflow_contracts", selected_crate_plus_agents)
        self.assertIn("test_agent_navigation_hygiene", selected_crate_plus_agents)
