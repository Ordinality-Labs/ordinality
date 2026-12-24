import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"


class CiScopeWorkerPlanMixin:
    def _run_worker_plan(self, paths_text: str) -> list[str]:
        proc = subprocess.run(
            [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT), "--worker-plan"],
            input=paths_text,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        return [line.rstrip("\r") for line in proc.stdout.splitlines()]

    def test_worker_plan_scoped_crate_and_allowlist_files(self) -> None:
        # 1. Scoped single-crate edit + non-Rust allowlist file outside fault/no_default closures.
        scoped_lines = self._run_worker_plan(
            "./crates/pqvcs-server-ops/src/lib.rs\n"
            "crates/pqvcs-server-ops/src/lib.rs\n"
            "README.md\n"
        )
        self.assertIn("fault=false", scoped_lines)
        self.assertIn("no_default=false", scoped_lines)
        self.assertIn("e5=true", scoped_lines)
        self.assertIn("FAIL_CLOSED=0", scoped_lines)
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-server-ops"],
        )
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("EXISTING=")],
            ["EXISTING=README.md", "EXISTING=crates/pqvcs-server-ops/src/lib.rs"],
        )
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("WILDCARD=")],
            ["WILDCARD=crates/pqvcs-server-ops/src/lib.rs"],
        )

        # 2. Scoped edit inside fault and no_default closures.
        kernel_lines = self._run_worker_plan("crates/pqvcs-kernel/src/lib.rs\n")
        self.assertIn("fault=true", kernel_lines)
        self.assertIn("no_default=true", kernel_lines)
        self.assertIn("e5=false", kernel_lines)
        self.assertIn("FAIL_CLOSED=0", kernel_lines)
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-kernel"],
        )
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("EXISTING=")],
            ["EXISTING=crates/pqvcs-kernel/src/lib.rs"],
        )
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("WILDCARD=")],
            ["WILDCARD=crates/pqvcs-kernel/src/lib.rs"],
        )

    def test_worker_plan_deleted_file_keeps_crate_without_existing_or_wildcard(self) -> None:
        deleted_lines = self._run_worker_plan(
            "crates/pqvcs-server-ops/src/deleted_file_does_not_exist.rs\n"
        )
        self.assertIn("fault=false", deleted_lines)
        self.assertIn("no_default=false", deleted_lines)
        self.assertIn("FAIL_CLOSED=0", deleted_lines)
        self.assertEqual(
            [ln for ln in deleted_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-server-ops"],
        )
        self.assertEqual([ln for ln in deleted_lines if ln.startswith("EXISTING=")], [])
        self.assertEqual([ln for ln in deleted_lines if ln.startswith("WILDCARD=")], [])

    def test_worker_plan_fail_closed_inputs(self) -> None:
        for label, payload in (
            ("empty", ""),
            ("fail_closed_pattern", "Cargo.toml\n"),
            ("unknown_path", "unclassified/top_level_file.txt\n"),
            ("unknown_crate", "crates/does-not-exist/src/lib.rs\n"),
        ):
            with self.subTest(case=label):
                fc_lines = self._run_worker_plan(payload)
                self.assertIn("fault=true", fc_lines)
                self.assertIn("no_default=true", fc_lines)
                self.assertIn("e5=true", fc_lines)
                self.assertIn("FAIL_CLOSED=1", fc_lines)
                self.assertEqual([ln for ln in fc_lines if ln.startswith("CRATE=")], [])
                self.assertEqual([ln for ln in fc_lines if ln.startswith("EXISTING=")], [])
                self.assertEqual([ln for ln in fc_lines if ln.startswith("WILDCARD=")], [])
