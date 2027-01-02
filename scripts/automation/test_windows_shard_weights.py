import json
import math
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from scripts import update_windows_shard_weights as _update_windows_shard_weights
from scripts.automation.test_workflow_permissions import extract_job_permissions

ROOT = Path(__file__).resolve().parents[2]
UPDATE_SCRIPT = ROOT / "scripts" / "update-windows-shard-weights.py"
WEIGHTS_MANIFEST = ROOT / ".config" / "windows-shard-weights.json"
LINUX_WEIGHTS_MANIFEST = ROOT / ".config" / "linux-shard-weights.json"
MACOS_WEIGHTS_MANIFEST = ROOT / ".config" / "macos-shard-weights.json"
REFRESH_WORKFLOW = ROOT / ".github" / "workflows" / "refresh-windows-shard-weights.yml"


def _load_update_module():
    return _update_windows_shard_weights


class WindowsShardWeightsManifestTest(unittest.TestCase):
    def _load_and_validate_manifest(self, manifest_path: Path, max_shard: int) -> dict:
        self.assertTrue(manifest_path.is_file(), f"Missing {manifest_path}")
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema_version"), 1)
        default_weight = data.get("default_weight_secs")
        self.assertIsInstance(default_weight, (int, float))
        self.assertGreater(default_weight, 0.0)
        overhead = data.get("shard_overhead_secs")
        self.assertIsInstance(overhead, dict)
        for shard_key, secs in overhead.items():
            self.assertTrue(shard_key.isdigit() and 1 <= int(shard_key) <= max_shard, shard_key)
            self.assertIsInstance(secs, (int, float))
            self.assertTrue(math.isfinite(secs) and secs >= 0.0)
        for section in ("module_weights_secs", "test_weights_secs"):
            entries = data.get(section)
            self.assertIsInstance(entries, dict)
            self.assertGreater(len(entries), 0, f"{section} should not be empty")
            for key, secs in entries.items():
                self.assertIsInstance(key, str)
                self.assertIn("::", key)
                self.assertIsInstance(secs, (int, float))
                self.assertTrue(math.isfinite(secs) and secs > 0.0)
        return data

    def test_checked_in_manifest_schema_is_valid(self) -> None:
        data = self._load_and_validate_manifest(WEIGHTS_MANIFEST, max_shard=8)
        m7_overhead = data.get("m7_probe_overhead_secs")
        self.assertIsInstance(m7_overhead, (int, float))
        self.assertTrue(math.isfinite(m7_overhead) and m7_overhead >= 0.0)
        self.assertEqual(m7_overhead, 9.0)
        overhead = data["shard_overhead_secs"]
        self.assertIn("1", overhead)
        self.assertEqual(overhead["1"], 0.0)

        mod = _load_update_module()
        self.assertEqual(mod.DEFAULT_SHARD_OVERHEAD_SECS, {"1": 0.0})
        self.assertEqual(mod.DEFAULT_M7_PROBE_OVERHEAD_SECS, 9.0)

        module_weights = data["module_weights_secs"]
        test_weights = data["test_weights_secs"]
        for key in (
            "pqvcs-server-sim::sim_kernel::m6_export",
            "pqvcs-server-sim::sim_kernel::m6_journey",
            "pqvcs-server-sim::sim_kernel::m6_pilot",
        ):
            if key in module_weights:
                self.assertLess(module_weights[key], 25.0, f"{key} must not retain hardcoded 25.0s phantom weight")
            self.assertTrue(
                any(test_key.startswith(f"{key}::") for test_key in test_weights),
                f"{key} must retain calibrated per-test weights",
            )

        for phantom_module in ("at15_floor_custody", "at09_group_hwm"):
            self.assertNotIn(f"pqvcs-server-sim::{phantom_module}", module_weights)
            for key, secs in module_weights.items():
                if key.endswith(f"::{phantom_module}"):
                    self.assertLess(secs, 5.0, f"{key} must not retain phantom 15.0s weight")

        self.assertNotIn("pqvcs-cli::git::import::tests", module_weights)
        self.assertTrue(
            any(key.startswith("pqvcs-cli-git::") for key in module_weights),
            "Extracted crate pqvcs-cli-git must have calibrated module weights",
        )
        self.assertTrue(
            any(key.startswith("pqvcs-cli-git::") for key in test_weights),
            "Extracted crate pqvcs-cli-git must have calibrated test weights",
        )

        self.assertNotIn("pqvcs-kernel::integration::prop_store", module_weights)
        self.assertFalse(
            any(
                key.startswith(
                    (
                        "pqvcs-kernel::integration::prop_store::",
                        "pqvcs-kernel::unit_core::store_fs::",
                        "pqvcs-kernel::unit_core::store_pack_cache::",
                    )
                )
                for key in test_weights
            ),
            "Moved pqvcs-kernel storage tests must not remain orphaned under pqvcs-kernel",
        )
        self.assertTrue(
            any(key.startswith("pqvcs-kernel-store::") for key in module_weights),
            "Extracted crate pqvcs-kernel-store must have calibrated module weights",
        )
        self.assertTrue(
            any(key.startswith("pqvcs-kernel-store::") for key in test_weights),
            "Extracted crate pqvcs-kernel-store must have calibrated test weights",
        )
        self.assertIn(
            "pqvcs-kernel-store::unit::prop_store::prop_6_store_round_trip_and_idempotence",
            test_weights,
        )

        bench_prefix = "pqvcs-bench::integration::harness_integration"
        if bench_prefix in module_weights:
            self.assertLess(
                module_weights[bench_prefix],
                30.0,
                f"{bench_prefix} must not retain phantom >30s weight",
            )
        for key, secs in test_weights.items():
            if key.startswith(f"{bench_prefix}::"):
                self.assertLess(secs, 30.0, f"{key} must not retain phantom >30s weight")

    def test_checked_in_linux_manifest_schema_is_valid(self) -> None:
        data = self._load_and_validate_manifest(LINUX_WEIGHTS_MANIFEST, max_shard=4)
        self.assertNotIn("m7_probe_overhead_secs", data)
        overhead = data["shard_overhead_secs"]
        self.assertIn("1", overhead)
        self.assertGreater(overhead["1"], 0.0)
        self.assertEqual(_load_update_module().DEFAULT_LINUX_SHARD_OVERHEAD_SECS, {"1": 1.0})
        self.assertGreater(len(data["module_weights_secs"]), 50)
        self.assertGreater(len(data["test_weights_secs"]), 100)
        for prefix in ("pqvcs-cli-git::", "pqvcs-kernel-store::", "pqvcs-server-sim::"):
            self.assertTrue(any(key.startswith(prefix) for key in data["test_weights_secs"]), prefix)

    def test_linux_and_macos_manifests_are_not_scaled_windows_clones(self) -> None:
        mod = _load_update_module()
        win_tests = json.loads(WEIGHTS_MANIFEST.read_text(encoding="utf-8"))["test_weights_secs"]
        for platform, path in (("linux", LINUX_WEIGHTS_MANIFEST), ("macos", MACOS_WEIGHTS_MANIFEST)):
            with self.subTest(platform=platform):
                data = self._load_and_validate_manifest(path, max_shard=4)
                violation = mod.find_scaled_clone_violation(data["test_weights_secs"], win_tests)
                self.assertIsNone(violation, f"{path.name}: {violation}")
                provenance = data.get("provenance")
                self.assertIsInstance(provenance, dict, f"{path.name} missing provenance metadata")
                self.assertEqual(provenance.get("platform"), platform)
                self.assertIsInstance(provenance.get("junit_file_count"), int)
                self.assertGreater(provenance["junit_file_count"], 0)
                self.assertIsInstance(provenance.get("testcase_record_count"), int)
                self.assertGreater(provenance["testcase_record_count"], 0)

    def test_scaled_clone_guard_rejects_synthetic_scaled_fixtures(self) -> None:
        mod = _load_update_module()
        win_tests = {f"crate::bin::mod::t_{idx}": round(1.0 + idx * 0.73, 3) for idx in range(40)}
        exact_quarter = {key: round(val * 0.25, 3) for key, val in win_tests.items()}
        jittered_quarter = {
            key: round(val * (0.25 + (0.002 if idx % 2 == 0 else -0.002)), 3)
            for idx, (key, val) in enumerate(win_tests.items())
        }
        native_like = {
            key: round(val * (0.04 + ((idx * 17) % 31) * 0.015), 3)
            for idx, (key, val) in enumerate(win_tests.items())
        }

        exact_err = mod.find_scaled_clone_violation(exact_quarter, win_tests)
        self.assertIsNotNone(exact_err)
        self.assertIn("constant factor", exact_err)
        self.assertIn("0.2500", exact_err)

        jitter_err = mod.find_scaled_clone_violation(jittered_quarter, win_tests)
        self.assertIsNotNone(jitter_err)
        self.assertIn("constant factor", jitter_err)

        self.assertIsNone(mod.find_scaled_clone_violation(native_like, win_tests))


class UpdateWindowsShardWeightsScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _run_update(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(UPDATE_SCRIPT), *args], capture_output=True, text=True)

    def _write_junit(self, rel_path: str, xml_body: str) -> Path:
        path = self.tmp_root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(xml_body).strip() + "\n", encoding="utf-8")
        return path

    def test_parses_directory_aggregates_median_and_preserves_overhead(self) -> None:
        junit_dir = self.tmp_root / "junits"
        self._write_junit(
            "junits/run1/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="3" failures="0" errors="0" time="70.0">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="3">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="60.0" />
                <testcase name="prop_git_export::fast_case" classname="pqvcs-cli::cli_git_integration" time="0.10" />
                <testcase name="prop_git_export::ignored_case" classname="pqvcs-cli::cli_git_integration" time="99.0">
                  <skipped message="ignored" />
                </testcase>
              </testsuite>
            </testsuites>
            """,
        )
        self._write_junit(
            "junits/run2/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="2" failures="0" errors="0" time="72.0">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="2">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="68.0" />
                <testcase name="prop_git_export::fast_case" classname="pqvcs-cli::cli_git_integration" time="0.20" />
              </testsuite>
              <testsuite name="pqvcs-server-sim::sim_kernel" tests="1">
                <testcase name="m6_journey::m6_journey_offline_bundle" classname="pqvcs-server-sim::sim_kernel" time="24.5" />
              </testsuite>
            </testsuites>
            """,
        )
        self._write_junit(
            "junits/run3/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="1" failures="0" errors="0" time="66.0">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="1">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="66.0" />
              </testsuite>
            </testsuites>
            """,
        )

        out_path = self.tmp_root / "out" / "windows-shard-weights.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps({"schema_version": 1, "shard_overhead_secs": {"1": 18.5}}),
            encoding="utf-8",
        )

        proc = self._run_update(str(junit_dir), "--output", str(out_path))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["default_weight_secs"], 0.25)
        self.assertEqual(manifest["shard_overhead_secs"], {"1": 18.5})

        test_weights = manifest["test_weights_secs"]
        # Median of [60.0, 68.0, 66.0] is 66.0.
        self.assertEqual(
            test_weights["pqvcs-cli::cli_git_integration::prop_git_export::exported_history_is_what_git_expects_shard_0"],
            66.0,
        )
        self.assertEqual(
            test_weights["pqvcs-server-sim::sim_kernel::m6_journey::m6_journey_offline_bundle"],
            24.5,
        )
        # Fast helpers under weighted modules receive explicit overrides; skipped testcases stay omitted.
        self.assertEqual(
            test_weights["pqvcs-cli::cli_git_integration::prop_git_export::fast_case"],
            0.15,
        )
        self.assertNotIn("pqvcs-cli::cli_git_integration::prop_git_export::ignored_case", test_weights)

        module_weights = manifest["module_weights_secs"]
        self.assertIn("pqvcs-cli::cli_git_integration::prop_git_export", module_weights)
        self.assertEqual(
            module_weights["pqvcs-server-sim::sim_kernel::m6_journey"],
            24.5,
        )

    def test_dry_run_and_shard_overhead_override(self) -> None:
        xml_path = self._write_junit(
            "junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuite name="pqvcs-cli::cli_git_integration" tests="1">
              <testcase name="cli_git_import::large_repo" classname="pqvcs-cli::cli_git_integration" time="12.345" />
            </testsuite>
            """,
        )
        out_path = self.tmp_root / "should-not-exist.json"
        proc = self._run_update(str(xml_path), "--output", str(out_path), "--shard-overhead", "1=20.0", "--dry-run")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(out_path.exists())
        self.assertIn("Dry run:", proc.stdout)

        mod = _load_update_module()
        records = mod.parse_junit_xml(xml_path)
        self.assertEqual(
            records,
            [("pqvcs-cli::cli_git_integration", "cli_git_import::large_repo", 12.345)],
        )

    def test_m7_probe_overhead_backward_compat_override_and_drift_threshold(self) -> None:
        xml_path = self._write_junit(
            "junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuite name="pqvcs-cli::cli_core_integration" tests="2">
              <testcase name="prop_git_export::shard_0" classname="pqvcs-cli::cli_core_integration" time="72.5" />
              <testcase name="prop_git_index::shard_0" classname="pqvcs-cli::cli_core_integration" time="61.0" />
            </testsuite>
            """,
        )
        # Legacy schema_version=1 manifest without m7_probe_overhead_secs loads safely.
        out_path = self.tmp_root / "legacy-weights.json"
        out_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-cli::cli_core_integration::prop_git_export": 70.0,
                        "pqvcs-cli::cli_core_integration::prop_git_index": 60.0,
                    },
                    "test_weights_secs": {
                        "pqvcs-cli::cli_core_integration::prop_git_export::shard_0": 65.0,
                        "pqvcs-cli::cli_core_integration::prop_git_index::shard_0": 60.0,
                    },
                }
            ),
            encoding="utf-8",
        )
        drift_report = self.tmp_root / "drift.json"
        proc = self._run_update(
            str(xml_path), "--output", str(out_path), "--drift-threshold-secs", "5.0", "--drift-report", str(drift_report)
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["m7_probe_overhead_secs"], 9.0)

        drift = json.loads(drift_report.read_text(encoding="utf-8"))
        self.assertEqual(drift["max_abs_delta_secs"], 7.5)
        self.assertTrue(drift["drift_exceeded"])

        # Re-running with identical JUnit data produces 0.0s drift (below threshold).
        proc2 = self._run_update(
            str(xml_path),
            "--output",
            str(out_path),
            "--m7-probe-overhead",
            "9.5",
            "--drift-threshold-secs",
            "5.0",
            "--drift-report",
            str(drift_report),
        )
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        manifest2 = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest2["m7_probe_overhead_secs"], 9.5)
        drift2 = json.loads(drift_report.read_text(encoding="utf-8"))
        self.assertEqual(drift2["max_abs_delta_secs"], 0.0)
        self.assertFalse(drift2["drift_exceeded"])

    def test_skips_failed_and_errored_testcases_by_default_and_allows_opt_in(self) -> None:
        junit_dir = self.tmp_root / "flaky_junits"
        self._write_junit(
            "flaky_junits/run1/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="3" failures="1" errors="1" time="400.0">
              <testsuite name="pqvcs-cli::backend_integration" tests="3">
                <testcase name="backend_agent_timeout_revert::flaky_case" classname="pqvcs-cli::backend_integration" time="1.2">
                  <failure message="assertion failed">timed out</failure>
                </testcase>
                <testcase name="backend_agent_timeout_revert::errored_case" classname="pqvcs-cli::backend_integration" time="300.0">
                  <error message="runner aborted">aborted</error>
                </testcase>
                <testcase name="backend_agent_timeout_revert::passing_case" classname="pqvcs-cli::backend_integration" time="4.5" />
              </testsuite>
            </testsuites>
            """,
        )
        self._write_junit(
            "flaky_junits/run2/shard-1.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="2" failures="0" errors="0" time="12.0">
              <testsuite name="pqvcs-cli::backend_integration" tests="2">
                <testcase name="backend_agent_timeout_revert::flaky_case" classname="pqvcs-cli::backend_integration" time="8.0" />
                <testcase name="backend_agent_timeout_revert::passing_case" classname="pqvcs-cli::backend_integration" time="4.5" />
              </testsuite>
            </testsuites>
            """,
        )

        mod = _load_update_module()
        run1_path = junit_dir / "run1" / "shard-1.xml"
        self.assertEqual(
            mod.parse_junit_xml(run1_path),
            [("pqvcs-cli::backend_integration", "backend_agent_timeout_revert::passing_case", 4.5)],
        )
        self.assertEqual(
            len(mod.parse_junit_xml(run1_path, skip_failed=False)),
            3,
        )

        out_skip = self.tmp_root / "out-skip.json"
        proc_skip = self._run_update(str(junit_dir), "--output", str(out_skip))
        self.assertEqual(proc_skip.returncode, 0, proc_skip.stdout + proc_skip.stderr)
        manifest_skip = json.loads(out_skip.read_text(encoding="utf-8"))
        # Failed 1.2s run is skipped, leaving only the passing 8.0s run.
        self.assertEqual(
            manifest_skip["test_weights_secs"][
                "pqvcs-cli::backend_integration::backend_agent_timeout_revert::flaky_case"
            ],
            8.0,
        )
        # Errored 300.0s testcase is omitted completely.
        self.assertNotIn(
            "pqvcs-cli::backend_integration::backend_agent_timeout_revert::errored_case",
            manifest_skip["test_weights_secs"],
        )

        out_include = self.tmp_root / "out-include.json"
        proc_include = self._run_update(str(junit_dir), "--output", str(out_include), "--no-skip-failed")
        self.assertEqual(proc_include.returncode, 0, proc_include.stdout + proc_include.stderr)
        manifest_include = json.loads(out_include.read_text(encoding="utf-8"))
        # Median of [1.2, 8.0] is 4.6 when failed runs are explicitly included.
        self.assertEqual(
            manifest_include["test_weights_secs"][
                "pqvcs-cli::backend_integration::backend_agent_timeout_revert::flaky_case"
            ],
            4.6,
        )
        self.assertEqual(
            manifest_include["test_weights_secs"][
                "pqvcs-cli::backend_integration::backend_agent_timeout_revert::errored_case"
            ],
            300.0,
        )

    def test_scheduled_refresh_workflow_contract(self) -> None:
        self.assertTrue(REFRESH_WORKFLOW.is_file(), f"Missing {REFRESH_WORKFLOW}")
        text = REFRESH_WORKFLOW.read_text(encoding="utf-8")
        for needle in (
            "schedule:",
            "cron: '37 6 * * *'",
            "workflow_dispatch:",
            "default: '3'",
            "MAX_RUNS: ${{ inputs.max_runs || '3' }}",
            'select(.conclusion == "success" or .conclusion == "failure")',
            "^windows-shard-junit-[1-8]$",
            "windows-shard-junit-*",
            "scripts/update-windows-shard-weights.py",
            "--skip-failed",
            "--drift-threshold-secs",
            "steps.refresh.outputs.drift_exceeded == 'true'",
            "needs: [refresh, refresh_linux, refresh_macos]",
            "actions/create-github-app-token@",
            "SHARD_WEIGHTS_APP_ID",
            "SHARD_WEIGHTS_APP_PRIVATE_KEY",
            "permission-contents: write",
            "permission-pull-requests: write",
            "scripts/automation/publish_shard_weights_pr.py",
            "--branch chore/refresh-shard-weights",
            "--artifact-name shard-weights-refresh",
            "actions/upload-artifact@",
            "actions/download-artifact@",
            "steps.publish.outputs.fallback_artifacts == 'true'",
            "Alert and fail on consolidated PR publication fallback",
            "::error title=Shard weights PR publication fallback::",
            "fallback_alert:",
            "scripts/automation/shard_weights_fallback_issue.py",
        ):
            self.assertIn(needle, text)
        self.assertNotIn("cron: '37 6 * * 1'", text)
        self.assertNotIn("MAX_RUNS: ${{ inputs.max_runs || '8' }}", text)
        for job_name in ("refresh", "refresh_linux", "refresh_macos"):
            self.assertEqual(
                extract_job_permissions(text, job_name),
                {"actions: read", "contents: read"},
            )
        self.assertEqual(
            extract_job_permissions(text, "publish"),
            {"contents: write", "pull-requests: write"},
        )
        self.assertEqual(
            extract_job_permissions(text, "fallback_alert"),
            {"contents: read", "issues: write"},
        )

    def test_macos_platform_mode_generates_manifest_and_preserves_shard_overhead(self) -> None:
        junit_dir = self.tmp_root / "macos_junits"
        self._write_junit(
            "macos_junits/macos-shard-junit-1/junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="2" failures="0" errors="0" time="12.5">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="2">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="11.2" />
                <testcase name="prop_git_export::tiny_case" classname="pqvcs-cli::cli_git_integration" time="0.05" />
              </testsuite>
            </testsuites>
            """,
        )
        self._write_junit(
            "macos_junits/macos-shard-junit-4/junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="1" failures="0" errors="0" time="3.4">
              <testsuite name="pqvcs-cli-git::unit" tests="1">
                <testcase name="git_import::roundtrip" classname="pqvcs-cli-git::unit" time="1.8" />
              </testsuite>
            </testsuites>
            """,
        )

        out_path = self.tmp_root / "macos-shard-weights.json"
        proc = self._run_update(str(junit_dir), "--platform", "macos", "--output", str(out_path))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["default_weight_secs"], 0.05)
        self.assertEqual(manifest["shard_overhead_secs"], {"4": 12.0})
        self.assertNotIn("m7_probe_overhead_secs", manifest)
        self.assertEqual(
            manifest["provenance"],
            {"platform": "macos", "junit_file_count": 2, "testcase_record_count": 3},
        )
        self.assertEqual(
            manifest["test_weights_secs"][
                "pqvcs-cli::cli_git_integration::prop_git_export::exported_history_is_what_git_expects_shard_0"
            ],
            11.2,
        )
        self.assertEqual(
            manifest["test_weights_secs"]["pqvcs-cli-git::unit::git_import::roundtrip"],
            1.8,
        )
        self.assertEqual(
            manifest["test_weights_secs"]["pqvcs-cli::cli_git_integration::prop_git_export::tiny_case"],
            0.05,
        )
        self.assertIn("pqvcs-cli-git::unit::git_import", manifest["module_weights_secs"])

        # Re-running preserves custom shard_overhead_secs from existing macOS manifest.
        manifest["shard_overhead_secs"] = {"4": 13.5}
        out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        proc2 = self._run_update(str(junit_dir), "--platform", "macos", "--output", str(out_path))
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        manifest2 = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest2["shard_overhead_secs"], {"4": 13.5})
        self.assertNotIn("m7_probe_overhead_secs", manifest2)

    def test_linux_platform_mode_generates_manifest_with_linux_defaults(self) -> None:
        junit_dir = self.tmp_root / "linux_junits"
        self._write_junit(
            "linux_junits/linux-shard-junit-1/junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="2" failures="0" errors="0" time="10.0">
              <testsuite name="pqvcs-cli::cli_git_integration" tests="2">
                <testcase name="prop_git_export::exported_history_is_what_git_expects_shard_0" classname="pqvcs-cli::cli_git_integration" time="8.4" />
                <testcase name="prop_git_export::tiny_case" classname="pqvcs-cli::cli_git_integration" time="0.08" />
              </testsuite>
            </testsuites>
            """,
        )
        self._write_junit(
            "linux_junits/linux-shard-junit-4/junit.xml",
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="nextest-run" tests="1" failures="0" errors="0" time="2.0">
              <testsuite name="pqvcs-server-sim::sim_kernel" tests="1">
                <testcase name="m6_journey::m6_journey_offline_bundle" classname="pqvcs-server-sim::sim_kernel" time="1.25" />
              </testsuite>
            </testsuites>
            """,
        )

        out_path = self.tmp_root / "linux-shard-weights.json"
        proc = self._run_update(str(junit_dir), "--platform", "linux", "--output", str(out_path))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["default_weight_secs"], 0.05)
        self.assertEqual(manifest["shard_overhead_secs"], {"1": 1.0})
        self.assertNotIn("m7_probe_overhead_secs", manifest)
        self.assertEqual(
            manifest["provenance"],
            {"platform": "linux", "junit_file_count": 2, "testcase_record_count": 3},
        )
        self.assertEqual(
            manifest["test_weights_secs"][
                "pqvcs-cli::cli_git_integration::prop_git_export::exported_history_is_what_git_expects_shard_0"
            ],
            8.4,
        )
        self.assertEqual(
            manifest["test_weights_secs"]["pqvcs-server-sim::sim_kernel::m6_journey::m6_journey_offline_bundle"],
            1.25,
        )
        self.assertEqual(
            manifest["test_weights_secs"]["pqvcs-cli::cli_git_integration::prop_git_export::tiny_case"],
            0.08,
        )
        self.assertIn("pqvcs-server-sim::sim_kernel::m6_journey", manifest["module_weights_secs"])

        # Re-running preserves custom shard_overhead_secs from existing Linux manifest.
        manifest["shard_overhead_secs"] = {"2": 3.5}
        out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        proc2 = self._run_update(str(junit_dir), "--platform", "linux", "--output", str(out_path))
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        manifest2 = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest2["shard_overhead_secs"], {"2": 3.5})
        self.assertNotIn("m7_probe_overhead_secs", manifest2)

    def _assert_scheduled_refresh_platform_contract(self, platform: str) -> str:
        self.assertTrue(REFRESH_WORKFLOW.is_file(), f"Missing {REFRESH_WORKFLOW}")
        text = REFRESH_WORKFLOW.read_text(encoding="utf-8")
        for needle in (
            f"refresh_{platform}:", f"^{platform}-shard-junit-[1-4]$", f"{platform}-shard-junit-*",
            f"--platform {platform}", f"--output .config/{platform}-shard-weights.json",
            "-type f -name '*.xml' -print -quit",
            f"{platform}-shard-weights-candidate",
        ):
            self.assertIn(needle, text)
        self.assertNotIn(f"chore/refresh-{platform}-shard-weights", text)
        return text

    def test_scheduled_refresh_workflow_linux_contract(self) -> None:
        text = self._assert_scheduled_refresh_platform_contract("linux")
        self.assertEqual(text.count("actions/create-github-app-token@"), 1)
        self.assertEqual(text.count("scripts/automation/publish_shard_weights_pr.py"), 1)
        self.assertEqual(text.count("actions/download-artifact@"), 3)
        self.assertEqual(text.count("actions/upload-artifact@"), 4)

    def test_scheduled_refresh_workflow_macos_contract(self) -> None:
        self._assert_scheduled_refresh_platform_contract("macos")

    def test_nested_module_prefixes_are_aggregated_without_top_level_dilution(self) -> None:
        mod = _load_update_module()
        records = [
            # Many fast tests in top-level `unit` dilute `unit` below 0.5s,
            # while nested `unit::appliance_siem_forwarder_perf` stays heavy.
            ("pqvcs-hosted-service::integration", "unit::fast_a", 0.05),
            ("pqvcs-hosted-service::integration", "unit::fast_b", 0.06),
            ("pqvcs-hosted-service::integration", "unit::fast_c", 0.07),
            ("pqvcs-hosted-service::integration", "unit::fast_d", 0.08),
            ("pqvcs-hosted-service::integration", "unit::fast_e", 0.09),
            ("pqvcs-hosted-service::integration", "unit::appliance_siem_forwarder_perf::burst_1", 4.2),
            ("pqvcs-hosted-service::integration", "unit::appliance_siem_forwarder_perf::burst_2", 6.4),
            # Deeper 4-level nesting under commands::log::git_tests::v3_cache_tests.
            ("pqvcs-cli::unit", "commands::fast_help", 0.02),
            ("pqvcs-cli::unit", "commands::fast_status", 0.03),
            ("pqvcs-cli::unit", "commands::log::fast_fmt", 0.04),
            ("pqvcs-cli::unit", "commands::log::git_tests::fast_lookup", 0.05),
            ("pqvcs-cli::unit", "commands::log::git_tests::v3_cache_tests::cold_cache", 3.5),
            ("pqvcs-cli::unit", "commands::log::git_tests::v3_cache_tests::warm_cache", 5.5),
            # Additional nested submodules.
            ("pqvcs-kernel-store::unit", "store_pack::fast_header", 0.02),
            ("pqvcs-kernel-store::unit", "store_pack::fast_index", 0.03),
            ("pqvcs-kernel-store::unit", "store_pack::fast_footer", 0.04),
            ("pqvcs-kernel-store::unit", "store_pack::locality::pack_locality_scan", 2.8),
            ("pqvcs-cli::unit", "rehearse::fast_plan", 0.03),
            ("pqvcs-cli::unit", "rehearse::fast_parse", 0.04),
            ("pqvcs-cli::unit", "rehearse::fast_render", 0.05),
            ("pqvcs-cli::unit", "rehearse::saved_tests::replay_saved", 3.1),
        ]

        manifest = mod.build_weights_manifest(records)
        module_weights = manifest["module_weights_secs"]
        test_weights = manifest["test_weights_secs"]

        self.assertNotIn("pqvcs-hosted-service::integration::unit", module_weights)
        self.assertEqual(
            module_weights["pqvcs-hosted-service::integration::unit::appliance_siem_forwarder_perf"],
            5.3,
        )
        self.assertNotIn("pqvcs-cli::unit::commands", module_weights)
        self.assertEqual(
            module_weights["pqvcs-cli::unit::commands::log::git_tests::v3_cache_tests"],
            4.5,
        )
        self.assertNotIn("pqvcs-kernel-store::unit::store_pack", module_weights)
        self.assertEqual(
            module_weights["pqvcs-kernel-store::unit::store_pack::locality"],
            2.8,
        )
        self.assertNotIn("pqvcs-cli::unit::rehearse", module_weights)
        self.assertEqual(
            module_weights["pqvcs-cli::unit::rehearse::saved_tests"],
            3.1,
        )
        # Fast tests in unweighted modules stay omitted.
        self.assertNotIn("pqvcs-hosted-service::integration::unit::fast_a", test_weights)
        self.assertNotIn("pqvcs-cli::unit::commands::fast_help", test_weights)

    def test_selective_fast_test_overrides_for_weighted_ancestors_and_fast_module_omission(self) -> None:
        mod = _load_update_module()
        records = [
            # Heavy module with a fast direct helper and a fast test under a fast child submodule.
            ("pqvcs-cli::cli_git_integration", "prop_git_export::heavy_a", 30.0),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::heavy_b", 40.0),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::heavy_c", 50.0),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::fast_helper", 0.042),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::helpers::tiny_check", 0.015),
            # Fast module with no heavy ancestors.
            ("pqvcs-cli::cli_core_integration", "fast_mod::sub::quick_one", 0.05),
            ("pqvcs-cli::cli_core_integration", "fast_mod::sub::quick_two", 0.12),
            # Top-level fast test without any module prefix.
            ("pqvcs-cli::cli_core_integration", "bare_fast_test", 0.08),
        ]

        manifest = mod.build_weights_manifest(records)
        module_weights = manifest["module_weights_secs"]
        test_weights = manifest["test_weights_secs"]

        self.assertEqual(module_weights["pqvcs-cli::cli_git_integration::prop_git_export"], 30.0)
        self.assertNotIn("pqvcs-cli::cli_git_integration::prop_git_export::helpers", module_weights)
        self.assertNotIn("pqvcs-cli::cli_core_integration::fast_mod", module_weights)
        self.assertNotIn("pqvcs-cli::cli_core_integration::fast_mod::sub", module_weights)

        # Direct fast helper AND fast test with weighted grandparent both receive explicit overrides.
        self.assertEqual(test_weights["pqvcs-cli::cli_git_integration::prop_git_export::fast_helper"], 0.042)
        self.assertEqual(test_weights["pqvcs-cli::cli_git_integration::prop_git_export::helpers::tiny_check"], 0.015)

        # Fast tests with no weighted ancestor remain omitted for manifest compactness.
        self.assertNotIn("pqvcs-cli::cli_core_integration::fast_mod::sub::quick_one", test_weights)
        self.assertNotIn("pqvcs-cli::cli_core_integration::fast_mod::sub::quick_two", test_weights)
        self.assertNotIn("pqvcs-cli::cli_core_integration::bare_fast_test", test_weights)

    def test_emitted_weights_clamped_to_positive_millisecond_floor(self) -> None:
        mod = _load_update_module()
        records = [
            ("pqvcs-cli::cli_git_integration", "prop_git_export::heavy_a", 20.0),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::heavy_b", 25.0),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::heavy_c", 30.0),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::zero_sec_helper", 0.0),
            ("pqvcs-cli::cli_git_integration", "prop_git_export::sub_ms_helper", 0.0004),
            ("pqvcs-cli::cli_core_integration", "zero_mod::zero_case", 0.0),
        ]

        manifest = mod.build_weights_manifest(records)
        test_weights = manifest["test_weights_secs"]
        self.assertEqual(test_weights["pqvcs-cli::cli_git_integration::prop_git_export::zero_sec_helper"], 0.001)
        self.assertEqual(test_weights["pqvcs-cli::cli_git_integration::prop_git_export::sub_ms_helper"], 0.001)
        self.assertNotIn("pqvcs-cli::cli_core_integration::zero_mod::zero_case", test_weights)

        # Even with min_module_weight_secs=0.0, emitted module weights stay strictly positive.
        manifest_zero_thresh = mod.build_weights_manifest(
            records,
            min_test_weight_secs=0.0,
            min_module_weight_secs=0.0,
        )
        self.assertEqual(
            manifest_zero_thresh["module_weights_secs"]["pqvcs-cli::cli_core_integration::zero_mod"],
            0.001,
        )
        for section in ("module_weights_secs", "test_weights_secs"):
            for key, secs in manifest_zero_thresh[section].items():
                self.assertTrue(math.isfinite(secs) and secs >= 0.001, f"{section}[{key}]={secs!r}")


if __name__ == "__main__":
    unittest.main()
