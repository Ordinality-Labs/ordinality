import json
import re
import shutil
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckPs1PartitionerModelingMixin:
    def test_check_ps1_couples_group_and_global_slots_passes_runner_threads_and_models_m7_probe(
        self,
    ) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn("function Test-RequiresM7OfflineProbe", text)
        self.assertIn("function Resolve-WindowsShardRunnerThreads", text)
        self.assertIn("m7_probe_overhead_secs", text)
        self.assertIn("$shardHasM7Probe = [bool[]]::new($shardCount + 1)", text)
        self.assertIn(
            "$startTime = if ($minGlobalVal -gt $minGroupVal) { $minGlobalVal } else { $minGroupVal }",
            text,
        )
        self.assertIn("$shardGlobalSlots[$bestShard][$bestGlobalIdx] = $bestFinishTime", text)
        self.assertIn("$grpArr[$bestGroupIdx] = $bestFinishTime", text)
        self.assertIn(
            "$candM7Overhead = if ($shardHasM7Probe[$s] -or $requiresM7Probe) { $m7ProbeOverheadMs } else { [long]0 }",
            text,
        )

        # Both weighted partition call sites must explicitly pass -runnerThreads.
        call_sites = re.findall(r"Resolve-WindowsShardPartition\s+[^\n]+", text)
        self.assertEqual(len(call_sites), 2, call_sites)
        for call in call_sites:
            self.assertIn("-runnerThreads", call, call)

        # Generalized weighted partitioning for any CiShardCount > 1, vCPU cap,
        # large-runner concurrency group scaling, and prop_no_escape fallback regex.
        self.assertIn("if ($CiShardCount -gt 1) {", text)
        self.assertNotIn("if ($CiShardCount -eq 8) {", text)
        self.assertIn("return [Math]::Min(12, [Math]::Max(1, [Environment]::ProcessorCount))", text)
        self.assertIn(
            "TestRegex = '^(backend_prop_no_panic|prop_no_escape|prop_undo|prop_undo_run)::'",
            text,
        )
        self.assertIn("ci-windows-shard-large", text)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_coupled_group_global_slot_scheduling_prevents_hidden_queueing(self) -> None:
        # 32 grouped 60s tests (windows-subprocess-heavy, max-threads=3) + 32 ungrouped 40s tests
        # across 8 shards (4 grouped + 4 ungrouped per shard) on a 4-thread runner:
        # - Uncoupled slot tracking falsely leaves global slot 3 at 60s after the 4th grouped test,
        #   predicting a 120s makespan.
        # - Coupled scheduling sets both global slot 3 and group slot 0 to finishTime=120s on the
        #   4th grouped test, so the 4th ungrouped 40s test finishes at 140s.
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        payload = {
            "rust-suites": {
                "pqvcs-cli::cli_core_integration": {
                    "package-name": "pqvcs-cli",
                    "binary-id": "pqvcs-cli::cli_core_integration",
                    "status": "listed",
                    "testcases": {
                        **{f"prop_git_export::grouped_{i}": m for i in range(32)},
                        **{f"cli_git_import::ungrouped_{i}": m for i in range(32)},
                    },
                }
            }
        }
        weights_path = self.tmp_root / "coupled-weights.json"
        weights_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "m7_probe_overhead_secs": 0.0,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-cli::prop_git_export": 60.0,
                        "pqvcs-cli::cli_git_import": 40.0,
                    },
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir, _log_path, capture_dir = self._install_shard_stubs(payload)
        archive_path = self.tmp_root / "coupled-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")

        for shard in range(1, 9):
            proc = self._run_shard(
                bin_dir,
                self.tmp_root / f"coupled-shard-{shard}.jsonl",
                capture_dir / f"coupled-shard-{shard}.toml",
                shard,
                archive_path=archive_path,
                weights_file=weights_path,
                runner_threads=4,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("est. 140s; spread est. 0s across 8 shards", proc.stdout)

        # With explicit runner_threads=2, 4*60s + 4*40s across 2 threads -> makespan = 200s.
        proc_2t = self._run_shard(
            bin_dir,
            self.tmp_root / "coupled-2t-shard-1.jsonl",
            capture_dir / "coupled-2t-shard-1.toml",
            1,
            archive_path=archive_path,
            weights_file=weights_path,
            runner_threads=2,
        )
        self.assertEqual(proc_2t.returncode, 0, proc_2t.stdout + proc_2t.stderr)
        self.assertIn("est. 200s; spread est. 0s across 8 shards", proc_2t.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_m7_probe_overhead_is_charged_once_per_shard(self) -> None:
        # 2 M7-triggering tests (10s each) + 7 plain 20s tests across 8 shards with m7_probe_overhead_secs=10.0:
        # Charging 10s M7 overhead ONCE on a single shard that receives both 10s M7 tests yields
        # 10s (probe) + 10s (parallel on 4 threads) = 20s on that shard, matching the 7 shards
        # that each hold one 20s plain test (spread = 0s)!
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        payload = {
            "rust-suites": {
                "pqvcs-server-sim::integration": {
                    "package-name": "pqvcs-server-sim",
                    "binary-id": "pqvcs-server-sim::integration",
                    "status": "listed",
                    "testcases": {
                        "m6_export::m6_export_case": m,
                        "m6_journey::m6_journey_case": m,
                        **{f"core_storage::plain_{i}": m for i in range(7)},
                    },
                }
            }
        }
        weights_path = self.tmp_root / "m7-weights.json"
        weights_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "m7_probe_overhead_secs": 10.0,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-server-sim::m6_export": 10.0,
                        "pqvcs-server-sim::m6_journey": 10.0,
                        "pqvcs-server-sim::core_storage": 20.0,
                    },
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir, _log_path, capture_dir = self._install_shard_stubs(payload)
        archive_path = self.tmp_root / "m7-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")

        m7_shards: set[int] = set()
        for shard in range(1, 9):
            cfg_out = capture_dir / f"m7-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir,
                self.tmp_root / f"m7-shard-{shard}.jsonl",
                cfg_out,
                shard,
                archive_path=archive_path,
                weights_file=weights_path,
                runner_threads=4,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("est. 20s; spread est. 0s across 8 shards", proc.stdout)
            text = cfg_out.read_text(encoding="utf-8")
            if "m6_export_case" in text or "m6_journey_case" in text:
                m7_shards.add(shard)

        # Both M7 tests co-locate onto one shard so the 10s probe is only paid once.
        self.assertEqual(len(m7_shards), 1, f"expected M7 tests to co-locate on 1 shard, got {m7_shards}")

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_generalized_4_shard_weighted_partitioning_and_large_runner_profile(self) -> None:
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        test_names = [f"prop_no_escape::case_{i}" for i in range(8)] + [
            f"cli_git_import::case_{i}" for i in range(8)
        ]
        payload = {
            "rust-suites": {
                "pqvcs-cli::cli_core_integration": {
                    "package-name": "pqvcs-cli",
                    "binary-id": "pqvcs-cli::cli_core_integration",
                    "status": "listed",
                    "testcases": {name: m for name in test_names},
                }
            }
        }
        weights_path = self.tmp_root / "four-shard-weights.json"
        weights_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "m7_probe_overhead_secs": 0.0,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-cli::prop_no_escape": 30.0,
                        "pqvcs-cli::cli_git_import": 10.0,
                    },
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir, _log_path, capture_dir = self._install_shard_stubs(payload)
        archive_path = self.tmp_root / "four-shard-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")

        assigned: list[str] = []
        for shard in range(1, 5):
            cfg_out = capture_dir / f"four-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir,
                self.tmp_root / f"four-shard-{shard}.jsonl",
                cfg_out,
                shard,
                shard_count=4,
                archive_path=archive_path,
                weights_file=weights_path,
                runner_threads=8,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(f"shard {shard}/4 bin-packed:", proc.stdout)
            self.assertIn("across 4 shards", proc.stdout)
            cfg_text = cfg_out.read_text(encoding="utf-8")
            self.assertIn('inherits = "ci-windows-shard-large"', cfg_text)
            self.assertIn("test-threads = 8", cfg_text)
            for name in test_names:
                if f"test(={name})" in cfg_text:
                    assigned.append(name)

        self.assertEqual(sorted(assigned), sorted(test_names))
