import json
import re
import shutil
import tomllib
import unittest
from pathlib import Path
from scripts.automation.harness_helpers import read_check_ps1_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
NEXTEST_CONFIG = ROOT / ".config" / "nextest.toml"


class CheckPs1PartitionerModelingMixin:
    def test_check_ps1_couples_group_and_global_slots_passes_runner_threads_and_models_m7_probe(
        self,
    ) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn("function Test-RequiresM7OfflineProbe", text)
        self.assertIn("function Resolve-WindowsShardRunnerThreads", text)
        self.assertIn("m7_probe_overhead_secs", text)
        self.assertIn("$shardHasM7Probe = [bool[]]::new($shardCount + 1)", text)
        self.assertIn("$shardIdleGapStarts = [object[]]::new($shardCount + 1)", text)
        self.assertIn("$shardIdleGapEnds = [object[]]::new($shardCount + 1)", text)
        self.assertIn(
            "$startTime = if ($minGlobalVal -gt $minGroupVal) { $minGlobalVal } else { $minGroupVal }",
            text,
        )
        self.assertIn("$simGapStarts.Add($minGlobalVal)", text)
        self.assertIn("$simGapEnds.Add($startTime)", text)
        self.assertIn("$shardIdleGapStarts[$bestShard] = $bestSimGapStarts", text)
        self.assertIn("$shardIdleGapEnds[$bestShard] = $bestSimGapEnds", text)
        self.assertIn("$shardGlobalSlots[$bestShard] = $bestSimGlobal", text)
        self.assertIn("$grpArr[$minGroupIdx] = $finishTime", text)
        self.assertIn(
            "$candOverheadMs = $shardOverheads[$s] + $(if ($simM7) { $m7ProbeOverheadMs } else { [long]0 })",
            text,
        )
        self.assertIn(
            "$candTotalWork = $shardTotalWork[$s] + $unit.WeightMs + ($candOverheadMs * [long]$effectiveRunnerThreads)",
            text,
        )
        sort_idx = text.index("$scheduleUnits.Sort(")
        aff_idx = text.index("$a.AffinityShards.Count.CompareTo($b.AffinityShards.Count)", sort_idx)
        weight_idx = text.index("$b.WeightMs.CompareTo($a.WeightMs)", sort_idx)
        self.assertLess(
            aff_idx,
            weight_idx,
            "expected AffinityShards.Count ascending to precede WeightMs descending in $scheduleUnits.Sort",
        )

        # All Resolve-WindowsShardPartition call sites (shard runs + -CiBuild -ShardPlanJson) must pass -runnerThreads.
        call_sites = re.findall(r"Resolve-WindowsShardPartition\s+[^\n]+", text)
        self.assertEqual(len(call_sites), 3, call_sites)
        for call in call_sites:
            self.assertIn("-runnerThreads", call, call)

    def test_lpt_idle_slot_backfill_and_coupled_queueing_model(self) -> None:
        def simulate_shard(
            tests: list[tuple[int, str]],
            *,
            runner_threads: int = 4,
            group_limit: int = 3,
        ) -> tuple[int, list[tuple[int, int]]]:
            global_slots = [0] * runner_threads
            group_slots = [0] * group_limit
            gaps: list[tuple[int, int]] = []
            makespan = 0
            for weight, group in sorted(tests, key=lambda item: (-item[0], 0 if item[1] else 1)):
                min_g_idx = min(range(runner_threads), key=lambda i: global_slots[i])
                min_g_val = global_slots[min_g_idx]
                min_grp_idx = 0
                min_grp_val = 0
                if group:
                    min_grp_idx = min(range(group_limit), key=lambda i: group_slots[i])
                    min_grp_val = group_slots[min_grp_idx]
                    start = max(min_g_val, min_grp_val)
                else:
                    start = min_g_val
                finish = start + weight
                gap_idx = -1
                for gi, (g_start, g_end) in enumerate(gaps):
                    cand_start = max(g_start, min_grp_val) if group else g_start
                    cand_finish = cand_start + weight
                    if cand_finish <= g_end and cand_finish < finish:
                        start, finish, gap_idx = cand_start, cand_finish, gi
                if gap_idx >= 0:
                    orig_start, orig_end = gaps[gap_idx]
                    has_before = start > orig_start
                    has_after = finish < orig_end
                    if has_before and has_after:
                        gaps[gap_idx] = (orig_start, start)
                        gaps.insert(gap_idx + 1, (finish, orig_end))
                    elif has_before:
                        gaps[gap_idx] = (orig_start, start)
                    elif has_after:
                        gaps[gap_idx] = (finish, orig_end)
                    else:
                        gaps.pop(gap_idx)
                else:
                    if start > min_g_val:
                        gaps.append((min_g_val, start))
                    global_slots[min_g_idx] = finish
                if group:
                    group_slots[min_grp_idx] = finish
                makespan = max(makespan, finish)
            return makespan, gaps

        # 4 grouped 60s (max-threads=3) + 4 ungrouped 40s + 1 ungrouped 20s on 4 threads:
        # Grouped #4 leaves idle gap [0, 60); ungrouped 40s fills [0, 40) and 20s fills [40, 60).
        makespan_backfill, remaining_gaps = simulate_shard(
            [(60, "g")] * 4 + [(40, "")] * 4 + [(20, "")],
            runner_threads=4,
        )
        self.assertEqual(makespan_backfill, 120)
        self.assertEqual(remaining_gaps, [])

        # On 2 threads, 4*60 + 4*40 + 20 packs as [220, 200] -> makespan 220s.
        makespan_2t, _ = simulate_shard(
            [(60, "g")] * 4 + [(40, "")] * 4 + [(20, "")],
            runner_threads=2,
        )
        self.assertEqual(makespan_2t, 220)

        # Coupled queueing preserved: 4 ungrouped 70s + 4 grouped 60s on 4 threads -> 190s
        # (uncoupled tracking would falsely predict 130s).
        makespan_coupled, coupled_gaps = simulate_shard(
            [(70, "")] * 4 + [(60, "g")] * 4,
            runner_threads=4,
        )
        self.assertEqual(makespan_coupled, 190)
        self.assertEqual(coupled_gaps, [(70, 130)])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_coupled_group_global_slot_scheduling_prevents_hidden_queueing(self) -> None:
        # 32 grouped 60s tests (windows-subprocess-heavy, max-threads=3) + 32 ungrouped 40s tests
        # + 8 ungrouped 20s tests across 8 shards (4 grouped + 4 ungrouped 40s + 1 ungrouped 20s
        # per shard) on a 4-thread runner:
        # - Grouped #4 starts at 60s and finishes at 120s on global slot 3, preserving idle gap [0, 60).
        # - One ungrouped 40s test backfills [0, 40) and the ungrouped 20s test backfills [40, 60),
        #   so all 4 threads stay utilized and makespan is 120s (instead of 140s without backfill).
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        payload = {
            "rust-suites": {
                "pqvcs-cli::cli_core_integration": {
                    "package-name": "pqvcs-cli",
                    "binary-id": "pqvcs-cli::cli_core_integration",
                    "status": "listed",
                    "testcases": {
                        **{f"prop_git_export::grouped_{i}": m for i in range(32)},
                        **{f"cli_status::ungrouped_{i}": m for i in range(32)},
                        **{f"cli_log::filler_{i}": m for i in range(8)},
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
                        "pqvcs-cli::cli_status": 40.0,
                        "pqvcs-cli::cli_log": 20.0,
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
            self.assertIn("est. 120s; spread est. 0s across 8 shards", proc.stdout)

        # With explicit runner_threads=2, 4*60s + 4*40s + 20s across 2 threads -> makespan = 220s.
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
        self.assertIn("est. 220s; spread est. 0s across 8 shards", proc_2t.stdout)

        # Coupled queueing remains enforced when heavier ungrouped tests run first:
        # 32 ungrouped 70s + 32 grouped 60s across 8 shards on 4 threads -> 190s makespan.
        coupled_payload = {
            "rust-suites": {
                "pqvcs-cli::cli_core_integration": {
                    "package-name": "pqvcs-cli",
                    "binary-id": "pqvcs-cli::cli_core_integration",
                    "status": "listed",
                    "testcases": {
                        **{f"cli_status::heavy_{i}": m for i in range(32)},
                        **{f"prop_git_export::grouped_{i}": m for i in range(32)},
                    },
                }
            }
        }
        coupled_weights = self.tmp_root / "coupled-heavy-weights.json"
        coupled_weights.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "m7_probe_overhead_secs": 0.0,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-cli::cli_status": 70.0,
                        "pqvcs-cli::prop_git_export": 60.0,
                    },
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir2, _log_path2, capture_dir2 = self._install_shard_stubs(coupled_payload)
        proc_coupled = self._run_shard(
            bin_dir2,
            self.tmp_root / "coupled-heavy-shard-1.jsonl",
            capture_dir2 / "coupled-heavy-shard-1.toml",
            1,
            archive_path=archive_path,
            weights_file=coupled_weights,
            runner_threads=4,
        )
        self.assertEqual(proc_coupled.returncode, 0, proc_coupled.stdout + proc_coupled.stderr)
        self.assertIn("est. 190s; spread est. 0s across 8 shards", proc_coupled.stdout)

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

    def test_check_ps1_fallback_windows_ord_property_regex_matches_nextest_config(self) -> None:
        parsed = tomllib.loads(NEXTEST_CONFIG.read_text(encoding="utf-8"))
        overrides = parsed["profile"]["ci-windows-shard"]["overrides"]
        filter_re = re.compile(r"^package\(=([^)]+)\)\s*&\s*test\(/(.+)/\)$")

        nextest_ord_prop_regexes: list[str] = []
        for ov in overrides:
            if ov.get("test-group") == "windows-ord-property":
                match = filter_re.match(ov["filter"])
                self.assertIsNotNone(match, f"unexpected windows-ord-property filter: {ov}")
                assert match is not None
                self.assertEqual(match.group(1), "pqvcs-cli")
                nextest_ord_prop_regexes.append(match.group(2))
        self.assertEqual(len(nextest_ord_prop_regexes), 1, nextest_ord_prop_regexes)
        nextest_regex = nextest_ord_prop_regexes[0]

        ps1_text = read_check_ps1_text(CHECK_PS1)
        fallback_match = re.search(
            r"Package\s*=\s*\"pqvcs-cli\"\s*\n\s*TestRegex\s*=\s*'([^']+)'\s*\n\s*Group\s*=\s*\"windows-ord-property\"",
            ps1_text,
        )
        self.assertIsNotNone(
            fallback_match,
            "expected fallback windows-ord-property rule in Get-WindowsShardTestGroupConfig",
        )
        assert fallback_match is not None
        self.assertEqual(fallback_match.group(1), nextest_regex)

        for mod in (
            "backend_prop_no_panic",
            "prop_no_escape",
            "prop_roundtrip",
            "prop_undo",
            "prop_undo_revision",
            "prop_undo_run",
            "prop_unmaterialized",
            "prop_verify",
        ):
            self.assertRegex(f"{mod}::case", nextest_regex)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_windows_ord_property_group_balances_work_across_eight_shards(self) -> None:
        # 24 heavy windows-ord-property tests (30s each, max-threads=3) across the 8 grouped
        # modules + 8 ungrouped 30s tests across 8 shards: every shard receives exactly 3
        # windows-ord-property tests (90s group work) and 1 ungrouped test (30s makespan, 0s spread).
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        ord_prop_modules = (
            "backend_prop_no_panic",
            "prop_no_escape",
            "prop_roundtrip",
            "prop_undo",
            "prop_undo_revision",
            "prop_undo_run",
            "prop_unmaterialized",
            "prop_verify",
        )
        ord_prop_cases = {
            f"{mod}::case_{i}": m for mod in ord_prop_modules for i in range(3)
        }
        ungrouped_cases = {f"cli_daily_vcs::case_{i}": m for i in range(8)}
        payload = {
            "rust-suites": {
                "pqvcs-cli::cli_verify_prop_integration": {
                    "package-name": "pqvcs-cli",
                    "binary-id": "pqvcs-cli::cli_verify_prop_integration",
                    "status": "listed",
                    "testcases": {**ord_prop_cases, **ungrouped_cases},
                }
            }
        }
        weights_path = self.tmp_root / "ord-prop-weights.json"
        weights_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "m7_probe_overhead_secs": 0.0,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        **{f"pqvcs-cli::{mod}": 30.0 for mod in ord_prop_modules},
                        "pqvcs-cli::cli_daily_vcs": 30.0,
                    },
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir, _log_path, capture_dir = self._install_shard_stubs(payload)
        archive_path = self.tmp_root / "ord-prop-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")

        for shard in range(1, 9):
            cfg_out = capture_dir / f"ord-prop-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir,
                self.tmp_root / f"ord-prop-shard-{shard}.jsonl",
                cfg_out,
                shard,
                archive_path=archive_path,
                weights_file=weights_path,
                runner_threads=4,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("est. 30s; spread est. 0s across 8 shards", proc.stdout)
            cfg_text = cfg_out.read_text(encoding="utf-8")
            ord_prop_count = sum(
                1 for mod in ord_prop_modules for i in range(3) if f"{mod}::case_{i}" in cfg_text
            )
            ungrouped_count = sum(
                1 for i in range(8) if f"cli_daily_vcs::case_{i}" in cfg_text
            )
            self.assertEqual(ord_prop_count, 3, f"shard {shard} ord-prop count: {ord_prop_count}")
            self.assertEqual(ungrouped_count, 1, f"shard {shard} ungrouped count: {ungrouped_count}")

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_affinity_first_sort_balances_restricted_binaries_across_eight_shards(self) -> None:
        # 3 split binaries (160s each, 32 x 5s tests -> k=4 affinity shards) + 28 wide-affinity
        # atomic binaries (40s each -> k=1, AffinityShards=[1..8]): sorting by AffinityShards.Count
        # ascending places restricted tests first so atomic binaries backfill evenly (200s, spread 0s).
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        suites: dict[str, object] = {
            f"pqvcs-cli::split_{label}": {
                "package-name": "pqvcs-cli",
                "binary-id": f"pqvcs-cli::split_{label}",
                "status": "listed",
                "testcases": {f"mod_{label}::case_{i}": m for i in range(32)},
            }
            for label in ("a", "b", "c")
        }
        for i in range(28):
            suites[f"pqvcs-atom::atom_{i:02d}"] = {
                "package-name": "pqvcs-atom",
                "binary-id": f"pqvcs-atom::atom_{i:02d}",
                "status": "listed",
                "testcases": {"unit::case_0": m},
            }
        weights_path = self.tmp_root / "affinity-weights.json"
        weights_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "m7_probe_overhead_secs": 0.0,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-cli::mod_a": 5.0,
                        "pqvcs-cli::mod_b": 5.0,
                        "pqvcs-cli::mod_c": 5.0,
                        "pqvcs-atom::unit": 40.0,
                    },
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir, _log_path, capture_dir = self._install_shard_stubs({"rust-suites": suites})
        archive_path = self.tmp_root / "affinity-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")

        for shard in range(1, 9):
            proc = self._run_shard(
                bin_dir,
                self.tmp_root / f"affinity-shard-{shard}.jsonl",
                capture_dir / f"affinity-shard-{shard}.toml",
                shard,
                archive_path=archive_path,
                weights_file=weights_path,
                runner_threads=1,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("est. 200s; spread est. 0s across 8 shards", proc.stdout)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_m7_overhead_included_in_total_work_tie_breaker(self) -> None:
        # 1 M7-triggering test (20s + 10s probe = 30s makespan; 20s + 4*10s = 60s total work) +
        # 7 heavy non-M7 binaries (30s each) + 7 small atomic binaries (5s each) on 4 threads:
        # all 8 shards tie on candPeak=30s, so overhead-aware candTotalWork sends the 7 small
        # atomic binaries to the 7 non-M7 shards instead of piling onto the M7 shard.
        m = {"ignored": False, "filter-match": {"status": "matches"}}
        suites: dict[str, object] = {
            "pqvcs-server-sim::sim_kernel": {
                "package-name": "pqvcs-server-sim",
                "binary-id": "pqvcs-server-sim::sim_kernel",
                "status": "listed",
                "testcases": {"m6_export::case_0": m},
            }
        }
        for i in range(7):
            suites[f"pqvcs-heavy::heavy_{i}"] = {
                "package-name": "pqvcs-heavy",
                "binary-id": f"pqvcs-heavy::heavy_{i}",
                "status": "listed",
                "testcases": {f"unit::h_{i}": m},
            }
            suites[f"pqvcs-small::small_{i}"] = {
                "package-name": "pqvcs-small",
                "binary-id": f"pqvcs-small::small_{i}",
                "status": "listed",
                "testcases": {f"unit::s_{i}": m},
            }
        weights_path = self.tmp_root / "m7-tie-weights.json"
        weights_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "default_weight_secs": 0.25,
                    "m7_probe_overhead_secs": 10.0,
                    "shard_overhead_secs": {"1": 0.0},
                    "module_weights_secs": {
                        "pqvcs-server-sim::m6_export": 20.0,
                        "pqvcs-heavy::unit": 30.0,
                        "pqvcs-small::unit": 5.0,
                    },
                    "test_weights_secs": {},
                }
            ),
            encoding="utf-8",
        )
        bin_dir, _log_path, capture_dir = self._install_shard_stubs({"rust-suites": suites})
        archive_path = self.tmp_root / "m7-tie-archive.tar.zst"
        archive_path.write_bytes(b"stub-archive")

        m7_shards: list[int] = []
        for shard in range(1, 9):
            cfg_out = capture_dir / f"m7-tie-shard-{shard}.toml"
            proc = self._run_shard(
                bin_dir,
                self.tmp_root / f"m7-tie-shard-{shard}.jsonl",
                cfg_out,
                shard,
                archive_path=archive_path,
                weights_file=weights_path,
                runner_threads=4,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("est. 30s; spread est. 0s across 8 shards", proc.stdout)
            cfg_text = cfg_out.read_text(encoding="utf-8")
            if "m6_export::case_0" in cfg_text:
                m7_shards.append(shard)
                small_on_m7 = [i for i in range(7) if f"pqvcs-small::small_{i}" in cfg_text]
                self.assertEqual(
                    small_on_m7,
                    [],
                    f"expected M7 shard {shard} to absorb 0 small atomic binaries, got {small_on_m7}",
                )
        self.assertEqual(len(m7_shards), 1, f"expected 1 M7 shard, got {m7_shards}")
