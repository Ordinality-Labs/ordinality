#!/usr/bin/env python3
"""Unit tests for scripts/macos_weighted_shard.py and scripts/macos-weighted-shard.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import macos_weighted_shard as mws
except ModuleNotFoundError:
    import macos_weighted_shard as mws

ROOT = Path(__file__).resolve().parents[2]
LINUX_WEIGHTS_FILE = ROOT / ".config" / "linux-shard-weights.json"
MACOS_WEIGHTS_FILE = ROOT / ".config" / "macos-shard-weights.json"
BASE_NEXTEST_CONFIG = ROOT / ".config" / "nextest.toml"
CLI_SHIM = ROOT / "scripts" / "automation" / "macos_weighted_shard.py"


def _make_test_list_payload(suites: dict[str, dict[str, object]], *, test_count: int | None = None) -> dict[str, object]:
    if test_count is None:
        test_count = sum(len(s["testcases"]) for s in suites.values())  # type: ignore[arg-type]
    return {
        "test-count": test_count,
        "rust-suites": suites,
    }


def _tc(ignored: bool = False, status: str = "matches") -> dict[str, object]:
    return {
        "ignored": ignored,
        "filter-match": {"status": status},
    }


class MacosWeightedShardTest(unittest.TestCase):
    def _sample_suites(self) -> dict[str, dict[str, object]]:
        cli_cases: dict[str, object] = {}
        for idx in range(8):
            cli_cases[f"prop_git_export::exported_history_is_what_git_expects_shard_{idx}"] = _tc()
            cli_cases[f"prop_git_index::index_follows_head_and_staged_work_is_rescued_shard_{idx}"] = _tc()
        for mod in (
            "backend_prop_git_crash",
            "prop_git_import",
            "prop_no_escape",
            "prop_git_agent",
            "prop_git_drift",
            "prop_undo",
            "prop_checkout_safety",
            "prop_roundtrip",
        ):
            for idx in range(3):
                cli_cases[f"{mod}::case_{idx}"] = _tc()
        cli_cases["ignored_suite::manual_case"] = _tc(ignored=True)

        kernel_cases: dict[str, object] = {
            "backend_prop_oplog::crash_replay": _tc(),
            "backend_prop_log::monotonic": _tc(),
            "backend_prop_verify::roundtrip": _tc(),
            "backend_prop_identity::stable": _tc(),
            "unit::fast_a": _tc(),
            "unit::fast_b": _tc(),
            "unit::fast_c": _tc(),
            "unit::ignored_only": _tc(ignored=True, status="mismatch"),
        }
        sign_cases: dict[str, object] = {
            f"sign::case_{i}": _tc() for i in range(12)
        }
        return {
            "pqvcs-cli::cli_git_integration": {
                "package-name": "pqvcs-cli",
                "binary-name": "cli_git_integration",
                "testcases": cli_cases,
            },
            "pqvcs-kernel": {
                "package-name": "pqvcs-kernel",
                "binary-name": "pqvcs_kernel",
                "testcases": kernel_cases,
            },
            "pqvcs-sign": {
                "package-name": "pqvcs-sign",
                "binary-name": "pqvcs_sign",
                "testcases": sign_cases,
            },
        }

    def test_lpt_partitions_100_percent_across_four_shards_with_zero_duplicates_or_drops(self) -> None:
        weights = mws.load_shard_weights(LINUX_WEIGHTS_FILE)
        with tempfile.TemporaryDirectory() as tmp:
            list_path = Path(tmp) / "list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)

        plan = mws.partition_tests_lpt(tests, 4, weights)
        self.assertEqual(len(plan.buckets), 4)

        seen: list[str] = []
        for bucket in plan.buckets:
            self.assertTrue(bucket, "expected every shard to receive tests")
            seen.extend(t.test_id for t in bucket)

        self.assertEqual(len(seen), len(set(seen)), "shards must have zero duplicate tests")
        self.assertEqual(
            set(seen),
            {t.test_id for t in tests},
            "union of shards 1..4 must cover 100% of listed tests with zero drops",
        )
        # Heavy 10s / 9s tests must be spread evenly so estimated spread is tiny.
        self.assertLessEqual(plan.estimated_spread_ms, 5000)

    def test_lpt_is_deterministic_regardless_of_input_ordering(self) -> None:
        weights = mws.load_shard_weights(LINUX_WEIGHTS_FILE)
        with tempfile.TemporaryDirectory() as tmp:
            list_path = Path(tmp) / "list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)

        plan_a = mws.partition_tests_lpt(tests, 4, weights)
        plan_b = mws.partition_tests_lpt(list(reversed(tests)), 4, weights)
        self.assertEqual(plan_a, plan_b)

    def test_weight_lookup_precedence(self) -> None:
        weights = mws.load_shard_weights(LINUX_WEIGHTS_FILE)
        exact = mws.ListedTest(
            package="pqvcs-cli",
            binary="cli_git_integration",
            selector="prop_git_export::exported_history_is_what_git_expects_shard_0",
            ignored=False,
        )
        self.assertEqual(weights.lookup_weight_ms(exact), 10_000)

        mod = mws.ListedTest(
            package="pqvcs-kernel",
            binary="pqvcs_kernel",
            selector="backend_prop_oplog::some_test",
            ignored=False,
        )
        self.assertEqual(weights.lookup_weight_ms(mod), 2_000)

        unseen = mws.ListedTest(
            package="pqvcs-wire",
            binary="pqvcs_wire",
            selector="unit::tiny",
            ignored=False,
        )
        self.assertIsNone(weights.lookup_weight_ms(unseen))

    def test_filterset_escaping_and_toml_config_rendering(self) -> None:
        assigned = [
            mws.ListedTest("pqvcs-cli", "integration", "mod::case_a", False),
            mws.ListedTest("pqvcs-cli", "integration", r"mod::case_(b)\c", False),
            mws.ListedTest("pqvcs-kernel", "pqvcs_kernel", "unit::t1", False),
        ]
        expr = mws.build_nextest_filterset(assigned)
        self.assertEqual(
            expr,
            r"(package(=pqvcs-cli) & binary(=integration) & (test(=mod::case_(b\)\\c) | test(=mod::case_a))) | (package(=pqvcs-kernel) & binary(=pqvcs_kernel) & (test(=unit::t1)))",
        )
        self.assertEqual(mws.build_nextest_filterset([]), "none()")

        with tempfile.TemporaryDirectory() as tmp:
            out_cfg = Path(tmp) / "shard.toml"
            mws.write_weighted_nextest_config(
                output_path=out_cfg,
                base_config_path=BASE_NEXTEST_CONFIG,
                assigned=assigned,
            )
            rendered = out_cfg.read_text(encoding="utf-8")
            self.assertIn("[profile.ci]", rendered)
            self.assertIn("[profile.ci-weighted-shard]", rendered)
            self.assertIn('inherits = "ci"', rendered)
            self.assertIn("default-filter = ", rendered)

    def test_cli_end_to_end_generates_complete_four_shard_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "macos-nextest-list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )
            for shard in range(1, 5):
                out_cfg = tmp_path / f"shard-{shard}.toml"
                res = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_SHIM),
                        "--test-list-json",
                        str(list_path),
                        "--weights-file",
                        str(LINUX_WEIGHTS_FILE),
                        "--shard",
                        str(shard),
                        "--shard-count",
                        "4",
                        "--base-config",
                        str(BASE_NEXTEST_CONFIG),
                        "--output-config",
                        str(out_cfg),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn(f"macos weighted shard {shard}/4:", res.stdout)
                cfg_text = out_cfg.read_text(encoding="utf-8")
                self.assertIn("[profile.ci-weighted-shard]", cfg_text)
                self.assertIn('inherits = "ci"', cfg_text)

    def test_fail_closed_on_invalid_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            valid_list = tmp_path / "valid-list.json"
            valid_list.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )

            # 1. Malformed test list JSON
            bad_list = tmp_path / "bad-list.json"
            bad_list.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_nextest_list(bad_list)

            # 2. Missing rust-suites
            no_suites = tmp_path / "no-suites.json"
            no_suites.write_text(json.dumps({"test-count": 0}), encoding="utf-8")
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_nextest_list(no_suites)

            # 3. Empty test list
            empty_list = tmp_path / "empty-list.json"
            empty_list.write_text(json.dumps({"test-count": 0, "rust-suites": {}}), encoding="utf-8")
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_nextest_list(empty_list)

            # 4. Declared test-count mismatch
            bad_count = tmp_path / "bad-count.json"
            bad_count.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites(), test_count=1)),
                encoding="utf-8",
            )
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_nextest_list(bad_count)

            # 5. Non-ignored testcase filtered out (status != matches)
            filtered_list = tmp_path / "filtered.json"
            filtered_list.write_text(
                json.dumps(
                    _make_test_list_payload(
                        {
                            "pqvcs-sign": {
                                "package-name": "pqvcs-sign",
                                "binary-name": "pqvcs_sign",
                                "testcases": {"a::b": _tc(ignored=False, status="mismatch")},
                            }
                        }
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_nextest_list(filtered_list)

            # 6. Malformed weights JSON / wrong schema / empty weights / missing file
            bad_weights = tmp_path / "bad-weights.json"
            bad_weights.write_text("{oops", encoding="utf-8")
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_shard_weights(bad_weights)

            wrong_schema = tmp_path / "wrong-schema.json"
            wrong_schema.write_text(
                json.dumps({"schema_version": 2, "module_weights_secs": {"a::b": 1.0}}),
                encoding="utf-8",
            )
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_shard_weights(wrong_schema)

            empty_weights = tmp_path / "empty-weights.json"
            empty_weights.write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
            with self.assertRaises(mws.ShardSelectionError):
                mws.load_shard_weights(empty_weights)

            with self.assertRaises(mws.ShardSelectionError):
                mws.load_shard_weights(tmp_path / "nonexistent-weights.json")

            # 7. CLI fails closed with non-zero exit code on bad shard or missing weights
            res = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SHIM),
                    "--test-list-json",
                    str(valid_list),
                    "--weights-file",
                    str(tmp_path / "missing.json"),
                    "--shard",
                    "1",
                    "--shard-count",
                    "4",
                    "--base-config",
                    str(BASE_NEXTEST_CONFIG),
                    "--output-config",
                    str(tmp_path / "out.toml"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("error:", res.stderr)

            # 8. Completeness verifier rejects dropped or duplicated tests
            t1 = mws.ListedTest("pkg", "bin", "t1", False)
            t2 = mws.ListedTest("pkg", "bin", "t2", False)
            with self.assertRaises(mws.ShardSelectionError):
                mws.verify_partition_completeness(
                    [t1, t2],
                    mws.PartitionPlan(buckets=((t1,), ()), shard_loads_ms=(50, 0)),
                )
            with self.assertRaises(mws.ShardSelectionError):
                mws.verify_partition_completeness(
                    [t1, t2],
                    mws.PartitionPlan(buckets=((t1,), (t1, t2)), shard_loads_ms=(50, 100)),
                )

    def test_checked_in_macos_manifest_loads_and_reduces_shard_4_test_weight(self) -> None:
        self.assertTrue(MACOS_WEIGHTS_FILE.is_file(), f"Missing {MACOS_WEIGHTS_FILE}")
        weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)
        self.assertGreater(len(weights.module_weights_ms), 50)
        self.assertGreater(len(weights.test_weights_ms), 100)
        self.assertIn(4, weights.shard_overhead_ms)
        self.assertGreater(weights.shard_overhead_ms[4], 0)

        # Linux manifest without shard_overhead_secs remains schema_version=1 compatible.
        linux_weights = mws.load_shard_weights(LINUX_WEIGHTS_FILE)
        self.assertEqual(linux_weights.shard_overhead_ms, {})

        with tempfile.TemporaryDirectory() as tmp:
            list_path = Path(tmp) / "list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)

        plan_with_overhead = mws.partition_tests_lpt(tests, 4, weights)
        plan_zero_overhead = mws.partition_tests_lpt(tests, 4, weights, shard_overhead_ms={4: 0})

        def _assigned_test_weight_ms(plan: mws.PartitionPlan, shard_idx: int) -> int:
            total = 0
            for test in plan.buckets[shard_idx - 1]:
                if test.ignored:
                    continue
                w = weights.lookup_weight_ms(test)
                total += w if w is not None else weights.default_weight_ms
            return total

        shard4_with_overhead = _assigned_test_weight_ms(plan_with_overhead, 4)
        shard4_without_overhead = _assigned_test_weight_ms(plan_zero_overhead, 4)
        self.assertLess(
            shard4_with_overhead,
            shard4_without_overhead,
            "positive shard_overhead_secs['4'] must assign strictly less nextest test weight to shard 4",
        )
        # Shards 1..3 should carry more nextest test weight than shard 4.
        for other in (1, 2, 3):
            self.assertGreater(_assigned_test_weight_ms(plan_with_overhead, other), shard4_with_overhead)

        # Deterministic across input ordering and 100% test coverage.
        plan_reversed = mws.partition_tests_lpt(list(reversed(tests)), 4, weights)
        self.assertEqual(plan_with_overhead, plan_reversed)
        all_assigned = [t.test_id for bucket in plan_with_overhead.buckets for t in bucket]
        self.assertEqual(len(all_assigned), len(tests))
        self.assertEqual(set(all_assigned), {t.test_id for t in tests})

    def test_cli_shard_overhead_override_and_fail_closed_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)

            # Valid CLI repeatable --shard-overhead-secs overrides manifest overhead.
            out_cfg = tmp_path / "shard-4.toml"
            res = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SHIM),
                    "--test-list-json",
                    str(list_path),
                    "--weights-file",
                    str(MACOS_WEIGHTS_FILE),
                    "--shard",
                    "4",
                    "--shard-count",
                    "4",
                    "--shard-overhead-secs",
                    "4=15.0",
                    "--shard-overhead-secs",
                    "2=0",
                    "--base-config",
                    str(BASE_NEXTEST_CONFIG),
                    "--output-config",
                    str(out_cfg),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("macos weighted shard 4/4:", res.stdout)

            # Fail-closed manifest shard_overhead_secs cases.
            bad_manifest_overheads: list[object] = [
                "not-a-dict",
                {"4": -1.0},
                {"4": True},
                {"4": "12.0"},
                {"0": 5.0},
                {"04": 5.0},
                {"abc": 5.0},
            ]
            for idx, bad_val in enumerate(bad_manifest_overheads):
                bad_path = tmp_path / f"bad-overhead-{idx}.json"
                bad_path.write_text(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "default_weight_secs": 0.05,
                            "shard_overhead_secs": bad_val,
                            "module_weights_secs": {"pqvcs-cli::prop_undo": 1.0},
                        }
                    ),
                    encoding="utf-8",
                )
                with self.subTest(bad_manifest_overhead=bad_val):
                    with self.assertRaises(mws.ShardSelectionError):
                        mws.load_shard_weights(bad_path)

            # Non-finite JSON values (NaN / Infinity) fail closed.
            for idx, raw_num in enumerate(("NaN", "Infinity", "-Infinity")):
                bad_path = tmp_path / f"nonfinite-{idx}.json"
                bad_path.write_text(
                    '{"schema_version": 1, "default_weight_secs": 0.05, '
                    f'"shard_overhead_secs": {{"4": {raw_num}}}, '
                    '"module_weights_secs": {"pqvcs-cli::prop_undo": 1.0}}',
                    encoding="utf-8",
                )
                with self.subTest(nonfinite_manifest_overhead=raw_num):
                    with self.assertRaises(mws.ShardSelectionError):
                        mws.load_shard_weights(bad_path)

            # Out-of-range shard index in manifest fails closed during partitioning.
            oob_path = tmp_path / "oob-overhead.json"
            oob_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "default_weight_secs": 0.05,
                        "shard_overhead_secs": {"5": 10.0},
                        "module_weights_secs": {"pqvcs-cli::prop_undo": 1.0},
                    }
                ),
                encoding="utf-8",
            )
            oob_weights = mws.load_shard_weights(oob_path)
            with self.assertRaises(mws.ShardSelectionError):
                mws.partition_tests_lpt(tests, 4, oob_weights)

            # Fail-closed CLI --shard-overhead-secs cases (negative, non-finite, malformed, out-of-range).
            for bad_arg in ("4=-1.0", "4=nan", "4=inf", "4=-inf", "0=5.0", "5=5.0", "4", "abc=1.0", "4=abc"):
                with self.subTest(bad_cli_overhead=bad_arg):
                    bad_res = subprocess.run(
                        [
                            sys.executable,
                            str(CLI_SHIM),
                            "--test-list-json",
                            str(list_path),
                            "--weights-file",
                            str(MACOS_WEIGHTS_FILE),
                            "--shard",
                            "4",
                            "--shard-count",
                            "4",
                            "--shard-overhead-secs",
                            bad_arg,
                            "--base-config",
                            str(BASE_NEXTEST_CONFIG),
                            "--output-config",
                            str(tmp_path / "bad-out.toml"),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(bad_res.returncode, 0, f"expected failure for {bad_arg!r}")
                    self.assertIn("error:", bad_res.stderr)

    def test_ignore_manifest_shard_overheads_for_two_shard_pr_core(self) -> None:
        weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)
        self.assertIn(4, weights.shard_overhead_ms)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)

            # Default behavior fails closed when manifest overhead index (4) exceeds shard_count (2).
            with self.assertRaises(mws.ShardSelectionError):
                mws.partition_tests_lpt(tests, 2, weights)

            fail_cli = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SHIM),
                    "--test-list-json",
                    str(list_path),
                    "--weights-file",
                    str(MACOS_WEIGHTS_FILE),
                    "--shard",
                    "1",
                    "--shard-count",
                    "2",
                    "--base-config",
                    str(BASE_NEXTEST_CONFIG),
                    "--output-config",
                    str(tmp_path / "fail-shard-1.toml"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_cli.returncode, 0)
            self.assertIn("outside valid range 1..2", fail_cli.stderr)

            # Ignoring manifest overheads succeeds for 2 shards with 100% coverage.
            plan = mws.partition_tests_lpt(
                tests,
                2,
                weights,
                ignore_manifest_shard_overheads=True,
            )
            all_assigned = [t.test_id for bucket in plan.buckets for t in bucket]
            self.assertEqual(len(all_assigned), len(tests))
            self.assertEqual(set(all_assigned), {t.test_id for t in tests})

            for shard_idx in ("1", "2"):
                out_cfg = tmp_path / f"pr-core-shard-{shard_idx}.toml"
                ok_cli = subprocess.run(
                    [
                        sys.executable,
                        str(CLI_SHIM),
                        "--test-list-json",
                        str(list_path),
                        "--weights-file",
                        str(MACOS_WEIGHTS_FILE),
                        "--ignore-manifest-shard-overheads",
                        "--shard",
                        shard_idx,
                        "--shard-count",
                        "2",
                        "--base-config",
                        str(BASE_NEXTEST_CONFIG),
                        "--output-config",
                        str(out_cfg),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(ok_cli.returncode, 0, ok_cli.stdout + ok_cli.stderr)
                self.assertIn(f"macos weighted shard {shard_idx}/2:", ok_cli.stdout)
                self.assertTrue(out_cfg.is_file())

            # Explicit CLI overrides still apply and fail closed when combined with --ignore-manifest-shard-overheads.
            plan_with_cli_override = mws.partition_tests_lpt(
                tests,
                2,
                weights,
                shard_overhead_ms={2: 20_000},
                ignore_manifest_shard_overheads=True,
            )
            self.assertLess(
                len(plan_with_cli_override.buckets[1]),
                len(plan_with_cli_override.buckets[0]),
            )

            with self.assertRaises(mws.ShardSelectionError):
                mws.partition_tests_lpt(
                    tests,
                    2,
                    weights,
                    shard_overhead_ms={3: 5_000},
                    ignore_manifest_shard_overheads=True,
                )

            oob_cli = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SHIM),
                    "--test-list-json",
                    str(list_path),
                    "--weights-file",
                    str(MACOS_WEIGHTS_FILE),
                    "--ignore-manifest-shard-overheads",
                    "--shard-overhead-secs",
                    "3=5.0",
                    "--shard",
                    "1",
                    "--shard-count",
                    "2",
                    "--base-config",
                    str(BASE_NEXTEST_CONFIG),
                    "--output-config",
                    str(tmp_path / "oob-shard-1.toml"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(oob_cli.returncode, 0)
            self.assertIn("outside valid range 1..2", oob_cli.stderr)


if __name__ == "__main__":
    unittest.main()
