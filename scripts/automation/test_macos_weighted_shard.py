#!/usr/bin/env python3
"""Unit tests for scripts/macos_weighted_shard.py and scripts/macos-weighted-shard.py."""

from __future__ import annotations

import contextlib
import io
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


def _run_cli_in_process(argv: list[str]) -> subprocess.CompletedProcess[str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            rc = mws.main(argv)
        except SystemExit as exc:
            if exc.code is None:
                rc = 0
            elif isinstance(exc.code, int):
                rc = exc.code
            else:
                print(exc.code, file=sys.stderr)
                rc = 1
    return subprocess.CompletedProcess(
        args=[str(CLI_SHIM), *argv],
        returncode=rc,
        stdout=stdout.getvalue(),
        stderr=stderr.getvalue(),
    )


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
        with tempfile.TemporaryDirectory() as tmp:
            weights_path = Path(tmp) / "weights.json"
            weights_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "default_weight_secs": 0.05,
                        "module_weights_secs": {
                            "pqvcs-cli::prop_git_export": 4.0,
                            "pqvcs-kernel::backend_prop_oplog": 2.0,
                        },
                        "test_weights_secs": {
                            "pqvcs-cli::cli_git_integration::prop_git_export::exported_history_is_what_git_expects_shard_0": 10.0,
                        },
                    }
                ),
                encoding="utf-8",
            )
            weights = mws.load_shard_weights(weights_path)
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
                cli_args = [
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
                ]
                if shard == 1:
                    res = subprocess.run(
                        [sys.executable, str(CLI_SHIM), *cli_args],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                else:
                    res = _run_cli_in_process(cli_args)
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
            res = _run_cli_in_process(
                [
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
                ]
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

        # Linux manifest is calibrated and carries a positive shard 1 overhead budget.
        linux_weights = mws.load_shard_weights(LINUX_WEIGHTS_FILE)
        self.assertGreater(len(linux_weights.module_weights_ms), 50)
        self.assertGreater(len(linux_weights.test_weights_ms), 100)
        self.assertIn(1, linux_weights.shard_overhead_ms)
        self.assertGreater(linux_weights.shard_overhead_ms[1], 0)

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
            res = _run_cli_in_process(
                [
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
                ]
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
                    bad_res = _run_cli_in_process([
                        "--test-list-json", str(list_path), "--weights-file", str(MACOS_WEIGHTS_FILE),
                        "--shard", "4", "--shard-count", "4", "--shard-overhead-secs", bad_arg,
                        "--base-config", str(BASE_NEXTEST_CONFIG), "--output-config", str(tmp_path / "bad-out.toml"),
                    ])
                    self.assertNotEqual(bad_res.returncode, 0, f"expected failure for {bad_arg!r}")
                    self.assertIn("error:", bad_res.stderr)

    def test_ignore_manifest_shard_overhead_allows_macos_weights_with_two_shards(self) -> None:
        weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)
        self.assertIn(4, weights.shard_overhead_ms)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "list.json"
            list_path.write_text(json.dumps(_make_test_list_payload(self._sample_suites())), encoding="utf-8")
            tests = mws.load_nextest_list(list_path)
            # Default fail-closed validation rejects shard-4 overhead at shard_count=2.
            with self.assertRaises(mws.ShardSelectionError):
                mws.partition_tests_lpt(tests, 2, weights, runner_concurrency=3)
            # Opting into ignore_manifest_shard_overhead=True succeeds and covers 100% of tests.
            plan = mws.partition_tests_lpt(tests, 2, weights, runner_concurrency=3, ignore_manifest_shard_overhead=True)
            self.assertEqual(len(plan.buckets), 2)
            self.assertEqual({t.test_id for b in plan.buckets for t in b}, {t.test_id for t in tests})
            # Explicit shard_overhead_ms overrides still validate fail-closed.
            with self.assertRaises(mws.ShardSelectionError):
                mws.partition_tests_lpt(
                    tests, 2, weights, shard_overhead_ms={3: 5_000}, runner_concurrency=3, ignore_manifest_shard_overhead=True
                )
            base_cmd = [
                sys.executable, str(CLI_SHIM), "--test-list-json", str(list_path),
                "--weights-file", str(MACOS_WEIGHTS_FILE), "--shard", "1", "--shard-count", "2",
                "--runner-concurrency", "3", "--base-config", str(BASE_NEXTEST_CONFIG),
            ]
            # CLI fails closed without --ignore-manifest-shard-overhead at --shard-count 2.
            fail_res = subprocess.run([*base_cmd, "--output-config", str(tmp_path / "fail-2.toml")], capture_output=True, text=True, check=False)
            self.assertNotEqual(fail_res.returncode, 0)
            self.assertIn("error:", fail_res.stderr)
            # CLI succeeds with --ignore-manifest-shard-overhead at --shard-count 2.
            out_ok = tmp_path / "ok-2.toml"
            ok_res = subprocess.run([*base_cmd, "--ignore-manifest-shard-overhead", "--output-config", str(out_ok)], capture_output=True, text=True, check=False)
            self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
            self.assertIn("[profile.ci-weighted-shard]", out_ok.read_text(encoding="utf-8"))

    def test_concurrency_aware_lpt_reduces_shard_4_weight_by_roughly_3x(self) -> None:
        weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)
        self.assertEqual(weights.shard_overhead_ms.get(4), 13_000)

        # Build a realistic workload with enough total test weight and fine-grained
        # backfill tests across 4 shards so 3-vCPU parallel packing has ample headroom
        # above shard 4's 13s wall overhead without large-chunk quantization skew.
        suites = self._sample_suites()
        extra_cases = {
            f"prop_git_import::extra_case_{i}": _tc() for i in range(16)
        }
        extra_cases.update({f"cli_git_export::case_{i}": _tc() for i in range(80)})
        suites["pqvcs-cli::cli_git_integration"]["testcases"].update(extra_cases)  # type: ignore[union-attr]
        with tempfile.TemporaryDirectory() as tmp:
            list_path = Path(tmp) / "list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(suites)),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)

        rules = mws.load_threads_required_rules(BASE_NEXTEST_CONFIG, profile_name="ci")

        def _assigned_weight_ms(plan: mws.PartitionPlan, shard_idx: int) -> int:
            total = 0
            for test in plan.buckets[shard_idx - 1]:
                if test.ignored:
                    continue
                w = weights.lookup_weight_ms(test)
                total += w if w is not None else weights.default_weight_ms
            return total

        plan_c1_zero = mws.partition_tests_lpt(
            tests, 4, weights, shard_overhead_ms={4: 0}, runner_concurrency=1
        )
        plan_c1_12s = mws.partition_tests_lpt(
            tests, 4, weights, shard_overhead_ms={4: 12_000}, runner_concurrency=1
        )
        plan_c3_zero = mws.partition_tests_lpt(
            tests, 4, weights, shard_overhead_ms={4: 0}, runner_concurrency=3, threads_required_rules=rules
        )
        plan_c3_13s = mws.partition_tests_lpt(
            tests, 4, weights, runner_concurrency=3, threads_required_rules=rules
        )

        scalar_reduction_12s = _assigned_weight_ms(plan_c1_zero, 4) - _assigned_weight_ms(plan_c1_12s, 4)
        c3_reduction_13s = _assigned_weight_ms(plan_c3_zero, 4) - _assigned_weight_ms(plan_c3_13s, 4)

        self.assertGreater(scalar_reduction_12s, 5_000)
        # 13.0s across 3 parallel slots budgets ~39s of scalar test work vs ~12s under scalar packing (~3.25x).
        self.assertGreaterEqual(c3_reduction_13s, int(scalar_reduction_12s * 2.5))
        self.assertLessEqual(c3_reduction_13s, int(scalar_reduction_12s * 4.0))

        # Deterministic across input ordering and 100% test completeness.
        plan_c3_rev = mws.partition_tests_lpt(
            list(reversed(tests)), 4, weights, runner_concurrency=3, threads_required_rules=rules
        )
        self.assertEqual(plan_c3_13s, plan_c3_rev)
        all_assigned = [t.test_id for bucket in plan_c3_13s.buckets for t in bucket]
        self.assertEqual(len(all_assigned), len(tests))
        self.assertEqual(set(all_assigned), {t.test_id for t in tests})

    def test_threads_required_rules_from_nextest_toml_and_slot_accounting(self) -> None:
        rules = mws.load_threads_required_rules(BASE_NEXTEST_CONFIG, profile_name="ci")
        self.assertTrue(rules, "expected threads-required rules from .config/nextest.toml")

        sim_two_thread = mws.ListedTest(
            package="pqvcs-server-sim",
            binary="sim_atc",
            selector="atc12_at09_real_os_fault_runner::positive_real_os_process_kill_matrix_matches_crash_oracle",
            ignored=False,
        )
        cli_one_thread = mws.ListedTest(
            package="pqvcs-cli",
            binary="cli_git_integration",
            selector="prop_git_export::exported_history_is_what_git_expects_shard_0",
            ignored=False,
        )
        self.assertEqual(mws.resolve_threads_required(sim_two_thread, rules, 3), 2)
        self.assertEqual(mws.resolve_threads_required(sim_two_thread, rules, 1), 1)
        self.assertEqual(mws.resolve_threads_required(cli_one_thread, rules, 3), 1)

        # Verify a 2-thread test occupies 2 of 3 slots on a shard so makespan accounts for it.
        t_wide = sim_two_thread
        t_a = mws.ListedTest("pqvcs-cli", "bin", "unit::a", False)
        t_b = mws.ListedTest("pqvcs-cli", "bin", "unit::b", False)
        t_c = mws.ListedTest("pqvcs-cli", "bin", "unit::c", False)
        synth_weights = mws.ShardWeights(
            default_weight_ms=10_000,
            test_weights_ms={},
            module_weights_ms={},
            binary_weights_ms={},
            shard_overhead_ms={},
        )
        # On 1 shard with C=3:
        # - t_wide (2 threads, 10s) occupies slots [10s, 10s, 0s] -> makespan 10s
        # - t_a (1 thread, 10s) fills the 3rd slot -> [10s, 10s, 10s] -> makespan 10s
        # - t_b (1 thread, 10s) spills to 20s -> [10s, 10s, 20s] -> makespan 20s
        plan_with_rules = mws.partition_tests_lpt(
            [t_wide, t_a, t_b],
            1,
            synth_weights,
            runner_concurrency=3,
            threads_required_rules=rules,
        )
        self.assertEqual(plan_with_rules.shard_loads_ms, (20_000,))

        # Without the threads-required=2 rule, 3 single-thread 10s tests fit in 3 slots in 10s.
        plan_without_rules = mws.partition_tests_lpt(
            [t_wide, t_a, t_b],
            1,
            synth_weights,
            runner_concurrency=3,
            threads_required_rules=(),
        )
        self.assertEqual(plan_without_rules.shard_loads_ms, (10_000,))

        # Across 2 shards with C=3, t_wide (2 slots) + t_a + t_b + t_c must balance to 10s makespan each.
        plan_two_shards = mws.partition_tests_lpt(
            [t_wide, t_a, t_b, t_c],
            2,
            synth_weights,
            runner_concurrency=3,
            threads_required_rules=rules,
        )
        self.assertEqual(plan_two_shards.shard_loads_ms, (10_000, 10_000))

        # Custom num-cpus rule reserves all runner_concurrency slots.
        with tempfile.TemporaryDirectory() as tmp:
            custom_toml = Path(tmp) / "nextest.toml"
            custom_toml.write_text(
                '[profile.ci]\n'
                '[[profile.ci.overrides]]\n'
                'filter = "package(=pqvcs-cli) & test(=unit::a)"\n'
                'threads-required = "num-cpus"\n',
                encoding="utf-8",
            )
            custom_rules = mws.load_threads_required_rules(custom_toml, profile_name="ci")
            self.assertEqual(mws.resolve_threads_required(t_a, custom_rules, 3), 3)

    def test_cli_runner_concurrency_flag_and_fail_closed_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "list.json"
            list_path.write_text(
                json.dumps(_make_test_list_payload(self._sample_suites())),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)
            weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)

            # Valid CLI invocation with --runner-concurrency 3
            out_cfg = tmp_path / "shard-4.toml"
            res = subprocess.run(
                [
                    sys.executable, str(CLI_SHIM), "--test-list-json", str(list_path),
                    "--weights-file", str(MACOS_WEIGHTS_FILE), "--shard", "4", "--shard-count", "4",
                    "--runner-concurrency", "3", "--base-config", str(BASE_NEXTEST_CONFIG),
                    "--output-config", str(out_cfg),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("macos weighted shard 4/4:", res.stdout)
            self.assertTrue(out_cfg.is_file())

            # Fail-closed on invalid runner_concurrency
            for bad_c in (0, -1, True):
                with self.assertRaises(mws.ShardSelectionError):
                    mws.partition_tests_lpt(tests, 4, weights, runner_concurrency=bad_c)  # type: ignore[arg-type]

            for bad_cli_c in ("0", "-2"):
                bad_res = subprocess.run(
                    [
                        sys.executable, str(CLI_SHIM), "--test-list-json", str(list_path),
                        "--weights-file", str(MACOS_WEIGHTS_FILE), "--shard", "1", "--shard-count", "4",
                        "--runner-concurrency", bad_cli_c, "--base-config", str(BASE_NEXTEST_CONFIG),
                        "--output-config", str(tmp_path / "bad-c.toml"),
                    ],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(bad_res.returncode, 0)
                self.assertIn("error:", bad_res.stderr)

    def test_affinity_first_sort_balances_narrow_affinity_binaries_before_wide_atomic_units(self) -> None:
        # 3 split binaries (80s each, 16 x 5s tests -> k=2 affinity shards) + 14 atomic binaries
        # (40s each -> k=1, all 4 shards): sorting by len(affinity) ascending places restricted
        # tests first so wide atomic binaries backfill evenly (200s per shard, 0ms spread).
        tests = [
            mws.ListedTest("pqvcs-cli", f"split_{lbl}", f"mod_{lbl}::case_{i}", False)
            for lbl in ("a", "b", "c")
            for i in range(16)
        ] + [
            mws.ListedTest("pqvcs-atom", f"atom_{i:02d}", "unit::case_0", False)
            for i in range(14)
        ]
        weights = mws.ShardWeights(
            default_weight_ms=250,
            test_weights_ms={},
            module_weights_ms={
                "pqvcs-cli::mod_a": 5_000,
                "pqvcs-cli::mod_b": 5_000,
                "pqvcs-cli::mod_c": 5_000,
                "pqvcs-atom::unit": 40_000,
            },
            binary_weights_ms={},
            shard_overhead_ms={},
        )
        plan = mws.partition_tests_lpt(tests, 4, weights, runner_concurrency=1)
        self.assertEqual(plan.shard_loads_ms, (200_000, 200_000, 200_000, 200_000))
        self.assertEqual(plan.estimated_spread_ms, 0)
        self.assertEqual(plan, mws.partition_tests_lpt(list(reversed(tests)), 4, weights, runner_concurrency=1))

        # Edge cases: shard_count=1 and single-binary suites share identical affinity width and fall back to weight.
        plan_single_shard = mws.partition_tests_lpt(tests, 1, weights, runner_concurrency=1)
        self.assertEqual(plan_single_shard.shard_loads_ms, (800_000,))
        single_bin_tests = [mws.ListedTest("pqvcs-cli", "only_bin", f"mod_a::t_{i}", False) for i in range(8)]
        plan_single_bin = mws.partition_tests_lpt(single_bin_tests, 4, weights, runner_concurrency=1)
        self.assertEqual(plan_single_bin.shard_loads_ms, (10_000, 10_000, 10_000, 10_000))


if __name__ == "__main__":
    unittest.main()
