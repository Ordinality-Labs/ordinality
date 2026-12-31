#!/usr/bin/env python3
"""CLI tests for weighted nextest shard planning."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import macos_weighted_shard as mws
    from scripts.automation.macos_weighted_shard_test_support import (
        BASE_NEXTEST_CONFIG,
        CLI_SHIM,
        LINUX_WEIGHTS_FILE,
        MACOS_WEIGHTS_FILE,
        make_test_list_payload,
        sample_suites,
    )
except ModuleNotFoundError:
    import macos_weighted_shard as mws
    from macos_weighted_shard_test_support import (
        BASE_NEXTEST_CONFIG,
        CLI_SHIM,
        LINUX_WEIGHTS_FILE,
        MACOS_WEIGHTS_FILE,
        make_test_list_payload,
        sample_suites,
    )


class MacosWeightedShardCliTest(unittest.TestCase):
    def test_cli_end_to_end_generates_complete_four_shard_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "macos-nextest-list.json"
            list_path.write_text(
                json.dumps(make_test_list_payload(sample_suites())),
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

    def test_cli_shard_overhead_override_and_fail_closed_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "list.json"
            list_path.write_text(
                json.dumps(make_test_list_payload(sample_suites())),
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

    def test_cli_runner_concurrency_flag_and_fail_closed_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "list.json"
            list_path.write_text(
                json.dumps(make_test_list_payload(sample_suites())),
                encoding="utf-8",
            )
            tests = mws.load_nextest_list(list_path)
            weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)

            # Valid CLI invocation with --runner-concurrency 3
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
                    "--runner-concurrency",
                    "3",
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
            self.assertTrue(out_cfg.is_file())

            # Fail-closed on invalid runner_concurrency
            for bad_c in (0, -1, True):
                with self.assertRaises(mws.ShardSelectionError):
                    mws.partition_tests_lpt(tests, 4, weights, runner_concurrency=bad_c)  # type: ignore[arg-type]

            for bad_cli_c in ("0", "-2"):
                bad_res = subprocess.run(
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
                        "4",
                        "--runner-concurrency",
                        bad_cli_c,
                        "--base-config",
                        str(BASE_NEXTEST_CONFIG),
                        "--output-config",
                        str(tmp_path / "bad-c.toml"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(bad_res.returncode, 0)
                self.assertIn("error:", bad_res.stderr)

    def test_ignore_manifest_shard_overheads_for_two_shard_pr_core(self) -> None:
        weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)
        self.assertIn(4, weights.shard_overhead_ms)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            list_path = tmp_path / "list.json"
            list_path.write_text(json.dumps(make_test_list_payload(sample_suites())), encoding="utf-8")
            tests = mws.load_nextest_list(list_path)

            def _run_two_shard_cli(shard_idx: str, out_name: str, *extra: str) -> subprocess.CompletedProcess[str]:
                cmd = [
                    sys.executable, str(CLI_SHIM),
                    "--test-list-json", str(list_path), "--weights-file", str(MACOS_WEIGHTS_FILE),
                    *extra, "--shard", shard_idx, "--shard-count", "2",
                    "--base-config", str(BASE_NEXTEST_CONFIG), "--output-config", str(tmp_path / out_name),
                ]
                return subprocess.run(cmd, capture_output=True, text=True, check=False)

            # Default behavior fails closed when manifest overhead index (4) exceeds shard_count (2).
            with self.assertRaises(mws.ShardSelectionError):
                mws.partition_tests_lpt(tests, 2, weights)
            fail_cli = _run_two_shard_cli("1", "fail-shard-1.toml")
            self.assertNotEqual(fail_cli.returncode, 0)
            self.assertIn("outside valid range 1..2", fail_cli.stderr)

            # Ignoring manifest overheads succeeds for 2 shards (with runner_concurrency=3) and 100% coverage.
            plan = mws.partition_tests_lpt(
                tests, 2, weights, ignore_manifest_shard_overheads=True, runner_concurrency=3
            )
            all_assigned = [t.test_id for bucket in plan.buckets for t in bucket]
            self.assertEqual(len(all_assigned), len(tests))
            self.assertEqual(set(all_assigned), {t.test_id for t in tests})

            for shard_idx in ("1", "2"):
                out_name = f"pr-core-shard-{shard_idx}.toml"
                ok_cli = _run_two_shard_cli(
                    shard_idx, out_name, "--ignore-manifest-shard-overheads", "--runner-concurrency", "3"
                )
                self.assertEqual(ok_cli.returncode, 0, ok_cli.stdout + ok_cli.stderr)
                self.assertIn(f"macos weighted shard {shard_idx}/2:", ok_cli.stdout)
                self.assertTrue((tmp_path / out_name).is_file())

            # Explicit CLI overrides still apply and fail closed when combined with --ignore-manifest-shard-overheads.
            plan_override = mws.partition_tests_lpt(
                tests, 2, weights, shard_overhead_ms={2: 20_000}, ignore_manifest_shard_overheads=True
            )
            self.assertLess(len(plan_override.buckets[1]), len(plan_override.buckets[0]))
            with self.assertRaises(mws.ShardSelectionError):
                mws.partition_tests_lpt(
                    tests, 2, weights, shard_overhead_ms={3: 5_000}, ignore_manifest_shard_overheads=True
                )
            oob_cli = _run_two_shard_cli(
                "1", "oob-shard-1.toml", "--ignore-manifest-shard-overheads", "--shard-overhead-secs", "3=5.0"
            )
            self.assertNotEqual(oob_cli.returncode, 0)
            self.assertIn("outside valid range 1..2", oob_cli.stderr)


if __name__ == "__main__":
    unittest.main()
