#!/usr/bin/env python3
"""Unit tests for scripts/macos_weighted_shard.py and scripts/macos-weighted-shard.py."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import textwrap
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
UPDATE_WEIGHTS_SCRIPT = ROOT / "scripts" / "update-windows-shard-weights.py"
REFRESH_MACOS_WORKFLOW = ROOT / ".github" / "workflows" / "refresh-macos-shard-weights.yml"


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

    def test_checked_in_macos_weights_manifest_is_valid_schema_v1(self) -> None:
        self.assertTrue(MACOS_WEIGHTS_FILE.is_file(), f"Missing {MACOS_WEIGHTS_FILE}")
        weights = mws.load_shard_weights(MACOS_WEIGHTS_FILE)
        self.assertEqual(weights.default_weight_ms, 50)
        self.assertGreater(len(weights.module_weights_ms), 0)
        self.assertGreater(len(weights.test_weights_ms), 0)
        self.assertEqual(mws.DEFAULT_WEIGHTS_FILE, Path(".config/macos-shard-weights.json"))

    def _write_fake_nextest(self, tmp_path: Path, test_list_payload: dict[str, object]) -> tuple[Path, Path]:
        args_log = tmp_path / "nextest-args.json"
        list_payload_file = tmp_path / "fake-list-payload.json"
        list_payload_file.write_text(json.dumps(test_list_payload), encoding="utf-8")
        fake_bin = tmp_path / "fake-cargo-nextest"
        fake_bin.write_text(
            textwrap.dedent(
                f"""\
                #!{sys.executable}
                import json, sys
                from pathlib import Path

                argv = sys.argv[1:]
                log_path = Path({str(args_log)!r})
                existing = json.loads(log_path.read_text(encoding="utf-8")) if log_path.exists() else []
                existing.append(argv)
                log_path.write_text(json.dumps(existing), encoding="utf-8")

                if len(argv) >= 2 and argv[0] == "nextest" and argv[1] == "list":
                    print(Path({str(list_payload_file)!r}).read_text(encoding="utf-8"))
                    raise SystemExit(0)

                if len(argv) >= 2 and argv[0] == "nextest" and argv[1] == "run":
                    profile = "ci"
                    workspace = Path(".")
                    for i, token in enumerate(argv):
                        if token == "--profile" and i + 1 < len(argv):
                            profile = argv[i + 1]
                        elif token == "--workspace-remap" and i + 1 < len(argv):
                            workspace = Path(argv[i + 1])
                    junit_path = workspace / "target" / "nextest" / profile / "junit.xml"
                    junit_path.parent.mkdir(parents=True, exist_ok=True)
                    junit_path.write_text(
                        f'<testsuites name="{{profile}}"><testsuite name="pqvcs-sign::pqvcs_sign">'
                        '<testcase name="sign::case_0" classname="pqvcs-sign::pqvcs_sign" time="1.25" />'
                        '</testsuite></testsuites>\\n',
                        encoding="utf-8",
                    )
                    raise SystemExit(0)

                raise SystemExit(2)
                """
            ),
            encoding="utf-8",
        )
        fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return fake_bin, args_log

    def test_run_nextest_lists_from_archive_runs_weighted_profile_and_syncs_junit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            workspace = tmp_path / "ws"
            workspace.mkdir()
            archive = tmp_path / "macos-nextest-archive.tar.zst"
            archive.write_bytes(b"fake-archive")
            fake_bin, args_log = self._write_fake_nextest(
                tmp_path, _make_test_list_payload(self._sample_suites())
            )

            res = subprocess.run(
                [
                    sys.executable,
                    str(CLI_SHIM),
                    "--archive-file",
                    str(archive),
                    "--workspace-remap",
                    str(workspace),
                    "--weights-file",
                    str(MACOS_WEIGHTS_FILE),
                    "--shard",
                    "2",
                    "--shard-count",
                    "4",
                    "--base-config",
                    str(BASE_NEXTEST_CONFIG),
                    "--nextest-bin",
                    str(fake_bin),
                    "--run-nextest",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("macos weighted shard 2/4:", res.stdout)

            calls = json.loads(args_log.read_text(encoding="utf-8"))
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][:3], ["nextest", "list", "--archive-file"])
            self.assertEqual(calls[1][:3], ["nextest", "run", "--archive-file"])
            self.assertIn("--profile", calls[1])
            self.assertIn("ci-weighted-shard", calls[1])
            self.assertNotIn("--partition", calls[1])

            synced_junit = workspace / "target" / "nextest" / "ci" / "junit.xml"
            self.assertTrue(synced_junit.is_file(), "expected JUnit XML synced to target/nextest/ci/junit.xml")
            self.assertIn("ci-weighted-shard", synced_junit.read_text(encoding="utf-8"))

    def test_run_nextest_falls_back_to_hash_partition_on_missing_or_malformed_weights(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "macos-nextest-archive.tar.zst"
            archive.write_bytes(b"fake-archive")
            bad_json = tmp_path / "malformed.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            wrong_schema = tmp_path / "wrong-schema.json"
            wrong_schema.write_text(json.dumps({"schema_version": 99, "test_weights_secs": {"a::b": 1.0}}), encoding="utf-8")
            empty_weights = tmp_path / "empty.json"
            empty_weights.write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
            missing_weights = tmp_path / "does-not-exist.json"

            for label, weights_path in (
                ("missing", missing_weights),
                ("malformed", bad_json),
                ("wrong_schema", wrong_schema),
                ("empty", empty_weights),
            ):
                with self.subTest(fallback_case=label):
                    case_dir = tmp_path / label
                    workspace = case_dir / "ws"
                    workspace.mkdir(parents=True)
                    fake_bin, args_log = self._write_fake_nextest(
                        case_dir, _make_test_list_payload(self._sample_suites())
                    )
                    res = subprocess.run(
                        [
                            sys.executable,
                            str(CLI_SHIM),
                            "--archive-file",
                            str(archive),
                            "--workspace-remap",
                            str(workspace),
                            "--weights-file",
                            str(weights_path),
                            "--shard",
                            "3",
                            "--shard-count",
                            "4",
                            "--base-config",
                            str(BASE_NEXTEST_CONFIG),
                            "--nextest-bin",
                            str(fake_bin),
                            "--run-nextest",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                    self.assertIn("falling back to deterministic hash partitioning", res.stderr)
                    self.assertIn("hash:3/4", res.stdout)

                    calls = json.loads(args_log.read_text(encoding="utf-8"))
                    self.assertEqual(len(calls), 1)
                    self.assertIn("--partition", calls[0])
                    self.assertIn("hash:3/4", calls[0])
                    self.assertIn("ci", calls[0])
                    self.assertTrue((workspace / "target" / "nextest" / "ci" / "junit.xml").is_file())

    def test_refresh_workflow_and_manifest_regeneration_from_macos_junits(self) -> None:
        self.assertTrue(REFRESH_MACOS_WORKFLOW.is_file(), f"Missing {REFRESH_MACOS_WORKFLOW}")
        wf_text = REFRESH_MACOS_WORKFLOW.read_text(encoding="utf-8")
        for snippet in (
            "macos-shard-junit-*",
            ".config/macos-shard-weights.json",
            "scripts/update-windows-shard-weights.py",
            "--omit-windows-overheads",
            "chore/refresh-macos-shard-weights",
        ):
            self.assertIn(snippet, wf_text)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            junit_dir = tmp_path / "junits"
            junit_dir.mkdir()
            (junit_dir / "shard-1.xml").write_text(
                textwrap.dedent(
                    """\
                    <?xml version="1.0" encoding="UTF-8"?>
                    <testsuites name="nextest-run">
                      <testsuite name="pqvcs-cli::cli_git_integration">
                        <testcase name="prop_git_export::case_0" classname="pqvcs-cli::cli_git_integration" time="12.5" />
                        <testcase name="prop_git_export::fast" classname="pqvcs-cli::cli_git_integration" time="0.05" />
                      </testsuite>
                    </testsuites>
                    """
                ),
                encoding="utf-8",
            )
            out_manifest = tmp_path / "macos-shard-weights.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(UPDATE_WEIGHTS_SCRIPT),
                    str(junit_dir),
                    "--output",
                    str(out_manifest),
                    "--default-weight",
                    "0.05",
                    "--omit-windows-overheads",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            raw = json.loads(out_manifest.read_text(encoding="utf-8"))
            self.assertEqual(raw["schema_version"], 1)
            self.assertNotIn("shard_overhead_secs", raw)
            self.assertNotIn("m7_probe_overhead_secs", raw)
            loaded = mws.load_shard_weights(out_manifest)
            self.assertEqual(
                loaded.test_weights_ms["pqvcs-cli::cli_git_integration::prop_git_export::case_0"],
                12_500,
            )


if __name__ == "__main__":
    unittest.main()
