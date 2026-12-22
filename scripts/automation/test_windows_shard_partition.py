import importlib.util
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "windows-shard-partition.py"
WEIGHTS = ROOT / ".config" / "windows-shard-weights.json"
NEXTEST_CONFIG = ROOT / ".config" / "nextest.toml"


def load_module():
    spec = importlib.util.spec_from_file_location("windows_shard_partition", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MOD = load_module()


class WindowsShardPartitionTest(unittest.TestCase):
    def test_checked_in_weights_table_is_valid_and_covers_heavy_suites(self) -> None:
        default_weight, rules = MOD.load_weights(WEIGHTS)
        self.assertGreater(default_weight, 0.0)
        patterns = [pattern for pattern, _ in rules]
        for expected in (
            "m6_journey::",
            "m6_export::",
            "m6_pilot::",
            "cli_git_import::",
            "backend_prop_",
        ):
            self.assertIn(expected, patterns)

    def test_lpt_packs_heavy_suites_across_distinct_shards(self) -> None:
        default_weight, rules = MOD.load_weights(WEIGHTS)
        tests = [
            ("pqvcs-server-sim::integration", f"m6_journey::m6_journey_case_{i}")
            for i in range(4)
        ] + [
            ("pqvcs-server-sim::integration", f"m6_export::m6_export_case_{i}")
            for i in range(4)
        ] + [
            ("pqvcs-server-sim::integration", f"m6_pilot::m6_pilot_case_{i}")
            for i in range(4)
        ] + [
            ("pqvcs-cli::cli_integration", f"cli_git_import::import_case_{i}")
            for i in range(4)
        ] + [
            ("pqvcs-kernel::integration", f"backend_prop_oplog::case_{i}")
            for i in range(4)
        ] + [
            ("pqvcs-cli::cli_integration", f"unit::fast_test_{i:03d}")
            for i in range(120)
        ]

        shards, loads = MOD.partition_tests_lpt(tests, 8, default_weight, rules)
        MOD.verify_partition_completeness(tests, shards, 8)

        # Heavy tests should be spread evenly so total load spread stays tight.
        self.assertLessEqual(max(loads) - min(loads), 10.0, f"unbalanced loads: {loads}")
        # Every shard receives tests and no shard gets more than one m6_journey test.
        for shard_tests in shards:
            journey_count = sum(1 for _, name in shard_tests if "m6_journey::" in name)
            self.assertLessEqual(journey_count, 1)

    def test_partition_is_deterministic_regardless_of_input_order(self) -> None:
        default_weight, rules = MOD.load_weights(WEIGHTS)
        tests = [
            ("pqvcs-server-sim::integration", "m6_journey::a"),
            ("pqvcs-server-sim::integration", "m6_export::b"),
            ("pqvcs-cli::cli_integration", "cli_git_import::c"),
            ("pqvcs-cli::cli_integration", "alpha::t1"),
            ("pqvcs-cli::cli_integration", "beta::t2"),
            ("pqvcs-kernel::lib", "gamma::t3"),
            ("pqvcs-kernel::lib", "delta::t4"),
            ("pqvcs-sign::lib", "epsilon::t5"),
        ]
        shards_a, loads_a = MOD.partition_tests_lpt(tests, 8, default_weight, rules)
        shards_b, loads_b = MOD.partition_tests_lpt(list(reversed(tests)), 8, default_weight, rules)
        self.assertEqual(shards_a, shards_b)
        self.assertEqual(loads_a, loads_b)

    def test_verify_partition_completeness_rejects_overlap_and_omission(self) -> None:
        all_tests = [
            ("pkg::bin", "t1"),
            ("pkg::bin", "t2"),
            ("pkg::bin", "t3"),
            ("pkg::bin", "t4"),
        ]
        # Valid partition passes.
        MOD.verify_partition_completeness(
            all_tests,
            [[("pkg::bin", "t1"), ("pkg::bin", "t2")], [("pkg::bin", "t3"), ("pkg::bin", "t4")]],
            2,
        )
        # Overlap fails.
        with self.assertRaisesRegex(ValueError, "overlap"):
            MOD.verify_partition_completeness(
                all_tests,
                [
                    [("pkg::bin", "t1"), ("pkg::bin", "t2")],
                    [("pkg::bin", "t2"), ("pkg::bin", "t3"), ("pkg::bin", "t4")],
                ],
                2,
            )
        # Omission fails.
        with self.assertRaisesRegex(ValueError, "missing"):
            MOD.verify_partition_completeness(
                all_tests,
                [[("pkg::bin", "t1"), ("pkg::bin", "t2")], [("pkg::bin", "t3")]],
                2,
            )

    def test_cli_generates_valid_toml_and_disjoint_union_across_8_shards(self) -> None:
        list_payload = {
            "rust-suites": {
                "pqvcs-server-sim::integration": {
                    "status": "listed",
                    "binary-id": "pqvcs-server-sim::integration",
                    "testcases": {
                        "m6_journey::flow_a": {"filter-match": {"status": "matches"}},
                        "m6_export::flow_b": {"filter-match": {"status": "matches"}},
                        "skipped::not_matched": {"filter-match": {"status": "mismatch"}},
                    },
                },
                "pqvcs-cli::cli_integration": {
                    "status": "listed",
                    "binary-id": "pqvcs-cli::cli_integration",
                    "testcases": {
                        f"cli::case_{i}": {"filter-match": {"status": "matches"}}
                        for i in range(20)
                    }
                    | {
                        r"special::case(with)\parens": {"filter-match": {"status": "matches"}},
                    },
                },
                "pqvcs-skipped::bin": {
                    "status": "skipped",
                    "binary-id": "pqvcs-skipped::bin",
                    "testcases": {
                        "ignored::case": {"filter-match": {"status": "matches"}},
                    },
                },
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            list_path = tmp_dir / "list.json"
            list_path.write_text(json.dumps(list_payload), encoding="utf-8")

            seen_filters: list[str] = []
            for shard in range(1, 9):
                out_path = tmp_dir / f"shard-{shard}.toml"
                prop_filter = (
                    f"(package(=pqvcs-cli) & test(/^(backend_)?prop_.*::/) "
                    f"& test(/_shard_{shard - 1}$/))"
                )
                result = subprocess.run(
                    [
                        sys.executable,
                        "-S",
                        str(SCRIPT),
                        "--list-json",
                        str(list_path),
                        "--weights",
                        str(WEIGHTS),
                        "--shard",
                        str(shard),
                        "--shard-count",
                        "8",
                        "--sharded-property-filter",
                        prop_filter,
                        "--base-config",
                        str(NEXTEST_CONFIG),
                        "--output",
                        str(out_path),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("completeness verified across all 8 shards", result.stdout)
                parsed = tomllib.loads(out_path.read_text(encoding="utf-8"))
                combined = parsed["profile"]["ci-windows-shard-combined"]
                self.assertEqual(combined["inherits"], "ci-windows-shard")
                self.assertIn(prop_filter, combined["default-filter"])
                seen_filters.append(combined["default-filter"])

            # Escaped special test name must appear in exactly one shard filter.
            escaped = r"test(=special::case(with\)\\parens)"
            matches = [f for f in seen_filters if escaped in f]
            self.assertEqual(len(matches), 1)
            # Non-matching and skipped tests must never appear.
            for f in seen_filters:
                self.assertNotIn("skipped::not_matched", f)
                self.assertNotIn("ignored::case", f)

    def test_cli_preflight_json_is_scoped_to_selected_shard_tests(self) -> None:
        list_payload = {
            "rust-suites": {
                "pqvcs-build-firewall::pqvcs-build-firewall": {
                    "status": "listed",
                    "package-name": "pqvcs-build-firewall",
                    "binary-id": "pqvcs-build-firewall",
                    "testcases": {
                        "tests::firewall_case": {"filter-match": {"status": "matches"}},
                    },
                },
                "pqvcs-server-sim::integration": {
                    "status": "listed",
                    "package-name": "pqvcs-server-sim",
                    "binary-id": "pqvcs-server-sim::integration",
                    "testcases": {
                        "m6_journey::flow_a": {"filter-match": {"status": "matches"}},
                        "other::unrelated": {"filter-match": {"status": "matches"}},
                    },
                },
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            list_path = tmp_dir / "list.json"
            list_path.write_text(json.dumps(list_payload), encoding="utf-8")

            offline_metadata_shards = 0
            m7_probe_shards = 0
            for shard in range(1, 9):
                out_path = tmp_dir / f"shard-{shard}.toml"
                preflight_path = tmp_dir / f"preflight-{shard}.json"
                subprocess.run(
                    [
                        sys.executable,
                        "-S",
                        str(SCRIPT),
                        "--list-json",
                        str(list_path),
                        "--weights",
                        str(WEIGHTS),
                        "--shard",
                        str(shard),
                        "--shard-count",
                        "8",
                        "--sharded-property-filter",
                        f"test(/_shard_{shard - 1}$/)",
                        "--base-config",
                        str(NEXTEST_CONFIG),
                        "--output",
                        str(out_path),
                        "--preflight-json",
                        str(preflight_path),
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                preflight = json.loads(preflight_path.read_text(encoding="utf-8"))
                if preflight["needs_offline_metadata"]:
                    offline_metadata_shards += 1
                if preflight["needs_m7_offline_probe"]:
                    m7_probe_shards += 1

            self.assertEqual(offline_metadata_shards, 1)
            self.assertEqual(m7_probe_shards, 1)


if __name__ == "__main__":
    unittest.main()
