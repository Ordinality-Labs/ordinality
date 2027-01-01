"""Unit and workflow-contract tests for per-shard nextest archive partitioning."""

from __future__ import annotations

import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from scripts import check_archive_bin_allowlist as allowlist_mod
from scripts import partition_nextest_archive as pna
from scripts.automation import macos_weighted_shard as mws
from scripts.automation.harness_helpers import read_check_ps1_text, read_check_sh_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


def _build_synthetic_archive(
    dest_tar: Path,
    *,
    test_binaries: dict[str, tuple[str, int]],
    non_test_binaries: dict[str, tuple[str, int]],
) -> None:
    """Create a realistic uncompressed nextest `.tar` archive for local testing."""
    rust_binaries: dict[str, object] = {}
    non_test_meta: dict[str, list[dict[str, object]]] = {}

    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "stage"
        (stage / "target" / "debug" / "deps").mkdir(parents=True)
        (stage / "target" / "nextest").mkdir(parents=True)

        for binary_id, (pkg_name, size_bytes) in test_binaries.items():
            bin_slug = binary_id.replace("::", "_")
            rel_path = f"target/debug/deps/{bin_slug}-abc123"
            abs_path = stage / rel_path
            abs_path.write_bytes(bytes([0x5A]) * size_bytes)
            rust_binaries[binary_id] = {
                "binary-id": binary_id,
                "binary-name": binary_id.split("::", 1)[-1],
                "package-id": f"path+file:///repo/crates/{pkg_name}#{pkg_name}@0.1.0",
                "kind": "test",
                "binary-path": rel_path,
                "build-platform": "target",
            }

        for bin_name, (pkg_name, size_bytes) in non_test_binaries.items():
            rel_path = f"target/debug/{bin_name}"
            abs_path = stage / rel_path
            abs_path.write_bytes(bytes([0xA5]) * size_bytes)
            pkg_id = f"path+file:///repo/crates/{pkg_name}#{pkg_name}@0.1.0"
            non_test_meta.setdefault(pkg_id, []).append(
                {
                    "name": bin_name,
                    "kind": "bin-exe",
                    "path": rel_path,
                }
            )

        metadata = {
            "rust-binaries": rust_binaries,
            "rust-build-meta": {
                "target-directory": "target",
                "non-test-binaries": non_test_meta,
            },
        }
        (stage / "target" / "nextest" / "binaries-metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
        )
        (stage / "target" / "nextest" / "cargo-metadata.json").write_text(
            json.dumps({"packages": [], "workspace_members": []}) + "\n",
            encoding="utf-8",
        )

        with tarfile.open(dest_tar, "w") as tf:
            for item in sorted(stage.rglob("*")):
                if item.is_file():
                    tf.add(item, arcname=item.relative_to(stage).as_posix())


def _read_tar_members(tar_path: Path) -> tuple[set[str], dict[str, object]]:
    with tarfile.open(tar_path, "r") as tf:
        names = set(tf.getnames())
        meta_file = tf.extractfile("target/nextest/binaries-metadata.json")
        assert meta_file is not None
        meta = json.loads(meta_file.read().decode("utf-8"))
    return names, meta


class PartitionNextestArchiveTests(unittest.TestCase):
    root_analysis: allowlist_mod.WorkspaceAllowlistAnalysis

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.root_analysis = allowlist_mod.analyze_workspace_allowlist(ROOT)

    def test_partition_shrinks_shard_archives_filters_metadata_and_verifies_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base_tar = tmp_path / "base.tar"
            # 4 shards of distinct test binaries (512 KiB each) + allowlisted bins.
            test_bins = {
                "pqvcs-kernel::pqvcs_kernel": ("pqvcs-kernel", 512 * 1024),
                "pqvcs-keystore::pqvcs_keystore": ("pqvcs-keystore", 512 * 1024),
                "pqvcs-sign::integration": ("pqvcs-sign", 512 * 1024),
                "pqvcs-cli::cli_integration": ("pqvcs-cli", 512 * 1024),
                "pqvcs-server-admission::admission": ("pqvcs-server-admission", 256 * 1024),
            }
            non_test_bins = {
                "ord": ("pqvcs-cli", 64 * 1024),
                "pqvcs-sign": ("pqvcs-sign", 64 * 1024),
                "fake_git": ("pqvcs-test-git-shim", 16 * 1024),
                "filter_process": ("pqvcs-test-git-shim", 16 * 1024),
                "probe_git": ("pqvcs-test-git-shim", 16 * 1024),
                "race_git": ("pqvcs-test-git-shim", 16 * 1024),
            }
            _build_synthetic_archive(
                base_tar,
                test_binaries=test_bins,
                non_test_binaries=non_test_bins,
            )
            plan_path = tmp_path / "plan.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "platform": "linux",
                        "shard_count": 4,
                        "shards": {
                            "1": {"binary_ids": ["pqvcs-kernel::pqvcs_kernel"], "packages": ["pqvcs-kernel"]},
                            "2": {"binary_ids": ["pqvcs-keystore::pqvcs_keystore"], "packages": ["pqvcs-keystore"]},
                            "3": {"binary_ids": ["pqvcs-sign::integration"], "packages": ["pqvcs-sign"]},
                            "4": {"binary_ids": ["pqvcs-cli::cli_integration"], "packages": ["pqvcs-cli"]},
                        },
                        "extra_archives": {
                            "e5": {
                                "output_filename": "linux-e5-nextest-archive.tar",
                                "binary_ids": [],
                                "packages": ["pqvcs-server-admission"],
                                "packages_match": ["pqvcs-server-admission"],
                                "extra_bins": ["ord"],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            slices = pna.load_slices_from_plan(
                plan_path,
                "linux-nextest-archive",
                extra_shard_bins={"1": ["pqvcs-sign"]},
                archive_ext=".tar",
            )
            out_dir = tmp_path / "out"
            manifest_path = tmp_path / "manifest.json"
            manifest = pna.partition_archive(
                archive_file=base_tar,
                slices=slices,
                output_dir=out_dir,
                repo_root=ROOT,
                zstd_level=1,
                manifest_output=manifest_path,
                allowlist_analysis=self.root_analysis,
            )

            self.assertTrue(manifest_path.is_file())
            base_size = base_tar.stat().st_size

            # Shard 1 has pqvcs-kernel + extra_shard_bin pqvcs-sign, no ord or other test bins.
            s1_names, s1_meta = _read_tar_members(out_dir / "linux-nextest-archive-shard-1.tar")
            self.assertEqual(set(s1_meta["rust-binaries"].keys()), {"pqvcs-kernel::pqvcs_kernel"})
            self.assertIn("target/debug/pqvcs-sign", s1_names)
            self.assertNotIn("target/debug/ord", s1_names)
            self.assertNotIn("target/debug/deps/pqvcs-cli_cli_integration-abc123", s1_names)

            # Shard 4 has pqvcs-cli + transitive allowlisted bins (ord, fake_git, filter_process, probe_git, race_git).
            s4_names, s4_meta = _read_tar_members(out_dir / "linux-nextest-archive-shard-4.tar")
            self.assertEqual(set(s4_meta["rust-binaries"].keys()), {"pqvcs-cli::cli_integration"})
            for expected_bin in ("ord", "fake_git", "filter_process", "probe_git", "race_git"):
                self.assertIn(f"target/debug/{expected_bin}", s4_names)
            self.assertNotIn("target/debug/pqvcs-sign", s4_names)

            # Extra E5 archive matched via packages_match includes pqvcs-server-admission + ord.
            e5_names, e5_meta = _read_tar_members(out_dir / "linux-e5-nextest-archive.tar")
            self.assertEqual(set(e5_meta["rust-binaries"].keys()), {"pqvcs-server-admission::admission"})
            self.assertIn("target/debug/ord", e5_names)

            # Every shard archive must be at least 40% smaller than the monolithic base archive.
            shards_manifest = manifest["shards"]
            assert isinstance(shards_manifest, dict)
            for shard_id, entry in shards_manifest.items():
                assert isinstance(entry, dict)
                shard_size = int(entry["size_bytes"])
                self.assertLess(
                    shard_size,
                    int(base_size * 0.60),
                    f"shard {shard_id} archive ({shard_size}B) did not shrink >=40% vs base ({base_size}B)",
                )

    def test_partition_fails_closed_when_required_allowlisted_binary_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            base_tar = tmp_path / "base.tar"
            _build_synthetic_archive(
                base_tar,
                test_binaries={"pqvcs-cli::cli_integration": ("pqvcs-cli", 32 * 1024)},
                # Missing fake_git / filter_process / probe_git / race_git required by pqvcs-cli!
                non_test_binaries={"ord": ("pqvcs-cli", 16 * 1024)},
            )
            slices = [
                pna.ArchiveSliceSpec(
                    section="shards",
                    entry_id="1",
                    output_filename="shard-1.tar",
                    binary_ids=("pqvcs-cli::cli_integration",),
                    packages=("pqvcs-cli",),
                )
            ]
            with self.assertRaises(pna.PartitionArchiveError) as ctx:
                pna.partition_archive(
                    archive_file=base_tar,
                    slices=slices,
                    output_dir=tmp_path / "out",
                    repo_root=ROOT,
                    zstd_level=1,
                    allowlist_analysis=self.root_analysis,
                )
            self.assertIn("absent from archive", str(ctx.exception))

    def test_macos_binary_aware_grouping_keeps_small_binaries_atomic(self) -> None:
        # 12 small binaries (4 fast tests each) + 1 heavy binary (8 slow tests).
        tests: list[mws.ListedTest] = []
        for idx in range(12):
            pkg = f"pqvcs-small-{idx:02d}"
            for t in range(4):
                tests.append(mws.ListedTest(pkg, f"bin_{idx:02d}", f"unit::t{t}", False))
        for t in range(8):
            tests.append(mws.ListedTest("pqvcs-heavy", "heavy_bin", f"slow::t{t}", False))

        weights = mws.ShardWeights(
            default_weight_ms=100,
            test_weights_ms={
                f"pqvcs-heavy::heavy_bin::slow::t{t}": 20_000 for t in range(8)
            },
            module_weights_ms={},
            binary_weights_ms={},
            shard_overhead_ms={},
        )
        plan = mws.partition_tests_lpt(tests, shard_count=4, weights=weights, runner_concurrency=3)

        # Every small binary must land on exactly 1 shard instead of being sprayed across all 4.
        for idx in range(12):
            pkg = f"pqvcs-small-{idx:02d}"
            shards_holding_pkg = {
                s for s, shard_tests in enumerate(plan.buckets) if any(t.package == pkg for t in shard_tests)
            }
            self.assertEqual(
                len(shards_holding_pkg),
                1,
                f"small binary {pkg} should stay atomic on 1 shard, landed on {shards_holding_pkg}",
            )
        # Heavy binary should still split across all 4 shards for load balance.
        heavy_shards = {
            s for s, shard_tests in enumerate(plan.buckets) if any(t.package == "pqvcs-heavy" for t in shard_tests)
        }
        self.assertEqual(len(heavy_shards), 4)

    def test_workflow_and_scripts_use_fast_zstd_and_partitioned_shard_artifacts(self) -> None:
        workflow = CHECK_WORKFLOW.read_text(encoding="utf-8")
        check_sh = read_check_sh_text(CHECK_SH)
        check_ps1 = read_check_ps1_text(CHECK_PS1)

        # No hardcoded --zstd-level 6 anywhere in check.sh, check.ps1, or check.yml.
        self.assertNotIn("--zstd-level 6", check_sh)
        self.assertNotIn('"--zstd-level", "6"', check_ps1)
        self.assertNotIn("--zstd-level 6", workflow)

        # Configurable fast zstd default = 1.
        self.assertIn('nextest_zstd_level="${ORD_NEXTEST_ZSTD_LEVEL:-1}"', check_sh)
        self.assertIn('ORD_NEXTEST_ZSTD_LEVEL', check_ps1)
        self.assertIn('--zstd-level "${ORD_NEXTEST_ZSTD_LEVEL:-1}"', workflow)

        # Per-shard partitioned archive artifacts and compact helper artifacts across all 3 OSes.
        for expected in (
            '"name": "linux-nextest-helpers"',
            '"name": "linux-nextest-archive-shard-1"',
            '"name": "linux-nextest-archive-shard-4"',
            '"name": "linux-e5-nextest-archive"',
            "name: linux-nextest-archive-shard-${{ matrix.shard }}",
            '"name": "windows-nextest-helpers"',
            '"name": "windows-nextest-archive-shard-1"',
            '"name": "windows-nextest-archive-shard-8"',
            '"name": "windows-e5-nextest-archive"',
            "name: windows-nextest-archive-shard-${{ matrix.shard }}",
            'ORD_WINDOWS_SHARD_RUNNER_THREADS: "4"',
            '"name": "macos-nextest-helpers"',
            '"name": "macos-nextest-archive-shard-1"',
            '"name": "macos-nextest-archive-shard-4"',
            "name: macos-nextest-archive-shard-${{ matrix.shard }}",
            "--extra-shard-bin 4=pqvcs-sign",
            "--extra-shard-bin 4=ord",
        ):
            self.assertIn(expected, workflow)

        # ProductionRefusals binaries are folded into Linux shard 1 rather than uploaded separately.
        self.assertNotIn("linux-production-refusals-archive", workflow)
        self.assertNotIn("--refusals-archive-file", workflow)

    def test_macos_weighted_partition_succeeds_with_hosted_service_and_macos_only_bins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage = root / "stage"
            (stage / "target" / "debug" / "deps").mkdir(parents=True)
            (stage / "target" / "nextest").mkdir(parents=True)
            macos_bins = [
                "fake_git",
                "filter_process",
                "ord",
                "pqvcs-hosted-service",
                "pqvcs-sign",
                "probe_git",
                "race_git",
            ]
            for b in macos_bins:
                (stage / "target" / "debug" / b).write_bytes(b"bin-" + b.encode("utf-8"))
            for tb in ("pqvcs_hosted_service-111", "pqvcs_cli-222", "pqvcs_sign-333", "pqvcs_kernel-444"):
                (stage / "target" / "debug" / "deps" / tb).write_bytes(b"test-" + tb.encode("utf-8"))
            metadata = {
                "rust-binaries": {
                    "pqvcs-hosted-service::integration": {"binary-path": "debug/deps/pqvcs_hosted_service-111"},
                    "pqvcs-cli::cli_core_integration": {"binary-path": "debug/deps/pqvcs_cli-222"},
                    "pqvcs-sign::smoke": {"binary-path": "debug/deps/pqvcs_sign-333"},
                    "pqvcs-kernel::integration": {"binary-path": "debug/deps/pqvcs_kernel-444"},
                },
                "rust-build-meta": {
                    "non-test-binaries": {
                        "pkg-id": [{"name": b, "path": f"debug/{b}"} for b in macos_bins]
                    }
                },
            }
            (stage / "target" / "nextest" / "binaries-metadata.json").write_text(
                json.dumps(metadata), encoding="utf-8"
            )
            archive = root / "macos-nextest-archive.tar"
            with tarfile.open(archive, "w:") as tf:
                for p in sorted(stage.rglob("*")):
                    if p.is_file():
                        tf.add(p, arcname=p.relative_to(stage).as_posix())

            tc = {"ignored": False, "filter-match": {"status": "matches"}}
            test_list = {
                "rust-suites": {
                    "pqvcs-hosted-service::integration": {
                        "package-name": "pqvcs-hosted-service",
                        "binary-name": "integration",
                        "binary-id": "pqvcs-hosted-service::integration",
                        "testcases": {"t1": tc},
                    },
                    "pqvcs-cli::cli_core_integration": {
                        "package-name": "pqvcs-cli",
                        "binary-name": "cli_core_integration",
                        "binary-id": "pqvcs-cli::cli_core_integration",
                        "testcases": {"t1": tc},
                    },
                    "pqvcs-sign::smoke": {
                        "package-name": "pqvcs-sign",
                        "binary-name": "smoke",
                        "binary-id": "pqvcs-sign::smoke",
                        "testcases": {"t1": tc},
                    },
                    "pqvcs-kernel::integration": {
                        "package-name": "pqvcs-kernel",
                        "binary-name": "integration",
                        "binary-id": "pqvcs-kernel::integration",
                        "testcases": {"t1": tc},
                    },
                }
            }
            list_path = root / "macos-nextest-list.json"
            list_path.write_text(json.dumps(test_list), encoding="utf-8")
            weights_path = root / "weights.json"
            weights_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "default_weight_secs": 0.1,
                        "test_weights_secs": {},
                        "module_weights_secs": {},
                        "binary_weights_secs": {"pqvcs-hosted-service::integration": 1.0},
                        "shard_overhead_secs": {},
                    }
                ),
                encoding="utf-8",
            )
            nextest_cfg = root / "nextest.toml"
            nextest_cfg.write_text("[profile.ci]\n", encoding="utf-8")
            manifest_path = root / "manifest.json"
            out_dir = root / "out"

            rc = pna.main(
                [
                    "--archive-file",
                    str(archive),
                    "--macos-weighted",
                    "--test-list-json",
                    str(list_path),
                    "--weights-file",
                    str(weights_path),
                    "--shard-count",
                    "4",
                    "--runner-concurrency",
                    "3",
                    "--base-config",
                    str(nextest_cfg),
                    "--extra-shard-bin",
                    "4=pqvcs-sign",
                    "--extra-shard-bin",
                    "4=ord",
                    "--output-dir",
                    str(out_dir),
                    "--archive-prefix",
                    "macos-nextest-archive",
                    "--zstd-level",
                    "1",
                    "--manifest-output",
                    str(manifest_path),
                ],
                allowlist_analysis=self.root_analysis,
            )
            self.assertEqual(rc, 0)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            hosted_shards = [
                info
                for info in manifest["shards"].values()
                if "pqvcs-hosted-service" in info["packages"]
            ]
            self.assertEqual(len(hosted_shards), 1)
            self.assertEqual(hosted_shards[0]["packaged_bins"], ["ord", "pqvcs-hosted-service"])


if __name__ == "__main__":
    unittest.main()
