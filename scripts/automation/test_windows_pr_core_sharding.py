import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary, read_check_ps1_text
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
NEXTEST_CONFIG = ROOT / ".config" / "nextest.toml"


def _job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing job {job_name} in check.yml"
    return match.group(1)


def _parse_combined_default_filter(toml_text: str) -> set[tuple[str, str]]:
    parsed = tomllib.loads(toml_text)
    profile = parsed["profile"]["ci-windows-shard-combined"]
    assert profile["inherits"] == "ci-windows-shard"
    filter_expr = profile["default-filter"]
    if filter_expr == "none()":
        return set()
    pairs: set[tuple[str, str]] = set()
    clause_re = re.compile(
        r"\(binary_id\(=([^)]+)\)\s*&\s*\((test\(=[^)]+\)(?:\s*\|\s*test\(=[^)]+\))*)\)\)"
    )
    test_re = re.compile(r"test\(=([^)]+)\)")
    for clause_match in clause_re.finditer(filter_expr):
        binary_id = clause_match.group(1)
        for test_match in test_re.finditer(clause_match.group(2)):
            pairs.add((binary_id, test_match.group(1)))
    assert pairs, f"Failed to parse any tests from default-filter: {filter_expr!r}"
    return pairs


class WindowsPrCoreShardingTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def _run_check_ps1(
        self,
        bin_dir: Path,
        log_path: Path,
        ps1_args: list[str],
        *,
        ci_env: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["STUB_CARGO_LOG"] = str(log_path)
        env["RUSTC_WRAPPER"] = ""
        if ci_env:
            env["CI"] = "true"
        else:
            env.pop("CI", None)
        return subprocess.run(
            ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), *ps1_args],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_workflow_splits_windows_pr_core_into_build_and_lightweight_shards(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"^  windows_pr_core:\n", workflow_text, flags=re.MULTILINE),
            "legacy monolithic windows_pr_core job should be replaced by build + shard jobs",
        )

        build_body = _job_body(workflow_text, "windows_pr_core_build")
        self.assertIn("needs: [scope]", build_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.windows_pr_core == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')",
            build_body,
        )
        self.assertIn("uses: ./actions/setup-rust-toolchain", build_body)
        self.assertIn("uses: ./actions/setup-ci-tools", build_body)
        self.assertIn("- name: Restore packed Cargo registry cache", build_body)
        self.assertIn("- name: Restore AWS-LC static prefix", build_body)
        self.assertIn("uses: ./actions/restore-aws-lc-prefix", build_body)
        self.assertIn("- name: Restore target cache", build_body)
        self.assertIn(
            'WINDOWS_PR_CORE_PACKAGES: ${{ needs.scope.outputs.windows_pr_core_packages || \'all\' }}',
            build_body,
        )
        self.assertIn(
            'WINDOWS_PR_CORE_SHARD_COUNT: ${{ needs.scope.outputs.windows_pr_core_shard_count || \'6\' }}',
            build_body,
        )
        self.assertIn(
            './scripts/check.ps1 -CiPrCore -CiBuild -ScopePrCorePackages $env:WINDOWS_PR_CORE_PACKAGES -CiShardCount ([int]$env:WINDOWS_PR_CORE_SHARD_COUNT) -BinariesMetadataJson "$env:RUNNER_TEMP\\windows-pr-core-binaries-metadata.json" -CargoMetadataJson "$env:RUNNER_TEMP\\windows-pr-core-cargo-metadata.json" -TestListJson "$env:RUNNER_TEMP\\windows-pr-core-list.json" -ShardPlanJson "$env:RUNNER_TEMP\\windows-pr-core-shard-plan.json"',
            build_body,
        )
        self.assertIn('"scripts/partition-nextest-archive.py", "--target-dir", "target"', build_body)
        self.assertIn('"--shard-plan", "$env:RUNNER_TEMP\\windows-pr-core-shard-plan.json"', build_body)
        self.assertIn('"--upload-helper-name", "windows-pr-core-helpers"', build_body)
        self.assertIn('"windows-ord-binary=target/debug/ord.exe"', build_body)
        self.assertIn("uses: ./actions/batch-upload-artifacts", build_body)
        self.assertIn("manifest-file: ${{ runner.temp }}/windows-pr-core-upload-manifest.json", build_body)
        self.assertNotIn("Build Windows PR core E5 nextest archive", build_body)
        self.assertNotIn("windows-pr-core-e5-archive", build_body)
        self.assertNotIn("windows-pr-core-e5-test-adapter", build_body)
        self.assertNotIn("pqvcs-e5-test-adapter.exe", build_body)
        self.assertNotIn("- name: Save target cache", build_body)

        shard_body = _job_body(workflow_text, "windows_pr_core_shard")
        self.assertIn("name: check (windows pr core shard ${{ matrix.shard }})", shard_body)
        self.assertIn("needs: [scope, windows_pr_core_build]", shard_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.windows_pr_core == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')",
            shard_body,
        )
        self.assertIn(
            "shard: ${{ fromJSON(needs.scope.outputs.windows_pr_core_shard_matrix || '[1,2,3,4,5,6]') }}",
            shard_body,
        )
        self.assertIn('RUSTC_WRAPPER: ""', shard_body)
        self.assertIn("ORD_TEST_NO_FSYNC: 1", shard_body)
        self.assertIn("PROPTEST_CASES: 32", shard_body)
        self.assertIn("- name: Activate bundled cargo-nextest", shard_body)
        self.assertIn("nextest --version", shard_body)
        self.assertIn("name: windows-pr-core-helpers", shard_body)
        self.assertIn("name: windows-pr-core-archive-shard-${{ matrix.shard }}", shard_body)
        self.assertIn(
            "- name: Run scripts/check.ps1 (-CiPrCore shard ${{ matrix.shard }}/${{ needs.scope.outputs.windows_pr_core_shard_count || '6' }})",
            shard_body,
        )
        self.assertIn(
            './scripts/check.ps1 -CiPrCore -CiShard ${{ matrix.shard }} -CiShardCount ${{ needs.scope.outputs.windows_pr_core_shard_count || \'6\' }} -ArchiveFile "$env:RUNNER_TEMP\\windows-pr-core-archive-shard-${{ matrix.shard }}.tar.zst" -TestListJson "$env:RUNNER_TEMP\\windows-pr-core-list.json"',
            shard_body,
        )
        for forbidden_in_shard in (
            "setup-rust-toolchain",
            "setup-ci-tools",
            "Restore cargo-nextest cache",
            "Restore sccache cache",
            "Save sccache cache",
            "Configure sccache",
            "sccache-probe.ps1",
            "sccache --show-stats",
            "cargo-registry-packed",
            "aws-lc-prefix",
            "Restore target cache",
            "configure-windows-lld-link",
        ):
            self.assertNotIn(
                forbidden_in_shard,
                shard_body,
                f"windows_pr_core_shard must not run or restore {forbidden_in_shard}",
            )

        windows_gate = _job_body(workflow_text, "windows")
        self.assertIn("windows_pr_core_build", windows_gate)
        self.assertIn("windows_pr_core_shard", windows_gate)
        self.assertIn("WINDOWS_PR_CORE_BUILD_RESULT: ${{ needs.windows_pr_core_build.result }}", windows_gate)
        self.assertIn("WINDOWS_PR_CORE_SHARD_RESULT: ${{ needs.windows_pr_core_shard.result }}", windows_gate)

    def test_check_ps1_pr_core_archive_and_weighted_sharding_contracts(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn('$isPrCoreArchiveBuild = ($CiBuild -and $CiPrCore -and $CiLane -eq "")', text)
        self.assertIn(
            "if (-not $isDeferred8WayArchiveShard -and -not $CiPrCore) {",
            text,
        )
        self.assertIn(
            '} elseif ($CiShard -ne 0 -and $CiLane -eq "" -and -not $CiPrCore -and -not $isDeferred8WayArchiveShard -and -not $hasPrecomputedFirewallGraph) {',
            text,
        )
        self.assertIn('$prCoreTargetArgs = @("--tests")', text)
        self.assertNotIn('$prCoreTargetArgs = @("--lib", "--tests")', text)
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive (Windows PR core crates)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $activePrCoreBuildPackages + $prCoreTargetArgs + $featureArgs)',
            text,
        )
        self.assertIn(
            'Invoke-NextestBinariesMetadata "cargo nextest list (Windows PR core binaries metadata)" (@("--locked") + $cargoWrapperArgs + $activePrCoreBuildPackages + $prCoreTargetArgs + $featureArgs) $BinariesMetadataJson',
            text,
        )
        self.assertIn('[string]$ScopePrCorePackages = "all"', text)
        self.assertIn("Write-WindowsShardPlanJson $TestListJson $ShardPlanJson $CiShardCount $false", text)
        self.assertIn(
            'Step "cargo nextest list (precomputed Windows PR core list)" {',
            text,
        )
        self.assertIn(
            "Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot -runnerThreads $shardRunnerThreads",
            text,
        )
        self.assertIn(
            '$isLaneArchiveBuild = ($CiBuild -and ($isArchiveCapableLane -or $CiLane -eq "E5"))',
            text,
        )
        self.assertIn('} elseif ($CiLane -eq "E5") {', text)
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive (Windows E5)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $e5Packages + @("--tests") + $featureArgs)',
            text,
        )
        e5_archive_match = re.search(
            r'\} elseif \(\$CiLane -eq "E5"\) \{(.*?)\} elseif \(\$CiPrCore\) \{',
            text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(e5_archive_match, "missing E5 archive build block in scripts/check.ps1")
        assert e5_archive_match is not None
        self.assertNotIn('"-p", "pqvcs-cli"', e5_archive_match.group(1))
        self.assertNotIn('"--bin", "ord"', e5_archive_match.group(1))
        self.assertNotIn('throw "Extracted ord binary not found: $extractedOrdBin"', text)
        self.assertIn(
            'Record-CargoJsonUnits "cargo build (pqvcs-e5-test-adapter)" { cargo build @cargoWrapperArgs --locked --message-format=json -p pqvcs-e5-test-adapter }',
            text,
        )
        adapter_src = (ROOT / "crates" / "pqvcs-e5-test-adapter" / "src" / "lib.rs").read_text(encoding="utf-8")
        adapter_pkgs_match = re.search(r"const PACKAGES: &\[&str\] = &\[(.*?)\];", adapter_src, flags=re.DOTALL)
        self.assertIsNotNone(adapter_pkgs_match, "missing PACKAGES in pqvcs-e5-test-adapter/src/lib.rs")
        assert adapter_pkgs_match is not None
        adapter_pkgs = re.findall(r'"(pqvcs-server-[^"]+)"', adapter_pkgs_match.group(1))
        e5_line_match = re.search(r"^\s*\$e5Packages = @\(([^\n]+)\)$", text, flags=re.MULTILINE)
        self.assertIsNotNone(e5_line_match, "missing $e5Packages in scripts/check.ps1")
        assert e5_line_match is not None
        ps1_e5_pkgs = re.findall(r'"(pqvcs-server-[^"]+)"', e5_line_match.group(1))
        self.assertEqual(ps1_e5_pkgs, adapter_pkgs)
        self.assertIn('-LogLabel "PR core shard"', text)

    def test_nextest_ci_windows_shard_prioritizes_and_bounds_heavy_non_property_suites(self) -> None:
        parsed = tomllib.loads(NEXTEST_CONFIG.read_text(encoding="utf-8"))
        test_groups = parsed["test-groups"]
        self.assertEqual(test_groups["windows-subprocess-heavy"]["max-threads"], 3)
        self.assertEqual(test_groups["windows-ord-property"]["max-threads"], 3)
        self.assertEqual(test_groups["windows-git-integration"]["max-threads"], 3)

        overrides = parsed["profile"]["ci-windows-shard"]["overrides"]
        filter_re = re.compile(r"^package\(=([^)]+)\)\s*&\s*test\(/(.+)/\)$")

        def matching_overrides(pkg: str, test_name: str, key: str) -> list[object]:
            matched: list[object] = []
            for ov in overrides:
                if key not in ov:
                    continue
                m = filter_re.match(ov["filter"])
                self.assertIsNotNone(m, f"override filter must match package/test parser syntax: {ov}")
                assert m is not None
                if m.group(1) == pkg and re.search(m.group(2), test_name):
                    matched.append(ov[key])
            return matched

        # Heavy non-Git ord property suites receive priority 100 and share windows-ord-property.
        for mod in (
            "prop_no_escape",
            "prop_roundtrip",
            "prop_undo",
            "prop_undo_run",
            "prop_unmaterialized",
            "prop_verify",
        ):
            self.assertEqual(
                matching_overrides("pqvcs-cli", f"{mod}::case", "priority"),
                [100],
                f"expected priority 100 override for pqvcs-cli::{mod}",
            )
            self.assertEqual(
                matching_overrides("pqvcs-cli", f"{mod}::case", "test-group"),
                ["windows-ord-property"],
                f"expected windows-ord-property test-group for pqvcs-cli::{mod}",
            )
        # Shorter prop_undo_revision falls back to inherited [profile.ci] priority 85
        # while staying bounded in windows-ord-property.
        self.assertEqual(
            matching_overrides("pqvcs-cli", "prop_undo_revision::case", "priority"),
            [],
        )
        self.assertEqual(
            matching_overrides("pqvcs-cli", "prop_undo_revision::case", "test-group"),
            ["windows-ord-property"],
        )
        # Slow Git property suites prop_git_agent, prop_git_drift, and prop_git_smudge are promoted
        # to priority 100 while staying bounded in windows-subprocess-heavy.
        for mod in ("prop_git_agent", "prop_git_drift", "prop_git_smudge"):
            self.assertEqual(
                matching_overrides("pqvcs-cli", f"{mod}::case", "priority"),
                [100],
                f"expected priority 100 override for pqvcs-cli::{mod}",
            )
            self.assertEqual(
                matching_overrides("pqvcs-cli", f"{mod}::case", "test-group"),
                ["windows-subprocess-heavy"],
                f"expected windows-subprocess-heavy test-group for pqvcs-cli::{mod}",
            )

        # prop_git_agent is promoted to priority 100 in both [profile.default] and [profile.ci].
        for profile_name in ("default", "ci"):
            profile_priorities: list[object] = []
            for ov in parsed["profile"][profile_name]["overrides"]:
                if "priority" not in ov:
                    continue
                m = filter_re.match(ov["filter"])
                if m is not None and m.group(1) == "pqvcs-cli" and re.search(m.group(2), "prop_git_agent::case"):
                    profile_priorities.append(ov["priority"])
            self.assertEqual(
                profile_priorities,
                [100],
                f"expected priority 100 override for pqvcs-cli::prop_git_agent in [profile.{profile_name}]",
            )
        self.assertEqual(
            matching_overrides("pqvcs-cli", "backend_prop_no_panic::case", "test-group"),
            ["windows-ord-property"],
        )
        self.assertEqual(
            matching_overrides("pqvcs-cli", "prop_git_export::case", "test-group"),
            ["windows-subprocess-heavy"],
        )
        self.assertEqual(matching_overrides("pqvcs-cli", "prop_git_export::case", "priority"), [])
        self.assertEqual(
            matching_overrides("pqvcs-cli", "backend_prop_git_crash::case", "priority"),
            [],
        )

        # Stale pqvcs-kernel::prop_store priority is removed; pqvcs-kernel::prop_history_targets
        # and pqvcs-kernel-store::prop_store retain priority 80.
        self.assertEqual(
            matching_overrides("pqvcs-kernel", "prop_store::case", "priority"),
            [],
        )
        self.assertEqual(
            matching_overrides("pqvcs-kernel", "prop_history_targets::case", "priority"),
            [80],
        )
        self.assertEqual(
            matching_overrides("pqvcs-kernel-store", "prop_store::case", "priority"),
            [80],
        )

        # Slow non-CLI property suites receive priority >= 80 so they start early.
        for pkg, test_name in (
            ("pqvcs-sign", "backend_prop_keystore::case"),
            ("pqvcs-keystore", "backend_prop_keystore::case"),
            ("pqvcs-kernel", "backend_prop_no_panic::case"),
            ("pqvcs-kernel", "backend_prop_onramp_verify::case"),
            ("pqvcs-kernel", "prop_chunking::case"),
            ("pqvcs-kernel", "backend_prop_signing::case"),
        ):
            priorities = matching_overrides(pkg, test_name, "priority")
            self.assertTrue(
                priorities and all(isinstance(p, int) and p >= 80 for p in priorities),
                f"expected priority >= 80 override for {pkg}::{test_name}, got {priorities}",
            )

        # The 60s slow-timeout override in [profile.ci] covers both pqvcs-cli prop_ tests
        # and pqvcs-kernel-store::prop_store tests.
        ci_slow_timeouts = [
            ov for ov in parsed["profile"]["ci"]["overrides"] if "slow-timeout" in ov
        ]
        self.assertTrue(
            any(
                "package(=pqvcs-cli)" in ov["filter"]
                and "package(=pqvcs-kernel-store)" in ov["filter"]
                and "prop_store::" in ov["filter"]
                and ov["slow-timeout"]["period"] == "60s"
                for ov in ci_slow_timeouts
            ),
            f"expected 60s slow-timeout override covering pqvcs-cli and pqvcs-kernel-store::prop_store, got {ci_slow_timeouts}",
        )

        # Timing-sensitive cold-start entropy test runs exclusively on CI and Windows shards.
        self.assertEqual(
            matching_overrides(
                "pqvcs-sign",
                "cold_start_entropy::cold_start_sign_and_keygen_avoid_jitter_entropy_stall",
                "threads-required",
            ),
            ["num-test-threads"],
        )
        ci_cold_start_threads = [
            ov["threads-required"]
            for ov in parsed["profile"]["ci"]["overrides"]
            if "threads-required" in ov
            and ov.get("filter") == "package(=pqvcs-sign) & test(/^cold_start_entropy::/)"
        ]
        self.assertEqual(ci_cold_start_threads, ["num-test-threads"])

        # Heavy non-property PR-core suites receive positive priority so they start first.
        for pkg, test_name in (
            ("pqvcs-cli-git", "git_sync::part_2::case"),
            ("pqvcs-cli-git", "git_import::part_1::case"),
            ("pqvcs-cli-git", "git_export::part_2::case"),
            ("pqvcs-cli", "git_commands::case"),
            ("pqvcs-cli", "cli_git_export::case"),
            ("pqvcs-cli", "cli_submodule::case"),
            ("pqvcs-cli", "git_windows::case"),
            ("pqvcs-cli", "cli_git_colocate::case"),
            ("pqvcs-cli", "cli_git_import::case"),
            ("pqvcs-cli", "unit_git_import::case"),
            ("pqvcs-cli", "cli_daily_vcs::case"),
            ("pqvcs-cli", "cli_gc::case"),
            ("pqvcs-cli", "cli_workspace::case"),
            ("pqvcs-cli", "cli_tag::case"),
            ("pqvcs-cli", "cli_git_stale_gating::case"),
            ("pqvcs-cli", "cli_rehearse_workspace_merge::case"),
            ("pqvcs-cli", "m8_protected::case"),
            ("pqvcs-cli-wc", "wc::scan::tests::replay::case"),
            ("pqvcs-cli-wc", "wc::scan::tests::parallel::case"),
            ("pqvcs-cli-mutate", "commands::edit::tests::case"),
            ("pqvcs-cli-mutate", "commands::sparse::tests::case"),
            ("pqvcs-cli-inspect", "commands::log::git_tests::case"),
            ("pqvcs-cli-inspect", "commands::log::git_tests::v3_cache_tests::case"),
            ("pqvcs-cli-inspect", "commands::log::template::immutable_tests::case"),
            ("pqvcs-cli-core", "wc::tree::diff_budget_tests::case"),
            ("pqvcs-cli", "cli_monorepo_auto_sync::case"),
            ("pqvcs-cli", "cli_promisor_sparse::case"),
            ("pqvcs-cli", "cli_bundle_v2::case"),
            ("pqvcs-cli", "cli_checkout_tx_migration::case"),
            ("pqvcs-cli", "cli_revert::case"),
            ("pqvcs-cli", "cli_shelve::case"),
            ("pqvcs-cli", "cli::complete_resolve_fix_pr_tests::case"),
            ("pqvcs-cli-git", "git_objects_pack::case"),
            ("pqvcs-hosted-service", "m7_protected_journey::case"),
            ("pqvcs-hosted-service", "daemon_concurrency::case"),
            ("pqvcs-kernel", "log_file_backend_tests::case"),
            ("pqvcs-cli-proof", "commands::proof_protect::case"),
            ("pqvcs-cli-proof", "commands::proof_verify::case"),
        ):
            priorities = matching_overrides(pkg, test_name, "priority")
            self.assertTrue(
                priorities and all(isinstance(p, int) and p >= 75 for p in priorities),
                f"expected priority >= 75 override for {pkg}::{test_name}, got {priorities}",
            )

        # Priority-80 overrides for the slowest non-property tail tests win first-match evaluation.
        for pkg, test_name in (
            ("pqvcs-cli-wc", "wc::scan::tests::replay::case"),
            ("pqvcs-cli-mutate", "commands::edit::tests::case"),
            ("pqvcs-cli-inspect", "commands::log::git_tests::case"),
            ("pqvcs-cli-inspect", "commands::log::template::immutable_tests::case"),
            ("pqvcs-cli", "cli_monorepo_auto_sync::case"),
            ("pqvcs-cli", "cli_promisor_sparse::case"),
        ):
            priorities = matching_overrides(pkg, test_name, "priority")
            self.assertTrue(
                priorities and priorities[0] == 80,
                f"expected first-match priority 80 override for {pkg}::{test_name}, got {priorities}",
            )

        # Subprocess-heavy non-property Git integration suites share the bounded test group.
        for pkg, test_name in (
            ("pqvcs-cli-git", "git_sync::part_2::case"),
            ("pqvcs-cli-git", "git_import::part_1::case"),
            ("pqvcs-cli-git", "git_export::part_2::case"),
            ("pqvcs-cli", "git_commands::case"),
            ("pqvcs-cli", "cli_git_export::case"),
            ("pqvcs-cli", "cli_monorepo_auto_sync::case"),
            ("pqvcs-cli", "cli_promisor_sparse::case"),
            ("pqvcs-cli", "cli_submodule::case"),
            ("pqvcs-cli", "cli_git_colocate::case"),
            ("pqvcs-cli", "cli_git_import::case"),
            ("pqvcs-cli", "unit_git_import::case"),
        ):
            self.assertEqual(
                matching_overrides(pkg, test_name, "test-group"),
                ["windows-git-integration"],
                f"expected windows-git-integration test-group for {pkg}::{test_name}",
            )

        # Fast non-Git unit tests stay ungrouped so they can backfill the 4th runner slot.
        self.assertEqual(matching_overrides("pqvcs-cli", "unit::fast_1", "test-group"), [])
        self.assertEqual(matching_overrides("pqvcs-cli-git", "git_refs::fast_1", "test-group"), [])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_build_pr_core_creates_archive_and_test_list_without_preflight(self) -> None:
        bin_dir = self.tmp_root / "build_bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "build-invocations.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "archive":
                idx = args.index("--archive-file")
                archive = Path(args[idx + 1])
                archive.parent.mkdir(parents=True, exist_ok=True)
                archive.write_bytes(b"stub-pr-core-archive")
                raise SystemExit(0)

            if len(args) >= 2 and args[0] == "nextest" and args[1] == "list":
                print(json.dumps({
                    "rust-suites": {
                        "pqvcs-cli::cli_core_integration": {
                            "package-name": "pqvcs-cli",
                            "binary-id": "pqvcs-cli::cli_core_integration",
                            "status": "listed",
                            "testcases": {
                                "cli_git_import::imports_repo": {"filter-match": {"status": "matches"}},
                                "prop_git_export::skipped": {"filter-match": {"status": "mismatch"}},
                            },
                        }
                    }
                }))
                raise SystemExit(0)

            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        archive_path = self.tmp_root / "pr-core.tar.zst"
        list_path = self.tmp_root / "pr-core-list.json"
        proc = self._run_check_ps1(
            bin_dir,
            log_path,
            [
                "-CiBuild",
                "-CiPrCore",
                "-ArchiveFile",
                str(archive_path),
                "-TestListJson",
                str(list_path),
            ],
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(archive_path.is_file())
        self.assertTrue(list_path.is_file())
        self.assertNotIn("M7 offline isolation preflight probe", proc.stdout)
        self.assertNotIn("offline cargo metadata", proc.stdout)

        invocations = [
            json.loads(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(len(invocations), 2, invocations)
        self.assertEqual(invocations[0][:2], ["nextest", "archive"])
        self.assertIn("--zstd-level", invocations[0])
        self.assertEqual(invocations[0][invocations[0].index("--zstd-level") + 1], "1")
        self.assertNotIn("--lib", invocations[0])
        self.assertNotIn("--bin", invocations[0])
        self.assertIn("--tests", invocations[0])
        self.assertNotIn("ord", invocations[0])
        self.assertIn("pqvcs-kernel-store", invocations[0])
        self.assertIn("pqvcs-sign", invocations[0])
        self.assertNotIn("pqvcs-hosted-service", invocations[0])
        self.assertEqual(invocations[1][:2], ["nextest", "list"])
        self.assertIn("--tests", invocations[1])
        self.assertNotIn("--lib", invocations[1])
        self.assertNotIn("--bin", invocations[1])
        self.assertIn("pqvcs-kernel-store", invocations[1])
        self.assertIn("not test(/prop_/)", invocations[1])

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_pr_core_archive_shards_partition_all_tests_weighted_without_preflight(self) -> None:
        bin_dir = self.tmp_root / "shard_bin"
        bin_dir.mkdir()
        nextest_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            cfg_idx = args.index("--config-file")
            cfg_text = Path(args[cfg_idx + 1]).read_text(encoding="utf-8")
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"args": args, "config": cfg_text}) + "\\n")
            print("Summary [ 0.010s] 1 test run: 1 passed, 0 skipped")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo-nextest", nextest_stub)

        archive_path = self.tmp_root / "pr-core.tar.zst"
        archive_path.write_bytes(b"stub-pr-core-archive")
        suites = {
            "pqvcs-cli-git::unit": (
                "pqvcs-cli-git",
                [
                    "git_sync::case_a",
                    "git_import::case_b",
                    "git_export::case_c",
                    "git_refs::fast_1",
                ],
            ),
            "pqvcs-cli::cli_git_integration": (
                "pqvcs-cli",
                [
                    "git_commands::case_a",
                    "cli_git_import::case_b",
                    "cli_git_export::case_c",
                    "cli_submodule::case_d",
                ],
            ),
            "pqvcs-cli::cli_core_integration": (
                "pqvcs-cli",
                [
                    "cli_daily_vcs::case_a",
                    "cli_gc::case_b",
                    "unit::fast_1",
                    "unit::fast_2",
                ],
            ),
        }
        expected_pairs = [
            (binary_id, name)
            for binary_id, (_pkg, names) in suites.items()
            for name in names
        ]
        list_path = self.tmp_root / "pr-core-list.json"
        list_path.write_text(
            json.dumps(
                {
                    "rust-suites": {
                        binary_id: {
                            "package-name": pkg_name,
                            "binary-id": binary_id,
                            "status": "listed",
                            "testcases": {
                                name: {"filter-match": {"status": "matches"}}
                                for name in names
                            },
                        }
                        for binary_id, (pkg_name, names) in suites.items()
                    }
                }
            ),
            encoding="utf-8",
        )

        assigned: list[tuple[str, str]] = []
        for shard in range(1, 7):
            log_path = self.tmp_root / f"shard-{shard}.jsonl"
            proc = self._run_check_ps1(
                bin_dir,
                log_path,
                [
                    "-CiPrCore",
                    "-CiShard",
                    str(shard),
                    "-CiShardCount",
                    "6",
                    "-ArchiveFile",
                    str(archive_path),
                    "-TestListJson",
                    str(list_path),
                ],
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn(f"PR core shard {shard}/6 bin-packed:", proc.stdout)
            self.assertNotIn("==> M7 offline isolation preflight probe", proc.stdout)
            self.assertNotIn("offline cargo metadata cache warm", proc.stdout)
            records = [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(records), 1)
            shard_pairs = _parse_combined_default_filter(records[0]["config"])
            self.assertTrue(shard_pairs, f"expected shard {shard}/6 to receive tests")
            assigned.extend(shard_pairs)

        self.assertEqual(len(assigned), len(expected_pairs), assigned)
        self.assertEqual(sorted(assigned), sorted(expected_pairs))

    def test_macos_pr_core_build_script_scopes_and_slices_end_to_end(self) -> None:
        script = ROOT / "scripts" / "macos-pr-core-build.sh"
        canonical_pkgs = "-p pqvcs-kernel -p pqvcs-keystore -p pqvcs-sign -p pqvcs-cli-core -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli -p pqvcs-proof-verifier"

        def run_case(scoped_pkgs: str, shard_count: str, include_ord: str) -> tuple[subprocess.CompletedProcess[str], Path, list[list[str]]]:
            case_dir = Path(tempfile.mkdtemp(dir=self.tmp_root))
            bin_dir = case_dir / "bin"
            bin_dir.mkdir()
            target_dir = case_dir / "target"
            (target_dir / "debug" / "deps").mkdir(parents=True)
            (target_dir / "debug" / "deps" / "pv-123").write_bytes(b"pv-bin")
            (target_dir / "debug" / "deps" / "cli-123").write_bytes(b"cli-bin")
            for shim_bin in ("ord", "fake_git", "filter_process", "probe_git", "race_git"):
                (target_dir / "debug" / shim_bin).write_bytes(b"bin")
            runner_temp = case_dir / "temp"
            runner_temp.mkdir()
            inv_log = case_dir / "cargo.jsonl"
            fake_cargo = bin_dir / "cargo"
            fake_cargo.write_text(
                f"#!/usr/bin/env python3\n"
                f"import json, sys\n"
                f"args = sys.argv[1:]\n"
                f"with open({str(inv_log)!r}, 'a', encoding='utf-8') as f: f.write(json.dumps(args) + '\\n')\n"
                f"if args[:1] == ['metadata']:\n"
                f"    print(json.dumps({{'packages': [], 'workspace_members': [], 'target_directory': {str(target_dir)!r}}}))\n"
                f"elif 'binaries-only' in args:\n"
                f"    print(json.dumps({{'rust-build-meta': {{'target-directory': {str(target_dir)!r}, 'non-test-binaries': {{'p': [{{'name': n, 'path': f'{target_dir}/debug/{{n}}'}} for n in ('ord','fake_git','filter_process','probe_git','race_git')]}}}}, 'rust-binaries': {{'pqvcs-proof-verifier::pv': {{'binary-path': '{target_dir}/debug/deps/pv-123', 'package-id': 'pv'}}, 'pqvcs-cli::cli': {{'binary-path': '{target_dir}/debug/deps/cli-123', 'package-id': 'cli'}}}}}}))\n"
                f"elif args[:2] == ['nextest', 'list']:\n"
                f"    suites = {{}}\n"
                f"    if 'pqvcs-proof-verifier' in args:\n"
                f"        suites['pqvcs-proof-verifier::pv'] = {{'package-name': 'pqvcs-proof-verifier', 'binary-name': 'pv', 'binary-id': 'pqvcs-proof-verifier::pv', 'status': 'listed', 'testcases': {{'t1': {{'ignored': False, 'filter-match': {{'status': 'matches'}}}}}}}}\n"
                f"    if 'pqvcs-cli' in args:\n"
                f"        suites['pqvcs-cli::cli'] = {{'package-name': 'pqvcs-cli', 'binary-name': 'cli', 'binary-id': 'pqvcs-cli::cli', 'status': 'listed', 'testcases': {{'t2': {{'ignored': False, 'filter-match': {{'status': 'matches'}}}}}}}}\n"
                f"    print(json.dumps({{'rust-suites': suites}}))\n",
                encoding="utf-8",
            )
            fake_cargo.chmod(0o755)
            fake_nextest = bin_dir / "cargo-nextest"
            fake_nextest.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_nextest.chmod(0o755)
            if shutil.which("zstd") is None:
                fake_zstd = bin_dir / "zstd"
                fake_zstd.write_text(
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "out = None\n"
                    "args = sys.argv[1:]\n"
                    "for i, a in enumerate(args):\n"
                    "    if a == '-o' and i + 1 < len(args):\n"
                    "        out = args[i + 1]\n"
                    "data = sys.stdin.buffer.read()\n"
                    "if out:\n"
                    "    open(out, 'wb').write(data)\n"
                    "else:\n"
                    "    sys.stdout.buffer.write(data)\n",
                    encoding="utf-8",
                )
                fake_zstd.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
                "MACOS_PR_CORE_PACKAGES": canonical_pkgs,
                "MACOS_PR_CORE_SCOPED_PACKAGES": scoped_pkgs,
                "MACOS_PR_CORE_SHARD_COUNT": shard_count,
                "INCLUDE_ORD_BINARY": include_ord,
                "RUNNER_TEMP": str(runner_temp),
                "CARGO_TARGET_DIR": str(target_dir),
            }
            env.pop("CARGO_ACTIVE_UNITS_FILE", None)
            proc = subprocess.run(["bash", str(script)], cwd=ROOT, env=env, capture_output=True, text=True)
            invs = [json.loads(l) for l in inv_log.read_text(encoding="utf-8").splitlines() if l.strip()] if inv_log.is_file() else []
            return proc, runner_temp, invs

        # 1. Scoped single crate, 1 shard, no ord binary
        proc1, temp1, invs1 = run_case("pqvcs-proof-verifier", "1", "false")
        self.assertEqual(proc1.returncode, 0, proc1.stdout + proc1.stderr)
        manifest1 = json.loads((temp1 / "macos-pr-core-upload-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual([e["name"] for e in manifest1], ["macos-pr-core-helpers", "macos-pr-core-archive-shard-1"])
        self.assertTrue((temp1 / "partitioned-archives" / "macos-pr-core-archive-shard-1.tar.zst").is_file())
        self.assertIn("pqvcs-proof-verifier", invs1[0])
        self.assertNotIn("pqvcs-cli", invs1[0])

        # 2. Scoped pqvcs-cli with INCLUDE_ORD_BINARY=true -> provider crate pqvcs-test-git-shim added to binaries-only build only
        proc2, temp2, invs2 = run_case("pqvcs-cli", "1", "true")
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        manifest2 = json.loads((temp2 / "macos-pr-core-upload-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual([e["name"] for e in manifest2], ["macos-pr-core-helpers", "macos-pr-core-archive-shard-1", "macos-ord-binary"])
        self.assertIn("pqvcs-test-git-shim", invs2[0])  # binaries-only build
        self.assertNotIn("pqvcs-test-git-shim", invs2[2])  # test list

        # 3. Unknown package outside canonical set fails closed
        proc3, _, _ = run_case("pqvcs-bench", "1", "false")
        self.assertNotEqual(proc3.returncode, 0)
        self.assertIn("outside canonical MACOS_PR_CORE_PACKAGES", proc3.stderr)

    def test_windows_runner_no_fsync_defaults_and_fault_clearing(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn("[switch]$RealFsync,", text)
        self.assertIn('if ($RealFsync) { $env:ORD_TEST_NO_FSYNC = "0" }', text)
        for start_m, end_m in (("} elseif ($CiPrCore) {", '} elseif ($CiLane -ne "") {'), ('if (Test-StepEnabled "E5") {', '} elseif (Test-StepEnabled "ConformanceBinary")'), ('if (Test-StepEnabled "NoDefaultTests") {', 'if (Test-StepEnabled "FaultTests") {'), ("} elseif ($hasNextest) {", "==> cargo-nextest not found")):
            block = text[text.index(start_m):text.index(end_m, text.index(start_m))]
            self.assertIn('if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }', block)
        fault_block = text[text.index('if (Test-StepEnabled "FaultTests") {'):text.index("} elseif ($CiShard -ne 0) {")]
        self.assertNotIn('$env:ORD_TEST_NO_FSYNC = "1"', fault_block)
        self.assertGreaterEqual(fault_block.count("Remove-Item Env:ORD_TEST_NO_FSYNC"), 2)


if __name__ == "__main__":
    unittest.main()
