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

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
NEXTEST_CONFIG = ROOT / ".config" / "nextest.toml"


def _write_stub_binary(bin_dir: Path, name: str, python_body: str) -> None:
    impl_path = bin_dir / f"{name}_stub.py"
    impl_path.write_text(python_body, encoding="utf-8")
    if os.name == "nt":
        wrapper = bin_dir / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{impl_path}" %*\r\n',
            encoding="utf-8",
        )
    else:
        wrapper = bin_dir / name
        wrapper.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{impl_path}" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)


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
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')",
            build_body,
        )
        self.assertIn("uses: ./actions/setup-rust-toolchain", build_body)
        self.assertIn("uses: ./actions/setup-ci-tools", build_body)
        self.assertIn("- name: Restore packed Cargo registry cache", build_body)
        self.assertIn("- name: Restore AWS-LC static prefix cache", build_body)
        self.assertIn("- name: Restore target cache", build_body)
        self.assertIn(
            './scripts/check.ps1 -CiPrCore -CiBuild -ArchiveFile "$env:RUNNER_TEMP\\windows-pr-core-archive.tar.zst" -TestListJson "$env:RUNNER_TEMP\\windows-pr-core-list.json"',
            build_body,
        )
        self.assertIn("name: windows-pr-core-archive", build_body)
        self.assertIn("${{ runner.temp }}/windows-pr-core-archive.tar.zst", build_body)
        self.assertIn("${{ runner.temp }}/windows-pr-core-list.json", build_body)
        self.assertIn("${{ runner.temp }}/cargo-nextest.exe", build_body)
        self.assertIn("retention-days: 1", build_body)
        self.assertIn("compression-level: 0", build_body)

        shard_body = _job_body(workflow_text, "windows_pr_core_shard")
        self.assertIn(
            "name: check (windows pr core shard ${{ matrix.shard }}/${{ needs.scope.outputs.windows_pr_core_shard_count || 6 }})",
            shard_body,
        )
        self.assertIn("needs: [scope, windows_pr_core_build]", shard_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')",
            shard_body,
        )
        self.assertIn(
            "runs-on: ${{ (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && (inputs.windows_runner || vars.ORD_WINDOWS_RUNNER) || 'windows-latest' }}",
            shard_body,
        )
        self.assertIn(
            "shard: ${{ fromJSON(needs.scope.outputs.windows_pr_core_shards || '[1,2,3,4,5,6]') }}",
            shard_body,
        )
        self.assertIn('RUSTC_WRAPPER: ""', shard_body)
        self.assertIn("PROPTEST_CASES: 32", shard_body)
        self.assertIn("- name: Activate bundled cargo-nextest", shard_body)
        self.assertIn("nextest --version", shard_body)
        self.assertIn("name: windows-pr-core-archive", shard_body)
        self.assertIn(
            "- name: Run scripts/check.ps1 (-CiPrCore shard ${{ matrix.shard }}/${{ needs.scope.outputs.windows_pr_core_shard_count || 6 }})",
            shard_body,
        )
        self.assertIn(
            './scripts/check.ps1 -CiPrCore -CiShard ${{ matrix.shard }} -CiShardCount ${{ needs.scope.outputs.windows_pr_core_shard_count || 6 }} -ArchiveFile "$env:RUNNER_TEMP\\windows-pr-core-archive.tar.zst" -TestListJson "$env:RUNNER_TEMP\\windows-pr-core-list.json" -JunitOutput "$env:RUNNER_TEMP\\windows-pr-core-shard-${{ matrix.shard }}-junit.xml"',
            shard_body,
        )
        self.assertIn("name: windows-pr-core-shard-junit-${{ matrix.shard }}", shard_body)
        self.assertIn(
            "if: always() && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository",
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

    def test_windows_shard_plan_and_runner_selector_are_fork_safe(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        expected_runs_on = "runs-on: ${{ (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && (inputs.windows_runner || vars.ORD_WINDOWS_RUNNER) || 'windows-latest' }}"
        for job_name in ("windows_shard", "windows_pr_core_shard", "windows_secondary_fault_shard"):
            self.assertIn(expected_runs_on, _job_body(workflow_text, job_name))

        scope_body = _job_body(workflow_text, "scope")
        plan_match = re.search(
            r"python3 - <<'PY' >> \"\$GITHUB_OUTPUT\"\n(.*?)\n          PY",
            scope_body,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(plan_match, "missing Resolve Windows shard plan python snippet in scope job")
        assert plan_match is not None
        plan_script = textwrap.dedent(plan_match.group(1))

        def eval_plan(extra_env: dict[str, str]) -> dict[str, str]:
            env = {
                "EVENT_NAME": "push",
                "HEAD_REPO": "",
                "BASE_REPO": "Ordinality-Labs/ordinality",
                "INPUT_WINDOWS_RUNNER": "",
                "VAR_WINDOWS_RUNNER": "",
                "VAR_WINDOWS_SHARD_COUNT": "",
                "VAR_WINDOWS_PR_CORE_SHARD_COUNT": "",
                "VAR_WINDOWS_FAULT_SHARD_COUNT": "",
                **extra_env,
            }
            proc = subprocess.run(
                [sys.executable, "-c", plan_script],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            return dict(line.split("=", 1) for line in proc.stdout.strip().splitlines() if "=" in line)

        # Unset runner falls back to 8 / 6 / 2.
        unset = eval_plan({})
        self.assertEqual(unset["windows_shard_count"], "8")
        self.assertEqual(json.loads(unset["windows_shards"]), [1, 2, 3, 4, 5, 6, 7, 8])
        self.assertEqual(unset["windows_pr_core_shard_count"], "6")
        self.assertEqual(json.loads(unset["windows_pr_core_shards"]), [1, 2, 3, 4, 5, 6])
        self.assertEqual(unset["windows_fault_shard_count"], "2")

        # Larger runner on push reduces defaults to 4 / 2 / 2.
        larger_push = eval_plan({"VAR_WINDOWS_RUNNER": "windows-latest-8-cores"})
        self.assertEqual(larger_push["windows_shard_count"], "4")
        self.assertEqual(json.loads(larger_push["windows_shards"]), [1, 2, 3, 4])
        self.assertEqual(larger_push["windows_pr_core_shard_count"], "2")
        self.assertEqual(json.loads(larger_push["windows_pr_core_shards"]), [1, 2])
        self.assertEqual(larger_push["windows_fault_shard_count"], "2")

        # Fork PR must NEVER use larger runner counts even when VAR_WINDOWS_RUNNER is set.
        fork_pr = eval_plan(
            {
                "EVENT_NAME": "pull_request",
                "HEAD_REPO": "external-fork/ordinality",
                "VAR_WINDOWS_RUNNER": "windows-latest-8-cores",
                "VAR_WINDOWS_SHARD_COUNT": "2",
                "VAR_WINDOWS_PR_CORE_SHARD_COUNT": "1",
            }
        )
        self.assertEqual(fork_pr["windows_shard_count"], "8")
        self.assertEqual(fork_pr["windows_pr_core_shard_count"], "6")
        self.assertEqual(fork_pr["windows_fault_shard_count"], "2")

        # Non-fork PR with explicit count overrides honors overrides.
        same_repo_pr = eval_plan(
            {
                "EVENT_NAME": "pull_request",
                "HEAD_REPO": "Ordinality-Labs/ordinality",
                "VAR_WINDOWS_RUNNER": "windows-latest-16-cores",
                "VAR_WINDOWS_SHARD_COUNT": "2",
                "VAR_WINDOWS_PR_CORE_SHARD_COUNT": "1",
                "VAR_WINDOWS_FAULT_SHARD_COUNT": "1",
            }
        )
        self.assertEqual(same_repo_pr["windows_shard_count"], "2")
        self.assertEqual(same_repo_pr["windows_pr_core_shard_count"], "1")
        self.assertEqual(same_repo_pr["windows_fault_shard_count"], "1")

    def test_check_ps1_pr_core_archive_and_weighted_sharding_contracts(self) -> None:
        text = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn('$isPrCoreArchiveBuild = ($CiBuild -and $CiPrCore -and $CiLane -eq "")', text)
        self.assertIn(
            "if (-not $isDeferredWeightedArchiveShard -and -not $CiPrCore) {",
            text,
        )
        self.assertIn(
            '} elseif ($CiShard -ne 0 -and $CiLane -eq "" -and -not $CiPrCore -and -not $isDeferredWeightedArchiveShard -and -not $hasPrecomputedFirewallGraph) {',
            text,
        )
        self.assertIn(
            '$prCoreTestWorkers = Resolve-OrdTestWorkers -DefaultWorkers "1" -CurrentValue $env:ORD_TEST_WORKERS',
            text,
        )
        self.assertIn("-OrdTestWorkers $prCoreTestWorkers", text)
        self.assertIn(
            'Step "cargo nextest archive (Windows PR core crates)" { cargo nextest archive --archive-file $ArchiveFile --zstd-level 1 --locked @cargoWrapperArgs @prCorePackages @featureArgs }',
            text,
        )
        self.assertIn(
            'Step "cargo nextest list (precomputed Windows PR core list)" {',
            text,
        )
        self.assertIn(
            "Resolve-WindowsShardPartition -listJson $listJson -shard $CiShard -shardCount $CiShardCount -workspaceRoot $workspaceRoot -runnerThreads $shardRunnerThreads",
            text,
        )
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

        # Existing prop_* rules remain intact and untouched by non-property overrides.
        self.assertEqual(matching_overrides("pqvcs-cli", "prop_no_escape::case", "priority"), [100])
        self.assertEqual(
            matching_overrides("pqvcs-cli", "prop_git_export::case", "test-group"),
            ["windows-subprocess-heavy"],
        )
        self.assertEqual(
            matching_overrides("pqvcs-cli", "prop_no_escape::case", "test-group"),
            ["windows-ord-property"],
        )
        self.assertEqual(matching_overrides("pqvcs-cli", "prop_git_export::case", "priority"), [])
        self.assertEqual(
            matching_overrides("pqvcs-cli", "backend_prop_git_crash::case", "priority"),
            [],
        )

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
        ):
            priorities = matching_overrides(pkg, test_name, "priority")
            self.assertTrue(
                priorities and all(isinstance(p, int) and p > 0 for p in priorities),
                f"expected positive priority override for {pkg}::{test_name}, got {priorities}",
            )

        # Subprocess-heavy non-property Git integration suites share the bounded test group.
        for pkg, test_name in (
            ("pqvcs-cli-git", "git_sync::part_2::case"),
            ("pqvcs-cli-git", "git_import::part_1::case"),
            ("pqvcs-cli-git", "git_export::part_2::case"),
            ("pqvcs-cli", "git_commands::case"),
            ("pqvcs-cli", "cli_git_export::case"),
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
        self.assertEqual(invocations[1][:2], ["nextest", "list"])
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
                handle.write(json.dumps({
                    "args": args,
                    "config": cfg_text,
                    "ord_test_workers": os.environ.get("ORD_TEST_WORKERS"),
                }) + "\\n")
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
            self.assertEqual(records[0]["ord_test_workers"], "1")
            shard_pairs = _parse_combined_default_filter(records[0]["config"])
            self.assertTrue(shard_pairs, f"expected shard {shard}/6 to receive tests")
            assigned.extend(shard_pairs)

        self.assertEqual(len(assigned), len(expected_pairs), assigned)
        self.assertEqual(sorted(assigned), sorted(expected_pairs))


if __name__ == "__main__":
    unittest.main()
