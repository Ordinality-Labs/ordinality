"""Unit tests for scripts/check-archive-bin-allowlist.py and archive allowlist wiring."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import check_archive_bin_allowlist as GUARD_MODULE
from scripts.automation.harness_helpers import read_check_ps1_text, read_check_sh_text

ROOT = Path(__file__).resolve().parents[2]
GUARD_SCRIPT = ROOT / "scripts" / "check-archive-bin-allowlist.py"
ALLOWLIST_FILE = ROOT / ".config" / "nextest-archive-bins.txt"
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


class CheckArchiveBinAllowlistTests(unittest.TestCase):
    root_analysis: GUARD_MODULE.WorkspaceAllowlistAnalysis

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.root_analysis = GUARD_MODULE.analyze_workspace_allowlist(ROOT)

    def _run_guard(self, repo_root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GUARD_SCRIPT), "--repo-root", str(repo_root), *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _run_guard_in_process(self, repo_root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        argv = ["--repo-root", str(repo_root), *extra_args]
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                returncode = GUARD_MODULE.main(argv)
            except SystemExit as exc:
                code = exc.code
                returncode = code if isinstance(code, int) else (1 if code else 0)
        return subprocess.CompletedProcess(
            args=[str(GUARD_SCRIPT), *argv],
            returncode=returncode,
            stdout=stdout_buf.getvalue(),
            stderr=stderr_buf.getvalue(),
        )

    def _make_fake_repo(
        self,
        root: Path,
        bins: list[str],
        allowlist: list[str],
        *,
        with_integration_test: bool = True,
        manifest_extra: str = "",
    ) -> None:
        (root / ".config").mkdir(parents=True, exist_ok=True)
        (root / ".config" / "nextest-archive-bins.txt").write_text(
            "\n".join(allowlist) + "\n", encoding="utf-8"
        )
        crate_dir = root / "crates" / "demo-crate"
        (crate_dir / "src").mkdir(parents=True, exist_ok=True)
        (crate_dir / "tests").mkdir(parents=True, exist_ok=True)
        bin_blocks = "".join(
            f'\n[[bin]]\nname = "{name}"\npath = "src/{name.replace("-", "_")}.rs"\ntest = false\n'
            for name in bins
        )
        (crate_dir / "Cargo.toml").write_text(
            f'[package]\nname = "demo-crate"\nversion = "0.1.0"\nedition = "2021"\n{manifest_extra}{bin_blocks}',
            encoding="utf-8",
        )
        (crate_dir / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        if with_integration_test:
            (crate_dir / "tests" / "smoke.rs").write_text("#[test]\nfn ok() {}\n", encoding="utf-8")

    def test_repo_tree_passes_allowlist_check(self) -> None:
        result = self._run_guard(ROOT)
        self.assertEqual(
            result.returncode,
            0,
            f"expected repo tree to pass:\nstdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn("11 allowlisted binaries", result.stdout)

    def test_allowlist_contains_expected_eleven_binaries_and_omits_unreferenced(self) -> None:
        entries = [
            line.split("#", 1)[0].strip()
            for line in ALLOWLIST_FILE.read_text(encoding="utf-8").splitlines()
            if line.split("#", 1)[0].strip()
        ]
        self.assertEqual(
            entries,
            [
                "ord",
                "pqvcs-bench",
                "pqvcs-build-firewall",
                "pqvcs-evidence-gate-adapter",
                "pqvcs-hosted-service",
                "pqvcs-sign",
                "real_os_sim_helper",
                "race_git",
                "fake_git",
                "probe_git",
                "filter_process",
            ],
        )
        for omitted in (
            "pqvcs-m8-production-service",
            "pqvcs-m8-production-adapter",
            "pqvcs-appliance",
            "pqvcs-bench-compare",
            "ord-fault",
        ):
            self.assertNotIn(omitted, entries)

    def test_missing_cargo_bin_exe_fails_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin", "missing-bin"], ["kept-bin"])
            (repo / "crates" / "demo-crate" / "tests" / "smoke.rs").write_text(
                '#[test]\nfn t() {\n    let _ = env!("CARGO_BIN_EXE_missing-bin");\n}\n',
                encoding="utf-8",
            )
            result = self._run_guard_in_process(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("CARGO_BIN_EXE_missing-bin", result.stderr)
            self.assertIn("missing-bin", result.stderr)
            self.assertIn("crates/demo-crate/tests/smoke.rs:3", result.stderr)

    def test_missing_nextest_bin_exe_fails_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin", "other-bin"], ["kept-bin"])
            (repo / "crates" / "demo-crate" / "tests" / "smoke.rs").write_text(
                '#[test]\nfn t() {\n    let _ = std::env::var_os("NEXTEST_BIN_EXE_other-bin");\n}\n',
                encoding="utf-8",
            )
            result = self._run_guard_in_process(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("NEXTEST_BIN_EXE_other-bin", result.stderr)
            self.assertIn("other-bin", result.stderr)

    def test_comments_and_dynamic_format_templates_do_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin"], ["kept-bin"])
            (repo / "crates" / "demo-crate" / "tests" / "smoke.rs").write_text(
                "// CARGO_BIN_EXE_commented_out\n"
                "/* NEXTEST_BIN_EXE_block_comment */\n"
                'fn helper(name: &str) -> String { format!("CARGO_BIN_EXE_{name}") }\n'
                'fn kept() { let _ = env!("CARGO_BIN_EXE_kept-bin"); }\n',
                encoding="utf-8",
            )
            result = self._run_guard_in_process(repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_duplicate_and_unknown_allowlist_entries_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin"], ["kept-bin", "kept-bin", "ghost-bin"])
            result = self._run_guard_in_process(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("duplicate allowlist entry `kept-bin`", result.stderr)
            self.assertIn("allowlisted binary `ghost-bin` is not declared", result.stderr)

    def test_allowlisted_bin_without_integration_test_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(
                repo,
                ["kept-bin"],
                ["kept-bin"],
                with_integration_test=False,
            )
            result = self._run_guard_in_process(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("kept-bin", result.stderr)
            self.assertIn("no default integration test target", result.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(
                repo,
                ["kept-bin"],
                ["kept-bin"],
                with_integration_test=True,
                manifest_extra='autotests = false\n\n[[test]]\nname = "gated"\npath = "tests/smoke.rs"\nrequired-features = ["extra"]\n',
            )
            result = self._run_guard_in_process(repo)
            self.assertEqual(result.returncode, 1)
            self.assertIn("kept-bin", result.stderr)
            self.assertIn("no default integration test target", result.stderr)

    def test_print_bins_filters_allowlist_to_requested_packages(self) -> None:
        macos_pkgs = [
            "-p", "pqvcs-path-guard", "-p", "pqvcs-kernel", "-p", "pqvcs-keystore",
            "-p", "pqvcs-sign", "-p", "pqvcs-cli-core", "-p", "pqvcs-cli-wc",
            "-p", "pqvcs-cli-git", "-p", "pqvcs-cli-runtime", "-p", "pqvcs-cli-hosted",
            "-p", "pqvcs-cli-engine", "-p", "pqvcs-cli-proof", "-p", "pqvcs-cli-rehearse",
            "-p", "pqvcs-cli-agent", "-p", "pqvcs-cli-inspect", "-p", "pqvcs-cli-mutate",
            "-p", "pqvcs-cli", "-p", "pqvcs-wire", "-p", "pqvcs-wire-proofs",
            "-p", "pqvcs-proof-verifier", "-p", "pqvcs-hosted-client", "-p", "pqvcs-test-git-shim",
        ]
        pr_core_pkgs = [
            "-p", "pqvcs-kernel", "-p", "pqvcs-keystore", "-p", "pqvcs-sign",
            "-p", "pqvcs-cli-core", "-p", "pqvcs-cli-wc", "-p", "pqvcs-cli-git",
            "-p", "pqvcs-cli", "-p", "pqvcs-proof-verifier", "-p", "pqvcs-test-git-shim",
        ]
        expected = ["ord", "pqvcs-sign", "race_git", "fake_git", "probe_git", "filter_process"]
        for pkg_args in (macos_pkgs, pr_core_pkgs):
            result = self._run_guard_in_process(ROOT, "--print-bins", *pkg_args)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.splitlines(), expected)
            self.assertNotIn("ord-fault", result.stdout.splitlines())
            self.assertNotIn("pqvcs-hosted-service", result.stdout.splitlines())

        bad_pkg = self._run_guard_in_process(ROOT, "--print-bins", "-p", "pqvcs-does-not-exist")
        self.assertEqual(bad_pkg.returncode, 1)
        self.assertIn("unknown workspace package `pqvcs-does-not-exist`", bad_pkg.stderr)

    def test_check_scripts_wire_allowlist_and_static_guard(self) -> None:
        check_sh = read_check_sh_text(CHECK_SH)
        self.assertIn("ci_archive_target_args=(--tests)", check_sh)
        self.assertNotIn("load_ci_archive_target_args", check_sh)
        self.assertIn("scripts/check-archive-bin-allowlist.py", check_sh)
        self.assertIn("scripts/check-archive-bin-allowlist.py --print-provider-packages", check_sh)
        self.assertIn(
            'cargo nextest archive --archive-file "$archive_file" --zstd-level "$nextest_zstd_level" --locked "${ci_archive_build_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}',
            check_sh,
        )

        check_ps1 = read_check_ps1_text(CHECK_PS1)
        self.assertIn('$archiveTargetArgs = @("--tests")', check_ps1)
        self.assertNotIn('$archiveTargetArgs = @("--lib", "--tests")', check_ps1)
        self.assertIn("scripts/check-archive-bin-allowlist.py", check_ps1)
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + @("--workspace") + $ciArchiveExcludeArgs + $archiveTargetArgs + $featureArgs)',
            check_ps1,
        )
        self.assertIn('$prCoreTargetArgs = @("--tests")', check_ps1)
        self.assertNotIn("--print-bins", check_ps1)
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive (Windows PR core crates)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $prCorePackages + $prCoreTargetArgs + $featureArgs)',
            check_ps1,
        )

        workflow = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("macos_target_args=(--tests)", workflow)
        self.assertIn("macos_pr_core_target_args=(--tests)", workflow)
        self.assertNotIn("--print-bins", workflow)
        self.assertIn(
            'cargo nextest archive --archive-file "${RUNNER_TEMP}/macos-nextest-archive.tar.zst" --zstd-level "${ORD_NEXTEST_ZSTD_LEVEL:-1}" --locked "${macos_pkgs[@]}" "${macos_target_args[@]}"',
            workflow,
        )
        self.assertIn(
            'cargo nextest archive --archive-file "${RUNNER_TEMP}/macos-pr-core-archive.tar.zst" --zstd-level "${ORD_NEXTEST_ZSTD_LEVEL:-1}" --locked "${macos_pr_core_pkgs[@]}" "${macos_pr_core_target_args[@]}"',
            workflow,
        )

    def test_print_crate_deps_and_verify_shard_manifest_fail_closed(self) -> None:
        self.assertEqual(self.root_analysis.violations, ())
        deps = {pkg: bins for pkg, bins in self.root_analysis.crate_bin_deps.items() if bins}
        self.assertIsInstance(deps, dict)
        # pqvcs-cli invokes ord and test_git_shim shims transitively.
        self.assertIn("ord", deps.get("pqvcs-cli", []))
        self.assertIn("fake_git", deps.get("pqvcs-cli", []))
        self.assertIn("pqvcs-sign", deps.get("pqvcs-sign", []))

        with tempfile.TemporaryDirectory() as tmp:
            ok_manifest = Path(tmp) / "ok.json"
            ok_manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "shards": {
                            "1": {
                                "packages": ["pqvcs-cli"],
                                "packaged_bins": deps["pqvcs-cli"],
                            },
                            "2": {
                                "packages": ["pqvcs-sign"],
                                "packaged_bins": sorted(set(deps["pqvcs-sign"]) | {"ord"}),
                                "extra_bins": ["ord"],
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            ok_violations = GUARD_MODULE.validate_shard_manifest(
                ok_manifest, self.root_analysis.crate_bin_deps, self.root_analysis.allowlist_set
            )
            self.assertEqual(ok_violations, [])

            bad_manifest = Path(tmp) / "bad.json"
            bad_manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "shards": {
                            "1": {
                                "packages": ["pqvcs-cli"],
                                "packaged_bins": ["ord"],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            bad_violations = GUARD_MODULE.validate_shard_manifest(
                bad_manifest, self.root_analysis.crate_bin_deps, self.root_analysis.allowlist_set
            )
            self.assertTrue(bad_violations)
            self.assertIn("is missing required binary", "\n".join(bad_violations))

    def test_crate_deps_do_not_leak_dependency_tests_or_transitive_dev_deps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / ".config").mkdir(parents=True, exist_ok=True)
            (repo / ".config" / "nextest-archive-bins.txt").write_text(
                "lib-bin\ndep-test-bin\ntransitive-dev-bin\n",
                encoding="utf-8",
            )
            # transitive-dev crate only references transitive-dev-bin in tests/.
            tdev = repo / "crates" / "transitive-dev"
            (tdev / "src").mkdir(parents=True)
            (tdev / "tests").mkdir(parents=True)
            (tdev / "Cargo.toml").write_text(
                '[package]\nname = "transitive-dev"\nversion = "0.1.0"\nedition = "2021"\n'
                '[[bin]]\nname = "transitive-dev-bin"\npath = "src/main.rs"\ntest = false\n',
                encoding="utf-8",
            )
            (tdev / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (tdev / "tests" / "smoke.rs").write_text(
                '#[test]\nfn t() { let _ = env!("CARGO_BIN_EXE_transitive-dev-bin"); }\n',
                encoding="utf-8",
            )
            # helper-lib references lib-bin in src/, dep-test-bin in tests/, and dev-depends on transitive-dev.
            helper = repo / "crates" / "helper-lib"
            (helper / "src").mkdir(parents=True)
            (helper / "tests").mkdir(parents=True)
            (helper / "Cargo.toml").write_text(
                '[package]\nname = "helper-lib"\nversion = "0.1.0"\nedition = "2021"\n'
                '[dev-dependencies]\ntransitive-dev = { path = "../transitive-dev" }\n'
                '[[bin]]\nname = "lib-bin"\npath = "src/lib_bin.rs"\ntest = false\n'
                '[[bin]]\nname = "dep-test-bin"\npath = "src/dep_test_bin.rs"\ntest = false\n',
                encoding="utf-8",
            )
            (helper / "src" / "lib.rs").write_text(
                'pub fn run() { let _ = std::env::var_os("NEXTEST_BIN_EXE_lib-bin"); }\n',
                encoding="utf-8",
            )
            (helper / "tests" / "smoke.rs").write_text(
                '#[test]\nfn t() { let _ = std::env::var_os("NEXTEST_BIN_EXE_dep-test-bin"); }\n',
                encoding="utf-8",
            )
            # app dev-depends on helper-lib.
            app = repo / "crates" / "app"
            (app / "src").mkdir(parents=True)
            (app / "Cargo.toml").write_text(
                '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n'
                '[dev-dependencies]\nhelper-lib = { path = "../helper-lib" }\n',
                encoding="utf-8",
            )
            (app / "src" / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            res = self._run_guard_in_process(repo, "--print-crate-deps")
            self.assertEqual(res.returncode, 0, res.stderr)
            deps = json.loads(res.stdout)
            # app inherits helper-lib's src/ reference (lib-bin), but NOT helper-lib's tests/ or dev-deps.
            self.assertEqual(deps.get("app"), ["lib-bin"])
            self.assertEqual(deps.get("helper-lib"), ["dep-test-bin", "lib-bin"])
            self.assertEqual(deps.get("transitive-dev"), ["transitive-dev-bin"])

    def test_macos_tested_packages_required_bins_are_all_built_by_macos_print_bins(self) -> None:
        workflow = CHECK_WORKFLOW.read_text(encoding="utf-8")
        lines = workflow.splitlines()
        pkg_args: list[str] = []
        in_block = False
        for line in lines:
            if "MACOS_TESTED_PACKAGES:" in line:
                in_block = True
                continue
            if in_block:
                stripped = line.strip()
                if stripped.startswith("-p "):
                    pkg_args.extend(stripped.split())
                else:
                    break
        self.assertTrue(pkg_args, "failed to parse MACOS_TESTED_PACKAGES from check.yml")

        macos_pkg_names = [pkg_args[i + 1] for i in range(0, len(pkg_args) - 1, 2) if pkg_args[i] == "-p"]
        self.assertEqual(self.root_analysis.violations, ())
        built_list, pkg_errors = GUARD_MODULE.filter_allowlist_for_packages(
            list(self.root_analysis.allowlist_bins),
            self.root_analysis.package_bins,
            macos_pkg_names,
        )
        self.assertEqual(pkg_errors, [])
        built_bins = set(built_list)
        deps = self.root_analysis.crate_bin_deps

        self.assertIn("pqvcs-hosted-service", macos_pkg_names)
        for pkg in macos_pkg_names:
            missing = sorted(set(deps.get(pkg, [])) - built_bins)
            self.assertEqual(
                missing,
                [],
                f"MACOS_TESTED_PACKAGES crate `{pkg}` requires binaries absent from macOS archive: {missing}",
            )

    def test_print_provider_packages_returns_missing_allowlisted_binary_providers(self) -> None:
        cli_res = self._run_guard_in_process(ROOT, "--print-provider-packages", "-p", "pqvcs-cli")
        self.assertEqual(cli_res.returncode, 0, cli_res.stdout + cli_res.stderr)
        self.assertEqual(cli_res.stdout.splitlines(), ["pqvcs-test-git-shim"])

        already_included, already_errors = GUARD_MODULE.provider_packages_for_packages(
            ["pqvcs-cli", "pqvcs-test-git-shim"],
            self.root_analysis.crate_bin_deps,
            self.root_analysis.package_bins,
        )
        self.assertEqual(already_errors, [])
        self.assertEqual(already_included, [])

        sim_providers, sim_errors = GUARD_MODULE.provider_packages_for_packages(
            ["pqvcs-server-sim"],
            self.root_analysis.crate_bin_deps,
            self.root_analysis.package_bins,
        )
        self.assertEqual(sim_errors, [])
        self.assertEqual(sim_providers, ["pqvcs-cli", "pqvcs-server-sim-helper"])

        bad_providers, bad_errors = GUARD_MODULE.provider_packages_for_packages(
            ["pqvcs-does-not-exist"],
            self.root_analysis.crate_bin_deps,
            self.root_analysis.package_bins,
        )
        self.assertEqual(bad_providers, [])
        self.assertTrue(
            any("unknown workspace package `pqvcs-does-not-exist`" in err for err in bad_errors),
            bad_errors,
        )


if __name__ == "__main__":
    unittest.main()
