"""Unit tests for scripts/check-archive-bin-allowlist.py and archive allowlist wiring."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD_SCRIPT = ROOT / "scripts" / "check-archive-bin-allowlist.py"
ALLOWLIST_FILE = ROOT / ".config" / "nextest-archive-bins.txt"
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


class CheckArchiveBinAllowlistTests(unittest.TestCase):
    def _run_guard(self, repo_root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GUARD_SCRIPT), "--repo-root", str(repo_root), *extra_args],
            capture_output=True,
            text=True,
            check=False,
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
            result = self._run_guard(repo)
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
            result = self._run_guard(repo)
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
            result = self._run_guard(repo)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_duplicate_and_unknown_allowlist_entries_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._make_fake_repo(repo, ["kept-bin"], ["kept-bin", "kept-bin", "ghost-bin"])
            result = self._run_guard(repo)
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
            result = self._run_guard(repo)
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
            result = self._run_guard(repo)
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
            result = self._run_guard(ROOT, "--print-bins", *pkg_args)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(result.stdout.splitlines(), expected)
            self.assertNotIn("ord-fault", result.stdout.splitlines())
            self.assertNotIn("pqvcs-hosted-service", result.stdout.splitlines())

        bad_pkg = self._run_guard(ROOT, "--print-bins", "-p", "pqvcs-does-not-exist")
        self.assertEqual(bad_pkg.returncode, 1)
        self.assertIn("unknown workspace package `pqvcs-does-not-exist`", bad_pkg.stderr)

    def test_check_scripts_wire_allowlist_and_static_guard(self) -> None:
        check_sh = CHECK_SH.read_text(encoding="utf-8")
        self.assertIn("ci_archive_target_args=(--tests)", check_sh)
        self.assertNotIn("load_ci_archive_target_args", check_sh)
        self.assertIn("scripts/check-archive-bin-allowlist.py", check_sh)
        self.assertIn(
            'cargo nextest archive --archive-file "$archive_file" --zstd-level "$nextest_zstd_level" --locked --workspace "${ci_archive_exclude_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}',
            check_sh,
        )

        check_ps1 = CHECK_PS1.read_text(encoding="utf-8")
        self.assertIn('$archiveTargetArgs = @("--tests")', check_ps1)
        self.assertNotIn('$archiveTargetArgs = @("--lib", "--tests")', check_ps1)
        self.assertIn("scripts/check-archive-bin-allowlist.py", check_ps1)
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + @("--workspace") + $ciArchiveExcludeArgs + $archiveTargetArgs + $featureArgs)',
            check_ps1,
        )
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive (Windows PR core crates)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $prCorePackages + $prCoreTargetArgs + $featureArgs)',
            check_ps1,
        )

        workflow = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            'cargo nextest archive --archive-file "${RUNNER_TEMP}/macos-nextest-archive.tar.zst" --zstd-level "${ORD_NEXTEST_ZSTD_LEVEL:-1}" --locked "${macos_pkgs[@]}" "${macos_target_args[@]}"',
            workflow,
        )
        self.assertIn('scripts/check-archive-bin-allowlist.py --print-bins "${macos_pkgs[@]}"', workflow)

    def test_print_crate_deps_and_verify_shard_manifest_fail_closed(self) -> None:
        deps_res = self._run_guard(ROOT, "--print-crate-deps")
        self.assertEqual(deps_res.returncode, 0, deps_res.stderr)
        deps = json.loads(deps_res.stdout)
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
            ok_res = self._run_guard(ROOT, "--verify-shard-manifest", str(ok_manifest))
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)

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
            bad_res = self._run_guard(ROOT, "--verify-shard-manifest", str(bad_manifest))
            self.assertEqual(bad_res.returncode, 1)
            self.assertIn("is missing required binary", bad_res.stderr)


if __name__ == "__main__":
    unittest.main()
