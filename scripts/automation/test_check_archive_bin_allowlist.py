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
    def _run_guard(self, repo_root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GUARD_SCRIPT), "--repo-root", str(repo_root), *extra_args],
            capture_output=True,
            text=True,
            check=False,
        )

    def _run_guard_in_process(self, repo_root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
        return self._run_guard(repo_root, *extra_args)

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
        self.assertIn("12 allowlisted binaries", result.stdout)

    def test_allowlist_contains_expected_twelve_binaries_and_omits_unreferenced(self) -> None:
        entries = [
            line.split("#", 1)[0].strip()
            for line in ALLOWLIST_FILE.read_text(encoding="utf-8").splitlines()
            if line.split("#", 1)[0].strip()
        ]
        self.assertEqual(
            entries,
            [
                "ord",
                "pqvcs-appliance",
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
        self.assertIn(
            'cargo nextest list --list-type binaries-only --message-format json --locked "${ci_archive_build_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}',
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
        self.assertIn(
            'Invoke-NextestBinariesMetadata "cargo nextest list (binaries metadata)" (@("--locked") + $cargoWrapperArgs + @("--workspace") + $ciArchiveExcludeArgs + $archiveTargetArgs + $featureArgs) $BinariesMetadataJson',
            check_ps1,
        )
        self.assertIn('$prCoreTargetArgs = @("--tests")', check_ps1)
        self.assertNotIn("--print-bins", check_ps1)
        self.assertIn(
            'Invoke-NextestArchive "cargo nextest archive (Windows PR core crates)" (@("--archive-file", $ArchiveFile, "--zstd-level", $nextestZstdLevel, "--locked") + $cargoWrapperArgs + $activePrCoreBuildPackages + $prCoreTargetArgs + $featureArgs)',
            check_ps1,
        )
        self.assertIn(
            'Invoke-NextestBinariesMetadata "cargo nextest list (Windows PR core binaries metadata)" (@("--locked") + $cargoWrapperArgs + $activePrCoreBuildPackages + $prCoreTargetArgs + $featureArgs) $BinariesMetadataJson',
            check_ps1,
        )
        self.assertIn("scripts/check-archive-bin-allowlist.py --print-provider-packages @activePrCorePackages", check_ps1)

        workflow = (CHECK_WORKFLOW.parent / "macos-checks.yml").read_text(encoding="utf-8")
        self.assertIn("macos_target_args=(--tests)", workflow)
        self.assertNotIn("--print-bins", workflow)
        self.assertIn(
            'cargo nextest list --list-type binaries-only --message-format json --locked "${macos_pkgs[@]}" "${macos_target_args[@]}" > "${RUNNER_TEMP}/macos-binaries-metadata.json"',
            workflow,
        )
        self.assertIn(
            'cargo metadata --format-version 1 --locked > "${RUNNER_TEMP}/macos-cargo-metadata.json"',
            workflow,
        )
        macos_pr_core_script = (ROOT / "scripts" / "macos-pr-core-build.sh").read_text(encoding="utf-8")
        self.assertIn("target_args=(--tests)", macos_pr_core_script)
        self.assertNotIn("--print-bins", macos_pr_core_script)
        self.assertIn("scripts/check-archive-bin-allowlist.py --print-provider-packages", macos_pr_core_script)
        self.assertIn('cargo nextest list --list-type binaries-only --message-format json --locked "${build_pkgs[@]}" "${target_args[@]}" > "$bins_meta_path"', macos_pr_core_script)
        self.assertIn('cargo metadata --format-version 1 --locked > "$cargo_meta_path"', macos_pr_core_script)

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

            res = self._run_guard(repo, "--print-crate-deps")
            self.assertEqual(res.returncode, 0, res.stderr)
            deps = json.loads(res.stdout)
            # app inherits helper-lib's src/ reference (lib-bin), but NOT helper-lib's tests/ or dev-deps.
            self.assertEqual(deps.get("app"), ["lib-bin"])
            self.assertEqual(deps.get("helper-lib"), ["dep-test-bin", "lib-bin"])
            self.assertEqual(deps.get("transitive-dev"), ["transitive-dev-bin"])

    def test_macos_tested_packages_required_bins_are_all_built_by_macos_print_bins(self) -> None:
        workflow = (CHECK_WORKFLOW.parent / "macos-checks.yml").read_text(encoding="utf-8")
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

        built_res = self._run_guard(ROOT, "--print-bins", *pkg_args)
        self.assertEqual(built_res.returncode, 0, built_res.stderr)
        built_bins = set(built_res.stdout.splitlines())

        deps_res = self._run_guard(ROOT, "--print-crate-deps")
        self.assertEqual(deps_res.returncode, 0, deps_res.stderr)
        deps = json.loads(deps_res.stdout)

        macos_pkg_names = [pkg_args[i + 1] for i in range(0, len(pkg_args) - 1, 2) if pkg_args[i] == "-p"]
        self.assertIn("pqvcs-hosted-service", macos_pkg_names)
        for pkg in macos_pkg_names:
            missing = sorted(set(deps.get(pkg, [])) - built_bins)
            self.assertEqual(
                missing,
                [],
                f"MACOS_TESTED_PACKAGES crate `{pkg}` requires binaries absent from macOS archive: {missing}",
            )

    def test_iter_string_literals_handles_comments_raw_strings_escapes_and_chars(self) -> None:
        source = (
            "// line comment \"CARGO_BIN_EXE_ignored_line\"\n"
            "/* block comment \"CARGO_BIN_EXE_ignored_block\" */\n"
            'let q1 = \'"\';\n'
            "let q2 = '\\\"';\n"
            "let q3 = '\\'';\n"
            "let q4 = b'\"';\n"
            "let q5 = '\\x22';\n"
            "let q6 = '\\u{22}';\n"
            'let s1 = "escaped \\"CARGO_BIN_EXE_a\\" and \\\\";\n'
            'let s2 = b"CARGO_BIN_EXE_byte";\n'
            'let s3 = c"CARGO_BIN_EXE_cstr";\n'
            'let r1 = r"raw \\" + "CARGO_BIN_EXE_r1";\n'
            'let r2 = r#"raw "CARGO_BIN_EXE_r2" end"#;\n'
            'let r3 = br##"byte raw "# "CARGO_BIN_EXE_r3""##;\n'
            'let r4 = cr#"c raw "CARGO_BIN_EXE_r4""#;\n'
            'let multi = "line1\nline2";\n'
            'let after = "CARGO_BIN_EXE_after";\n'
        )
        expected = [
            ('escaped "CARGO_BIN_EXE_a" and \\', 9),
            ("CARGO_BIN_EXE_byte", 10),
            ("CARGO_BIN_EXE_cstr", 11),
            ("raw \\", 12),
            ("CARGO_BIN_EXE_r1", 12),
            ('raw "CARGO_BIN_EXE_r2" end', 13),
            ('byte raw "# "CARGO_BIN_EXE_r3"', 14),
            ('c raw "CARGO_BIN_EXE_r4"', 15),
            ("line1\nline2", 16),
            ("CARGO_BIN_EXE_after", 18),
        ]
        fast = GUARD_MODULE.iter_string_literals(source)
        fallback = GUARD_MODULE._iter_string_literals_fallback(source)
        self.assertEqual(fast, expected)
        self.assertEqual(fallback, expected)

    def test_iter_string_literals_nested_block_comments_and_unclosed_fallback(self) -> None:
        nested_source = (
            "/* outer\n"
            '   /* inner "CARGO_BIN_EXE_nested_ignored" */\n'
            '   still in outer "NEXTEST_BIN_EXE_also_ignored"\n'
            "*/\n"
            'let ok = "CARGO_BIN_EXE_visible";\n'
        )
        expected_nested = [("CARGO_BIN_EXE_visible", 5)]
        self.assertEqual(GUARD_MODULE.iter_string_literals(nested_source), expected_nested)
        self.assertEqual(GUARD_MODULE._iter_string_literals_fallback(nested_source), expected_nested)

        unclosed_str = 'let a = "ok";\nlet b = "CARGO_BIN_EXE_unclosed'
        self.assertEqual(
            GUARD_MODULE.iter_string_literals(unclosed_str),
            GUARD_MODULE._iter_string_literals_fallback(unclosed_str),
        )

        unclosed_comment = 'let a = "ok";\n/* unclosed "CARGO_BIN_EXE_ignored"'
        self.assertEqual(
            GUARD_MODULE.iter_string_literals(unclosed_comment),
            GUARD_MODULE._iter_string_literals_fallback(unclosed_comment),
        )

    def test_scan_file_bin_references_normalizes_backslashes_and_handles_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            self._make_fake_repo(repo, ["kept-bin", "missing-bin"], ["kept-bin"])
            smoke = repo / "crates" / "demo-crate" / "tests" / "smoke.rs"
            smoke.write_text(
                '#[test]\nfn t() { let _ = env!("CARGO_BIN_EXE_missing-bin"); }\n',
                encoding="utf-8",
            )

            # Windows-style backslash rel_posix is normalized to POSIX forward slashes.
            _, violations = GUARD_MODULE.scan_file_bin_references(
                smoke,
                repo,
                {"kept-bin"},
                resolved_root=repo.resolve(),
                rel_posix=r"crates\demo-crate\tests\smoke.rs",
            )
            self.assertEqual(len(violations), 1)
            self.assertTrue(violations[0].startswith("crates/demo-crate/tests/smoke.rs:2:"))

            # External path outside repo_root is ignored cleanly.
            outside = Path(tmp) / "outside.rs"
            outside.write_text('let _ = env!("CARGO_BIN_EXE_missing-bin");\n', encoding="utf-8")
            refs_out, viol_out = GUARD_MODULE.scan_file_bin_references(
                outside, repo, {"kept-bin"}, resolved_root=repo.resolve()
            )
            self.assertEqual(refs_out, set())
            self.assertEqual(viol_out, [])

            # Symlink pointing to a crate file resolves via Path.resolve().relative_to() fallback.
            link = Path(tmp) / "smoke_link.rs"
            link.symlink_to(smoke)
            _, viol_link = GUARD_MODULE.scan_file_bin_references(
                link, repo, {"kept-bin"}, resolved_root=repo.resolve()
            )
            self.assertEqual(len(viol_link), 1)
            self.assertTrue(viol_link[0].startswith("crates/demo-crate/tests/smoke.rs:2:"))

    def test_print_provider_packages_returns_missing_allowlisted_binary_providers(self) -> None:
        cli_res = self._run_guard_in_process(ROOT, "--print-provider-packages", "-p", "pqvcs-cli")
        self.assertEqual(cli_res.returncode, 0, cli_res.stdout + cli_res.stderr)
        self.assertEqual(cli_res.stdout.splitlines(), ["pqvcs-test-git-shim"])

        already_included = self._run_guard_in_process(
            ROOT, "--print-provider-packages", "-p", "pqvcs-cli", "-p", "pqvcs-test-git-shim"
        )
        self.assertEqual(already_included.returncode, 0, already_included.stdout + already_included.stderr)
        self.assertEqual(already_included.stdout.splitlines(), [])

        sim_res = self._run_guard_in_process(ROOT, "--print-provider-packages", "-p", "pqvcs-server-sim")
        self.assertEqual(sim_res.returncode, 0, sim_res.stdout + sim_res.stderr)
        self.assertEqual(sim_res.stdout.splitlines(), ["pqvcs-cli", "pqvcs-server-sim-helper"])

        bad_pkg = self._run_guard_in_process(
            ROOT, "--print-provider-packages", "-p", "pqvcs-does-not-exist"
        )
        self.assertEqual(bad_pkg.returncode, 1)
        self.assertIn("unknown workspace package `pqvcs-does-not-exist`", bad_pkg.stderr)


if __name__ == "__main__":
    unittest.main()
