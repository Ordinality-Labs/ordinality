"""Cargo input pathspec and compile-time include_str!/include_bytes! coverage tests."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scripts import prune_target_cache as _prune_target_cache

ROOT = Path(__file__).resolve().parents[2]

_INCLUDE_MACRO_RE = re.compile(
    r'\binclude_(?:str|bytes)!\s*\(\s*(?:r(?P<hashes>#*)"(?P<raw>[^"]*)"(?P=hashes)|"(?P<std>[^"\\]+)")\s*,?\s*\)',
)


def _extract_include_macro_paths(source: str) -> list[str]:
    """Extract string literal paths from single- and multi-line include_str!/include_bytes! calls."""
    if "include_str!" not in source and "include_bytes!" not in source:
        return []
    paths: list[str] = []
    for match in _INCLUDE_MACRO_RE.finditer(source):
        path = match.group("std")
        if path is None:
            path = match.group("raw")
        if path is not None:
            paths.append(path)
    return paths


def _git_ls_files_z(repo: Path, *pathspecs: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--", *pathspecs],
        capture_output=True,
        check=True,
    )
    return [entry.decode("utf-8") for entry in proc.stdout.split(b"\x00") if entry]


def _git_grep_files_z(repo: Path, pattern: str, *pathspecs: str) -> list[str]:
    cmd = ["git", "-C", str(repo), "grep", "-l", "-z", "-E", "-e", pattern]
    if pathspecs:
        cmd.extend(["--", *pathspecs])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 1:
        return []
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(
            proc.returncode,
            cmd,
            output=proc.stdout,
            stderr=proc.stderr,
        )
    return [entry.decode("utf-8") for entry in proc.stdout.split(b"\x00") if entry]


def _git_dirty_files_z(repo: Path) -> set[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-only", "--no-renames", "-z", "HEAD"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return set()
    return {entry.decode("utf-8") for entry in proc.stdout.split(b"\x00") if entry}


class PruneTargetCacheInputsMixin:
    def test_extract_include_macro_paths_handles_multiline_and_bytes_literals(self) -> None:
        self.assertEqual(
            _extract_include_macro_paths('pub fn main() { println!("hello"); }\n'),
            [],
        )
        sample = """
        const A: &str = include_str!("../../../scripts/check.sh");
        const B: &str = include_str!(
            "../../../pqvcs-kernel/vectors/history/wc-state.txt"
        );
        const C: &[u8] = include_bytes!(
            "../../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp",
        );
        const D: &str = include_str!(r#"../../scripts/check_sh/ci_modes.sh"#);
        """
        self.assertEqual(
            _extract_include_macro_paths(sample),
            [
                "../../../scripts/check.sh",
                "../../../pqvcs-kernel/vectors/history/wc-state.txt",
                "../../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp",
                "../../scripts/check_sh/ci_modes.sh",
            ],
        )

    @unittest.skipUnless(shutil.which("git"), "git grep tests require git")
    def test_git_grep_files_z_handles_no_matches_errors_and_matches_full_scan(self) -> None:
        repo = self.tmp_root / "grep-repo"
        (repo / "crates" / "alpha" / "src").mkdir(parents=True)
        (repo / "sidecars" / "beta" / "src").mkdir(parents=True)
        (repo / "docs").mkdir(parents=True)

        files = {
            "crates/alpha/src/lib.rs": (
                'pub const A: &str = include_str!("../data.txt");\n'
                "pub const B: &str = include_str!(\n"
                '    r#"../raw.txt"#\n'
                ");\n"
            ),
            "crates/alpha/src/plain.rs": 'pub fn plain() -> &\'static str { "no macros here" }\n',
            "sidecars/beta/src/main.rs": (
                "pub const BIN: &[u8] = include_bytes!(\n"
                '    "../fixture.bin",\n'
                ");\n"
            ),
            "docs/notes.md": 'include_str!("ignored.txt")\n',
        }
        for rel, content in files.items():
            p = repo.joinpath(*rel.split("/"))
            p.write_text(content, encoding="utf-8")

        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        # Exit status 1 (no matches) returns an empty list.
        self.assertEqual(
            _git_grep_files_z(repo, r"no_such_macro_anywhere!", "crates/*.rs", "sidecars/*.rs"),
            [],
        )

        # Exit status >= 2 (e.g. invalid extended regex) raises CalledProcessError.
        with self.assertRaises(subprocess.CalledProcessError):
            _git_grep_files_z(repo, r"[unclosed", "crates/*.rs")

        # Prefiltered scan matches the exact same compile-time inputs as a full tracked scan.
        grep_rs = _git_grep_files_z(
            repo,
            r"include_(str|bytes)!",
            "crates/*.rs",
            "sidecars/*.rs",
        )
        self.assertEqual(
            sorted(grep_rs),
            ["crates/alpha/src/lib.rs", "sidecars/beta/src/main.rs"],
        )

        def collect_inputs(candidates: list[str]) -> dict[str, list[str]]:
            result: dict[str, list[str]] = {}
            for rel_rs in sorted(candidates):
                src = repo.joinpath(*rel_rs.split("/")).read_text(encoding="utf-8")
                hits = _extract_include_macro_paths(src)
                if hits:
                    result[rel_rs] = hits
            return result

        full_rs = [
            rel for rel in _git_ls_files_z(repo, "crates", "sidecars") if rel.endswith(".rs")
        ]
        self.assertEqual(collect_inputs(grep_rs), collect_inputs(full_rs))

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_cargo_pathspecs_skip_non_cargo_files_and_keep_include_str_inputs(self) -> None:
        mod = _prune_target_cache
        repo = self.tmp_root / "scoped-repo"
        (repo / "crates" / "demo" / "src").mkdir(parents=True)
        (repo / ".cargo").mkdir(parents=True)
        (repo / "artifacts" / "public-release-gate").mkdir(parents=True)
        (repo / "docs" / "m4").mkdir(parents=True)
        (repo / "scripts" / "check_sh").mkdir(parents=True)
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")

        # Cargo build inputs + compile-time include_str!/include_bytes! references (must be kept).
        # Note: optional pathspecs like `src` and `sidecars` intentionally match zero files.
        kept_files = {
            "Cargo.toml": '[workspace]\nmembers = ["crates/demo"]\n',
            "Cargo.lock": "# lockfile\n",
            "rust-toolchain.toml": '[toolchain]\nchannel = "1.100.1"\n',
            "clippy.toml": 'disallowed-methods = []\n',
            ".clippy.toml": 'disallowed-methods = []\n',
            ".cargo/config.toml": "[build]\n",
            "crates/demo/src/lib.rs": "pub fn f() -> u32 { 1 }\n",
            "artifacts/public-release-gate/public-release-packet.schema.json": "{}\n",
            "docs/m4/operations-guide.md": "# Operations Guide\n",
            "scripts/check.sh": "#!/usr/bin/env bash\n",
            "scripts/check_sh/ci_modes.sh": "# ci modes\n",
            "scripts/check_sh/local_run.sh": "# local run\n",
        }
        # Non-Cargo tracked files (must be skipped).
        skipped_files = {
            "docs/readme.md": "# Readme\n",
            "scripts/helper.py": "print('helper')\n",
            ".github/workflows/ci.yml": "name: ci\n",
        }

        for rel, content in {**kept_files, **skipped_files}.items():
            p = repo.joinpath(*rel.split("/"))
            p.write_text(content, encoding="utf-8")

        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        old_ns = 1_700_000_000_333_444_500
        for rel in {**kept_files, **skipped_files}:
            os.utime(repo.joinpath(*rel.split("/")), ns=(old_ns, old_ns))
        recorded_ns = {
            rel: repo.joinpath(*rel.split("/")).stat().st_mtime_ns for rel in kept_files
        }

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = manifest["files"]

        for rel in kept_files:
            self.assertIn(rel, files, f"{rel} should be included in manifest")
        for rel in skipped_files:
            self.assertNotIn(rel, files, f"{rel} should be excluded from manifest")

        # Touch all files to fresh timestamps and verify restore updates only kept files.
        fresh_ns = int(time.time() * 1_000_000_000)
        for rel in {**kept_files, **skipped_files}:
            os.utime(repo.joinpath(*rel.split("/")), ns=(fresh_ns, fresh_ns))
        skipped_fresh_ns = {
            rel: repo.joinpath(*rel.split("/")).stat().st_mtime_ns for rel in skipped_files
        }

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)

        for rel, expected_ns in recorded_ns.items():
            self.assertEqual(repo.joinpath(*rel.split("/")).stat().st_mtime_ns, expected_ns)
        for rel, expected_fresh in skipped_fresh_ns.items():
            self.assertEqual(repo.joinpath(*rel.split("/")).stat().st_mtime_ns, expected_fresh)

        # Optional pathspecs parameter supports custom filters, empty sequence, and None (unscoped).
        custom = mod.discover_clean_tracked_files(repo, pathspecs=("docs/readme.md",))
        self.assertIsNotNone(custom)
        assert custom is not None
        self.assertEqual(custom[1], ["docs/readme.md"])

        empty = mod.discover_clean_tracked_files(repo, pathspecs=())
        self.assertIsNotNone(empty)
        assert empty is not None
        self.assertEqual(empty[1], [])
        self.assertEqual(empty[2], 0)

        unscoped = mod.discover_clean_tracked_files(repo, pathspecs=None)
        self.assertIsNotNone(unscoped)
        assert unscoped is not None
        self.assertIn("docs/readme.md", unscoped[1])
        self.assertIn("scripts/helper.py", unscoped[1])
        self.assertIn("crates/demo/src/lib.rs", unscoped[1])

    @unittest.skipUnless(shutil.which("git"), "coverage test requires git")
    def test_cargo_input_pathspecs_cover_all_include_str_and_include_bytes_inputs(self) -> None:
        mod = _prune_target_cache
        discovered = mod.discover_clean_tracked_files(ROOT)
        self.assertIsNotNone(discovered, "discover_clean_tracked_files returned None for repository")
        assert discovered is not None
        repo_root, clean_tracked, _, _ = discovered
        repo_root_resolved = repo_root.resolve()
        covered_clean = set(clean_tracked)
        dirty_files = _git_dirty_files_z(repo_root)
        pathspec_tracked = (
            set(_git_ls_files_z(repo_root, *mod.CARGO_INPUT_PATHSPECS)) if dirty_files else covered_clean
        )

        rs_files = _git_grep_files_z(
            repo_root,
            r"include_(str|bytes)!",
            "crates/*.rs",
            "sidecars/*.rs",
        )
        self.assertTrue(
            rs_files,
            "expected tracked Rust files referencing include_str! or include_bytes! under crates/ or sidecars/",
        )

        discovered_inputs: set[str] = set()
        uncovered: list[str] = []
        for rel_rs in rs_files:
            src_path = repo_root.joinpath(*rel_rs.split("/"))
            if not src_path.is_file():
                continue
            source = src_path.read_text(encoding="utf-8")
            for literal in _extract_include_macro_paths(source):
                resolved = (src_path.parent / literal).resolve()
                try:
                    rel_input = resolved.relative_to(repo_root_resolved).as_posix()
                except ValueError:
                    uncovered.append(f"{rel_rs} -> {literal} (outside repository root)")
                    continue
                discovered_inputs.add(rel_input)
                if rel_input in covered_clean:
                    continue
                if rel_input in dirty_files and rel_input in pathspec_tracked:
                    continue
                uncovered.append(f"{rel_rs} -> {rel_input}")

        self.assertIn("scripts/check_sh/ci_modes.sh", discovered_inputs)
        self.assertIn("scripts/check_sh/local_run.sh", discovered_inputs)
        self.assertEqual(
            uncovered,
            [],
            "Compile-time include_str!/include_bytes! inputs missing from CARGO_INPUT_PATHSPECS:\n"
            + "\n".join(sorted(uncovered)),
        )

    def test_strip_test_artifacts_removes_test_exes_and_debug_info_while_preserving_reusable_units(self) -> None:
        mod = _prune_target_cache
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            debug = target / "debug"
            deps = debug / "deps"
            fp_dir = debug / ".fingerprint"
            build_dir = debug / "build"
            deps.mkdir(parents=True)
            fp_dir.mkdir(parents=True)
            build_dir.mkdir(parents=True)
            marker = root / "marker.json"
            mod.prepare(target, marker, skip_atime_rewind=True)

            active_hash = "0123456789abcdef"
            test_hash = "fedcba9876543210"
            proc_hash = "1122334455667788"
            build_hash = "8877665544332211"

            # Reusable artifacts that MUST be preserved
            rlib = deps / f"libserde-{active_hash}.rlib"
            rmeta = deps / f"libserde-{active_hash}.rmeta"
            dep_info = deps / f"libserde-{active_hash}.d"
            proc_so = deps / f"libserde_derive-{proc_hash}.so"
            proc_dylib = deps / f"libserde_derive-{proc_hash}.dylib"
            proc_dll = deps / f"serde_derive-{proc_hash}.dll"
            proc_dll_lib = deps / f"serde_derive-{proc_hash}.dll.lib"
            proc_dll_exp = deps / f"serde_derive-{proc_hash}.dll.exp"
            static_a = deps / f"libaws_lc_sys-{active_hash}.a"
            static_lib = deps / f"aws_lc_sys-{active_hash}.lib"
            fp_entry = fp_dir / f"serde-{active_hash}" / "lib-serde"
            fp_entry.parent.mkdir(parents=True)
            build_out = build_dir / "aws-lc-sys" / build_hash / "out" / "libcrypto.a"
            build_out.parent.mkdir(parents=True)

            reusable = [
                rlib, rmeta, dep_info, proc_so, proc_dylib, proc_dll,
                proc_dll_lib, proc_dll_exp, static_a, static_lib, fp_entry, build_out,
            ]
            for path in reusable:
                path.write_bytes(b"reusable-artifact")

            # Non-reusable test executables & debug artifacts that MUST be stripped
            win_test_exe = deps / f"cli_core_integration-{test_hash}.exe"
            win_test_pdb = deps / f"cli_core_integration-{test_hash}.pdb"
            unix_test_bin = deps / f"cli_core_integration-{test_hash}"
            linux_dwp = deps / f"cli_core_integration-{test_hash}.dwp"
            macos_dsym = deps / f"cli_core_integration-{test_hash}.dSYM" / "Contents" / "Info.plist"
            macos_dsym.parent.mkdir(parents=True)
            top_pdb = debug / "ord.pdb"
            top_dsym = debug / "ord.dSYM" / "Contents" / "Info.plist"
            top_dsym.parent.mkdir(parents=True)
            unhashed_pdb = deps / "extra_symbols.pdb"

            strippable = [
                win_test_exe, win_test_pdb, unix_test_bin, linux_dwp,
                macos_dsym, top_pdb, top_dsym, unhashed_pdb,
            ]
            for path in strippable:
                path.write_bytes(b"x" * 4096)

            active_units = root / "active-units.jsonl"
            active_units.write_text(
                "\n".join([active_hash, test_hash, proc_hash, build_hash]) + "\n",
                encoding="utf-8",
            )

            # Default mode (strip_test_artifacts=False) retains active test executables and .pdb
            rc_default = mod.prune(
                target, marker, max_age_days=7.0, repo=root,
                active_units_paths=[active_units], strip_test_artifacts=False,
            )
            self.assertEqual(rc_default, 0)
            self.assertTrue(win_test_exe.exists())
            self.assertTrue(win_test_pdb.exists())
            self.assertTrue(unix_test_bin.exists())
            self.assertTrue(macos_dsym.exists())

            # Dry-run with --strip-test-artifacts reports mode=cargo-units without deleting
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_dry = mod.main([
                    "--target", str(target),
                    "--repo", str(root),
                    "--marker", str(marker),
                    "--active-units", str(active_units),
                    "--strip-test-artifacts",
                    "--dry-run",
                ])
            self.assertEqual(rc_dry, 0)
            self.assertIn("mode=cargo-units", buf.getvalue())
            self.assertIn("[dry-run] would remove", buf.getvalue())
            for path in strippable:
                self.assertTrue(path.exists(), f"dry-run must not delete {path}")

            # Live run with --strip-test-artifacts strips test exes & debug artifacts while keeping reusable files
            live_buf = io.StringIO()
            with redirect_stdout(live_buf):
                rc_live = mod.main([
                    "--target", str(target),
                    "--repo", str(root),
                    "--marker", str(marker),
                    "--active-units", str(active_units),
                    "--strip-test-artifacts",
                ])
            self.assertEqual(rc_live, 0)
            self.assertIn("mode=cargo-units", live_buf.getvalue())
            for path in reusable:
                self.assertTrue(path.exists(), f"expected reusable artifact preserved: {path}")
            for path in strippable:
                self.assertFalse(path.exists(), f"expected test/debug artifact stripped: {path}")
            self.assertFalse((deps / f"cli_core_integration-{test_hash}.dSYM").exists())
            self.assertFalse((debug / "ord.dSYM").exists())

    def test_strip_test_artifacts_cli_rejects_prepare_and_restore_combinations(self) -> None:
        mod = _prune_target_cache
        for bad_argv in (
            ["--prepare", "--marker", "/tmp/m.json", "--strip-test-artifacts"],
            ["--restore-mtimes", "--strip-test-artifacts"],
            ["--check-duration", "--marker", "/tmp/m.json", "--min-duration-seconds", "10", "--strip-test-artifacts"],
        ):
            with self.subTest(argv=bad_argv):
                err = io.StringIO()
                with self.assertRaises(SystemExit) as ctx, redirect_stderr(err):
                    mod.main(bad_argv)
                self.assertEqual(ctx.exception.code, 2)
                self.assertIn("--strip-test-artifacts", err.getvalue())

    def test_targeted_empty_dir_cleanup_skips_full_tree_walk_and_prunes_ancestors(self) -> None:
        from unittest import mock

        target = self.tmp_root / "target-targeted"
        marker = self.tmp_root / "marker-targeted.json"
        now = time.time()
        old = now - (10.0 * 86400.0)
        recent = now - 60.0

        # Stale modern unit whose removal empties its package parent directory.
        stale_unit = target / "debug" / "build" / "stale_pkg" / "0123456789abcdef" / "out"
        stale_unit.mkdir(parents=True)
        stale_file = stale_unit / "libstale.rlib"
        stale_file.write_bytes(b"stale")
        os.utime(stale_file, (old, old))

        # Active modern unit whose directory and deep surviving subdirs must stay untouched.
        active_unit = target / "debug" / "build" / "active_pkg" / "fedcba9876543210" / "out" / "nested"
        active_unit.mkdir(parents=True)
        active_file = active_unit / "libactive.rlib"
        active_file.write_bytes(b"active")
        os.utime(active_file, (recent, recent))

        # Pre-existing empty direct subdirectories under target/ and target/debug/.
        empty_top = target / "empty-top"
        empty_profile = target / "debug" / "empty-profile"
        empty_top.mkdir(parents=True)
        empty_profile.mkdir(parents=True)

        marker.write_text(json.dumps({"build_start": now - 10.0, "atime_supported": False}), encoding="utf-8")

        with mock.patch("os.walk", side_effect=AssertionError("prune should not call os.walk")):
            proc = self.run_script("--target", str(target), "--marker", str(marker), "--max-age-days", "7")

        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((target / "debug" / "build" / "stale_pkg").exists())
        self.assertFalse(empty_top.exists())
        self.assertFalse(empty_profile.exists())
        self.assertTrue(active_file.exists())

    def test_prune_emits_should_save_github_output_and_handles_dry_run(self) -> None:
        def _parse_kv(path: Path) -> dict[str, str]:
            return dict(
                line.split("=", 1)
                for line in path.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )

        target = self.tmp_root / "target-save-guard"
        marker = self.tmp_root / "marker-save-guard.json"
        now = time.time()
        build_start = now - 60.0
        before_build = now - 300.0
        after_build = now - 10.0

        fp_dir = target / "debug" / ".fingerprint" / "demo-1111222233334444"
        fp_dir.mkdir(parents=True)
        fp_file = fp_dir / "lib-demo"
        fp_file.write_bytes(b"fp")
        os.utime(fp_file, (before_build, before_build))

        stale_doc = target / "doc"
        stale_doc.mkdir(parents=True)
        (stale_doc / "index.html").write_text("<html/>", encoding="utf-8")

        marker.write_text(json.dumps({"build_start": build_start, "atime_supported": False}), encoding="utf-8")

        # 1. Without --require-rebuilt-to-save, --github-output always emits should_save=true.
        out_default = self.tmp_root / "out-default.txt"
        proc_default = self.run_script(
            "--target", str(target), "--marker", str(marker), "--github-output", str(out_default), "--dry-run",
        )
        self.assertEqual(proc_default.returncode, 0, proc_default.stdout + proc_default.stderr)
        self.assertEqual(_parse_kv(out_default), {"should_save": "true"})
        self.assertTrue(stale_doc.exists(), "--dry-run must not delete files")

        # 2. With --require-rebuilt-to-save and all artifacts older than build_start -> should_save=false.
        out_unchanged = self.tmp_root / "out-unchanged.txt"
        proc_unchanged = self.run_script(
            "--target", str(target), "--marker", str(marker),
            "--github-output", str(out_unchanged), "--require-rebuilt-to-save", "--dry-run",
        )
        self.assertEqual(proc_unchanged.returncode, 0, proc_unchanged.stdout + proc_unchanged.stderr)
        self.assertEqual(_parse_kv(out_unchanged), {"should_save": "false"})
        self.assertTrue(stale_doc.exists(), "--dry-run must not delete files")
        self.assertFalse((target / ".ci-source-mtimes.json").exists(), "--dry-run must not write manifest")

        # 3. Missing or unreadable marker fails open to should_save=true.
        out_missing_marker = self.tmp_root / "out-missing-marker.txt"
        proc_missing_marker = self.run_script(
            "--target", str(target), "--marker", str(self.tmp_root / "no-such-marker.json"),
            "--github-output", str(out_missing_marker), "--require-rebuilt-to-save", "--dry-run",
        )
        self.assertEqual(proc_missing_marker.returncode, 0, proc_missing_marker.stdout + proc_missing_marker.stderr)
        self.assertEqual(_parse_kv(out_missing_marker), {"should_save": "true"})

        # 4. Missing target dir with valid marker emits should_save=false under --require-rebuilt-to-save.
        out_missing_target = self.tmp_root / "out-missing-target.txt"
        proc_missing_target = self.run_script(
            "--target", str(self.tmp_root / "missing-target"), "--marker", str(marker),
            "--github-output", str(out_missing_target), "--require-rebuilt-to-save",
        )
        self.assertEqual(proc_missing_target.returncode, 0, proc_missing_target.stdout + proc_missing_target.stderr)
        self.assertEqual(_parse_kv(out_missing_target), {"should_save": "false"})

        # 5. Touching a surviving artifact to >= build_start flips should_save to true.
        deps_dir = target / "debug" / "deps"
        deps_dir.mkdir(parents=True)
        rebuilt_dep = deps_dir / "libdemo-1111222233334444.rlib"
        rebuilt_dep.write_bytes(b"rebuilt")
        os.utime(rebuilt_dep, (after_build, after_build))

        out_rebuilt = self.tmp_root / "out-rebuilt.txt"
        proc_rebuilt = self.run_script(
            "--target", str(target), "--marker", str(marker),
            "--github-output", str(out_rebuilt), "--require-rebuilt-to-save",
        )
        self.assertEqual(proc_rebuilt.returncode, 0, proc_rebuilt.stdout + proc_rebuilt.stderr)
        self.assertEqual(_parse_kv(out_rebuilt), {"should_save": "true"})
        self.assertFalse(stale_doc.exists())

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_input_pathspec_cli_scopes_sidecar_manifest_and_restore(self) -> None:
        repo = self.tmp_root / "sidecar-scope-repo"
        (repo / "crates" / "root-crate" / "src").mkdir(parents=True)
        (repo / "sidecars" / "ord-tui" / "src").mkdir(parents=True)
        (repo / ".cargo").mkdir(parents=True)
        (repo / ".gitignore").write_text("/sidecars/ord-tui/target/\n", encoding="utf-8")

        files = {
            "rust-toolchain.toml": '[toolchain]\nchannel = "1.100.1"\n',
            ".cargo/config.toml": "[build]\n",
            "crates/root-crate/src/lib.rs": "pub fn root() -> u32 { 1 }\n",
            "sidecars/ord-tui/Cargo.toml": '[package]\nname = "ord-tui"\nversion = "0.1.0"\n',
            "sidecars/ord-tui/src/main.rs": "fn main() {}\n",
        }
        for rel, content in files.items():
            repo.joinpath(*rel.split("/")).write_text(content, encoding="utf-8")

        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial sidecar repo")

        old_ns = 1_700_000_000_111_222_300
        for rel in files:
            os.utime(repo.joinpath(*rel.split("/")), ns=(old_ns, old_ns))
        recorded_ns = {rel: repo.joinpath(*rel.split("/")).stat().st_mtime_ns for rel in files}

        target = repo / "sidecars" / "ord-tui" / "target"
        target.mkdir(parents=True)
        pathspec_args = [
            "--input-pathspec", "rust-toolchain.toml",
            "--input-pathspec", ".cargo",
            "--input-pathspec", "sidecars/ord-tui",
        ]
        prune_proc = self.run_script("--target", str(target), "--repo", str(repo), *pathspec_args, cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest = json.loads((target / ".ci-source-mtimes.json").read_text(encoding="utf-8"))
        self.assertEqual(
            sorted(manifest["files"].keys()),
            [".cargo/config.toml", "rust-toolchain.toml", "sidecars/ord-tui/Cargo.toml", "sidecars/ord-tui/src/main.rs"],
        )
        self.assertNotIn("crates/root-crate/src/lib.rs", manifest["files"])

        fresh_ns = int(time.time() * 1_000_000_000)
        for rel in files:
            os.utime(repo.joinpath(*rel.split("/")), ns=(fresh_ns, fresh_ns))
        root_fresh_ns = repo.joinpath("crates", "root-crate", "src", "lib.rs").stat().st_mtime_ns

        restore_proc = self.run_script(
            "--restore-mtimes", "--target", str(target), "--repo", str(repo), *pathspec_args, cwd=repo,
        )
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)
        for rel in (".cargo/config.toml", "rust-toolchain.toml", "sidecars/ord-tui/Cargo.toml", "sidecars/ord-tui/src/main.rs"):
            self.assertEqual(repo.joinpath(*rel.split("/")).stat().st_mtime_ns, recorded_ns[rel])
        self.assertEqual(repo.joinpath("crates", "root-crate", "src", "lib.rs").stat().st_mtime_ns, root_fresh_ns)
