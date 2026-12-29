"""Clippy config mtime-restoration and cache-invalidation tests for scripts/prune-target-cache.py."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import unittest
from pathlib import Path

_HAS_CARGO_CLIPPY: bool | None = None


def _has_cargo_clippy() -> bool:
    global _HAS_CARGO_CLIPPY
    if _HAS_CARGO_CLIPPY is None:
        if not (shutil.which("cargo") and shutil.which("git")):
            _HAS_CARGO_CLIPPY = False
        else:
            proc = subprocess.run(
                ["cargo", "clippy", "--version"],
                capture_output=True,
                check=False,
            )
            _HAS_CARGO_CLIPPY = proc.returncode == 0
    return _HAS_CARGO_CLIPPY


def _init_git_template(root: Path) -> Path:
    git_template = root / "git-template"
    git_template.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=git_template, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=git_template, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=git_template, check=True)
    return git_template


def _copy_git_template(git_template: Path, repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    shutil.copytree(git_template / ".git", repo / ".git")


def _git_commit_all(repo: Path, message: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=repo, check=True)


def _restore_snapshot(snapshot: Path, target_ws: Path) -> Path:
    if target_ws.exists():
        shutil.rmtree(target_ws)
    shutil.copytree(snapshot, target_ws, copy_function=shutil.copy2)
    return target_ws


def _touch_all_tracked(ws: Path, ts_ns: int) -> None:
    ls = subprocess.run(["git", "ls-files", "-z"], cwd=ws, check=True, capture_output=True)
    for raw in ls.stdout.split(b"\x00"):
        if not raw:
            continue
        p = ws.joinpath(*raw.decode("utf-8").split("/"))
        if p.is_file() and not p.is_symlink():
            os.utime(p, ns=(ts_ns, ts_ns))


def _build_single_crate_template(root: Path) -> tuple[Path, Path]:
    ws = root / "single-crate-ws"
    snapshot = root / "single-crate-snapshot"
    (ws / "src").mkdir(parents=True)
    (ws / "examples").mkdir(parents=True)
    (ws / "Cargo.toml").write_text(
        '[package]\nname = "sample-app"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[[bin]]\nname = "sample-bin"\npath = "src/main.rs"\n',
        encoding="utf-8",
    )
    (ws / "build.rs").write_text(
        'fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n',
        encoding="utf-8",
    )
    (ws / "src" / "lib.rs").write_text("pub fn v() -> u32 { 42 }\n", encoding="utf-8")
    (ws / "src" / "main.rs").write_text(
        'fn main() { println!("{}", sample_app::v()); }\n', encoding="utf-8"
    )
    (ws / "examples" / "sample-ex.rs").write_text(
        'fn main() { println!("{}", sample_app::v()); }\n', encoding="utf-8"
    )
    old_src = time.time() - 86400.0
    for p in (
        ws / "Cargo.toml",
        ws / "build.rs",
        ws / "src" / "lib.rs",
        ws / "src" / "main.rs",
        ws / "examples" / "sample-ex.rs",
    ):
        os.utime(p, (old_src, old_src))
    env = dict(os.environ, CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "check"], cwd=ws, env=env, check=True, capture_output=True)
    subprocess.run(["cargo", "test", "--no-run"], cwd=ws, env=env, check=True, capture_output=True)
    subprocess.run(
        ["cargo", "build", "--bins", "--examples"],
        cwd=ws,
        env=env,
        check=True,
        capture_output=True,
    )
    shutil.copytree(ws, snapshot, copy_function=shutil.copy2)
    return ws, snapshot


def _build_workspace_template(root: Path, git_template: Path) -> tuple[Path, Path, str, str]:
    ws = root / "cargo-workspace-ws"
    snapshot = root / "cargo-workspace-snapshot"
    (ws / "crates" / "crate_a" / "src").mkdir(parents=True)
    (ws / "crates" / "crate_b" / "src").mkdir(parents=True)
    (ws / "crates" / "crate_c" / "src").mkdir(parents=True)
    (ws / ".gitignore").write_text("/target/\n", encoding="utf-8")
    (ws / "Cargo.toml").write_text(
        '[workspace]\nresolver = "2"\nmembers = ["crates/crate_a", "crates/crate_b", "crates/crate_c"]\n',
        encoding="utf-8",
    )
    (ws / "clippy.toml").write_text(
        'disallowed-methods = [\n    { path = "std::fs::rename", reason = "test v1" },\n]\n',
        encoding="utf-8",
    )
    (ws / "crates" / "crate_a" / "Cargo.toml").write_text(
        '[package]\nname = "crate_a"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (ws / "crates" / "crate_a" / "src" / "lib.rs").write_text("pub fn a() -> u32 { 1 }\n", encoding="utf-8")
    (ws / "crates" / "crate_b" / "Cargo.toml").write_text(
        '[package]\nname = "crate_b"\nversion = "0.1.0"\nedition = "2021"\n\n'
        '[dependencies]\ncrate_a = { path = "../crate_a" }\n',
        encoding="utf-8",
    )
    (ws / "crates" / "crate_b" / "src" / "lib.rs").write_text(
        "pub fn b() -> u32 { crate_a::a() + 1 }\n",
        encoding="utf-8",
    )
    (ws / "crates" / "crate_c" / "Cargo.toml").write_text(
        '[package]\nname = "crate_c"\nversion = "0.1.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (ws / "crates" / "crate_c" / "src" / "lib.rs").write_text("pub fn c() -> u32 { 42 }\n", encoding="utf-8")
    _copy_git_template(git_template, ws)
    _git_commit_all(ws, "initial workspace")

    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(ws / "target"))
    cold_check = subprocess.run(
        ["cargo", "check", "--workspace"],
        cwd=ws,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    cold_clippy_stderr = ""
    if _has_cargo_clippy():
        cold_clippy = subprocess.run(
            ["cargo", "clippy", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        cold_clippy_stderr = cold_clippy.stderr
    shutil.copytree(ws, snapshot, copy_function=shutil.copy2)
    return ws, snapshot, cold_check.stderr, cold_clippy_stderr


class PruneTargetCacheClippyMixin:
    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_clippy_toml_mtime_restored_when_unchanged_and_preserved_when_modified(self) -> None:
        repo = self.tmp_root / "clippy-mtime-repo"
        (repo / "crates" / "demo" / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/demo"]\n', encoding="utf-8")
        (repo / "crates" / "demo" / "Cargo.toml").write_text(
            '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (repo / "crates" / "demo" / "src" / "lib.rs").write_text("pub fn f() -> u32 { 1 }\n", encoding="utf-8")
        # Only `clippy.toml` exists; absent `.clippy.toml` must be ignored cleanly.
        clippy_toml = repo / "clippy.toml"
        clippy_toml.write_text(
            'disallowed-methods = [\n    { path = "std::fs::rename", reason = "use atomic helper" },\n]\n',
            encoding="utf-8",
        )

        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        old_ns = 1_700_000_000_123_456_000
        os.utime(clippy_toml, ns=(old_ns, old_ns))
        recorded_clippy_ns = clippy_toml.stat().st_mtime_ns

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertIn("clippy.toml", manifest["files"])
        self.assertNotIn(".clippy.toml", manifest["files"])

        # 1. Unchanged `clippy.toml` with a fresh checkout mtime is restored.
        fresh_ns = int((time.time() + 10.0) * 1_000_000_000)
        os.utime(clippy_toml, ns=(fresh_ns, fresh_ns))
        restore_same = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_same.returncode, 0, restore_same.stdout + restore_same.stderr)
        self.assertEqual(clippy_toml.stat().st_mtime_ns, recorded_clippy_ns)

        # 2. Uncommitted edit to `clippy.toml` keeps its fresh mtime (skipped as dirty).
        clippy_toml.write_text(
            'disallowed-methods = [\n    { path = "std::fs::rename", reason = "dirty edit" },\n]\n',
            encoding="utf-8",
        )
        dirty_ns = int((time.time() + 20.0) * 1_000_000_000)
        os.utime(clippy_toml, ns=(dirty_ns, dirty_ns))
        expected_dirty_ns = clippy_toml.stat().st_mtime_ns
        restore_dirty = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_dirty.returncode, 0, restore_dirty.stdout + restore_dirty.stderr)
        self.assertEqual(clippy_toml.stat().st_mtime_ns, expected_dirty_ns)

        # 3. Committed edit to `clippy.toml` keeps its fresh mtime (SHA-256 mismatch).
        self.git_commit_all(repo, "edit clippy.toml")
        edited_ns = int((time.time() + 30.0) * 1_000_000_000)
        os.utime(clippy_toml, ns=(edited_ns, edited_ns))
        expected_edited_ns = clippy_toml.stat().st_mtime_ns
        restore_mismatch = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_mismatch.returncode, 0, restore_mismatch.stdout + restore_mismatch.stderr)
        self.assertEqual(clippy_toml.stat().st_mtime_ns, expected_edited_ns)
        self.assertIn("1 hash-mismatch", restore_mismatch.stdout)

        # 4. Fallback manifest lacking `clippy.toml` fails open with exit code 0 and counts uncached.
        legacy_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        del legacy_manifest["files"]["clippy.toml"]
        manifest_path.write_text(json.dumps(legacy_manifest), encoding="utf-8")
        restore_legacy = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_legacy.returncode, 0, restore_legacy.stdout + restore_legacy.stderr)
        self.assertEqual(clippy_toml.stat().st_mtime_ns, expected_edited_ns)
        self.assertIn("1 uncached", restore_legacy.stdout)

    @unittest.skipUnless(
        _has_cargo_clippy(),
        "cargo clippy cache-invalidation test requires cargo, git, and cargo clippy",
    )
    def test_cargo_clippy_reuses_cache_when_clippy_toml_unchanged_and_rechecks_on_edit(self) -> None:
        ws = self.restore_workspace_template()
        clippy_toml = ws / "clippy.toml"
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(ws / "target"))

        self.assertIn("Checking crate_a", self._workspace_cold_clippy_stderr)
        self.assertIn("Checking crate_b", self._workspace_cold_clippy_stderr)
        self.assertIn("Checking crate_c", self._workspace_cold_clippy_stderr)

        target = ws / "target"
        prune_proc = self.run_script("--target", str(target), cwd=ws)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        # Scenario 1: Unchanged workspace after fresh checkout touch reuses all Clippy units.
        _touch_all_tracked(ws, int((time.time() + 10.0) * 1_000_000_000))
        restore1 = self.run_script("--restore-mtimes", "--target", str(target), cwd=ws)
        self.assertEqual(restore1.returncode, 0, restore1.stdout + restore1.stderr)

        warm = subprocess.run(
            ["cargo", "clippy", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking crate_a", warm.stderr)
        self.assertNotIn("Checking crate_b", warm.stderr)
        self.assertNotIn("Checking crate_c", warm.stderr)

        # Scenario 2: Editing `clippy.toml` skips mtime restoration and re-checks all workspace crates.
        clippy_toml.write_text(
            'disallowed-methods = [\n    { path = "std::fs::rename", reason = "test v2" },\n]\n',
            encoding="utf-8",
        )
        self.git_commit_all(ws, "update clippy.toml")
        _touch_all_tracked(ws, int((time.time() + 20.0) * 1_000_000_000))
        restore2 = self.run_script("--restore-mtimes", "--target", str(target), cwd=ws)
        self.assertEqual(restore2.returncode, 0, restore2.stdout + restore2.stderr)

        recheck = subprocess.run(
            ["cargo", "clippy", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("Checking crate_a", recheck.stderr)
        self.assertIn("Checking crate_b", recheck.stderr)
        self.assertIn("Checking crate_c", recheck.stderr)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_restore_mtimes_uses_blob_oid_and_size_without_hashing_and_falls_back_for_legacy(self) -> None:
        import hashlib
        from unittest import mock

        from scripts import prune_target_cache as mod

        repo = self.tmp_root / "fast-mtimes-repo"
        (repo / "crates" / "alpha" / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        tracked = repo / "crates" / "alpha" / "src" / "lib.rs"
        tracked.write_text("pub fn fast() -> u32 { 7 }\n", encoding="utf-8")
        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        old_ns = 1_700_000_000_111_222_300
        os.utime(tracked, ns=(old_ns, old_ns))
        recorded_ns = tracked.stat().st_mtime_ns
        expected_size = tracked.stat().st_size

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entry = manifest["files"]["crates/alpha/src/lib.rs"]
        self.assertIn("blob_oid", entry)
        self.assertEqual(len(entry["blob_oid"]), 40)
        self.assertEqual(entry["size"], expected_size)
        self.assertEqual(entry["sha256"], hashlib.sha256(tracked.read_bytes()).hexdigest())

        # 1. Fast path restores mtime by (blob_oid, st_size) without calling sha256_file.
        fresh_ns = int((time.time() + 5.0) * 1_000_000_000)
        os.utime(tracked, ns=(fresh_ns, fresh_ns))
        with mock.patch.object(mod, "sha256_file", side_effect=AssertionError("fast restore must not hash")):
            restore_fast = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_fast.returncode, 0, restore_fast.stdout + restore_fast.stderr)
        self.assertEqual(tracked.stat().st_mtime_ns, recorded_ns)

        # 2. Size mismatch in manifest causes mismatch without restoring mtime.
        os.utime(tracked, ns=(fresh_ns, fresh_ns))
        fresh_actual_ns = tracked.stat().st_mtime_ns
        bad_size_manifest = json.loads(json.dumps(manifest))
        bad_size_manifest["files"]["crates/alpha/src/lib.rs"]["size"] = expected_size + 1
        manifest_path.write_text(json.dumps(bad_size_manifest) + "\n", encoding="utf-8")
        with mock.patch.object(mod, "sha256_file", side_effect=AssertionError("size mismatch must not hash")):
            restore_bad_size = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_bad_size.returncode, 0, restore_bad_size.stdout + restore_bad_size.stderr)
        self.assertIn("hash-mismatch", restore_bad_size.stdout)
        self.assertEqual(tracked.stat().st_mtime_ns, fresh_actual_ns)

        # 3. Legacy manifest lacking blob_oid/size falls back to sha256_file.
        legacy_manifest = {
            "version": 1,
            "files": {
                "crates/alpha/src/lib.rs": {
                    "sha256": entry["sha256"],
                    "mtime_ns": recorded_ns,
                }
            },
        }
        manifest_path.write_text(json.dumps(legacy_manifest) + "\n", encoding="utf-8")
        with mock.patch.object(mod, "sha256_file", wraps=mod.sha256_file) as mock_sha:
            restore_legacy = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_legacy.returncode, 0, restore_legacy.stdout + restore_legacy.stderr)
        mock_sha.assert_called_once()
        self.assertEqual(tracked.stat().st_mtime_ns, recorded_ns)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_combined_restore_mtimes_and_prepare_executes_both_in_one_invocation(self) -> None:
        repo = self.tmp_root / "combined-repo"
        (repo / "crates" / "beta" / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        tracked = repo / "crates" / "beta" / "src" / "lib.rs"
        tracked.write_text("pub fn combined() -> u32 { 1 }\n", encoding="utf-8")
        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        old_ns = 1_700_000_000_333_444_500
        os.utime(tracked, ns=(old_ns, old_ns))
        recorded_ns = tracked.stat().st_mtime_ns

        target = repo / "target"
        target.mkdir(parents=True)
        self.assertEqual(self.run_script("--target", str(target), cwd=repo).returncode, 0)

        fresh_ns = int((time.time() + 5.0) * 1_000_000_000)
        os.utime(tracked, ns=(fresh_ns, fresh_ns))
        marker = self.tmp_root / "combined-marker.json"

        proc = self.run_script(
            "--restore-mtimes",
            "--prepare",
            "--skip-atime-rewind",
            "--target",
            str(target),
            "--marker",
            str(marker),
            cwd=repo,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("restored mtimes for", proc.stdout)
        self.assertIn("prepared marker at", proc.stdout)
        self.assertEqual(tracked.stat().st_mtime_ns, recorded_ns)
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        self.assertFalse(marker_data["atime_supported"])
        self.assertIsInstance(marker_data["build_start"], float)
