"""Clippy config mtime-restoration and cache-invalidation tests for scripts/prune-target-cache.py."""

from __future__ import annotations

import atexit
from dataclasses import dataclass
import json
import multiprocessing.util
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

_HAS_CARGO_CLIPPY: bool | None = None


@dataclass
class _WorkerTemplateCache:
    root: Path
    git_template: Path | None = None
    single_crate_template: tuple[Path, Path] | None = None
    workspace_template: tuple[Path, Path, str, str] | None = None


_TEMPLATE_CACHE: _WorkerTemplateCache | None = None
_TEMPLATE_CACHE_PID: int | None = None
_CLEANUP_REGISTERED_PID: int | None = None


def cleanup_template_cache() -> None:
    global _TEMPLATE_CACHE, _TEMPLATE_CACHE_PID
    cache = _TEMPLATE_CACHE
    if cache is None or _TEMPLATE_CACHE_PID != os.getpid():
        return
    _TEMPLATE_CACHE = None
    _TEMPLATE_CACHE_PID = None
    try:
        shutil.rmtree(cache.root)
    except FileNotFoundError:
        pass
    except OSError:
        shutil.rmtree(cache.root, ignore_errors=True)


def _get_worker_template_cache() -> _WorkerTemplateCache:
    global _TEMPLATE_CACHE, _TEMPLATE_CACHE_PID, _CLEANUP_REGISTERED_PID
    pid = os.getpid()
    if (
        _TEMPLATE_CACHE is not None
        and _TEMPLATE_CACHE_PID == pid
        and _TEMPLATE_CACHE.root.is_dir()
    ):
        return _TEMPLATE_CACHE

    cache_root = Path(tempfile.mkdtemp(prefix="ord-prune-cache-templates-"))
    _TEMPLATE_CACHE = _WorkerTemplateCache(root=cache_root)
    _TEMPLATE_CACHE_PID = pid
    if _CLEANUP_REGISTERED_PID != pid:
        atexit.register(cleanup_template_cache)
        multiprocessing.util.Finalize(None, cleanup_template_cache, exitpriority=10)
        _CLEANUP_REGISTERED_PID = pid
    return _TEMPLATE_CACHE


def get_git_template() -> Path:
    cache = _get_worker_template_cache()
    if cache.git_template is not None and (cache.git_template / ".git").is_dir():
        return cache.git_template
    git_dir = cache.root / "git-template"
    if git_dir.exists():
        shutil.rmtree(git_dir)
    cache.git_template = _init_git_template(cache.root)
    return cache.git_template


def get_single_crate_template() -> tuple[Path, Path]:
    cache = _get_worker_template_cache()
    if (
        cache.single_crate_template is not None
        and cache.single_crate_template[1].is_dir()
    ):
        return cache.single_crate_template
    for name in ("single-crate-ws", "single-crate-snapshot"):
        path = cache.root / name
        if path.exists():
            shutil.rmtree(path)
    cache.single_crate_template = _build_single_crate_template(cache.root)
    return cache.single_crate_template


def get_workspace_template() -> tuple[Path, Path, str, str]:
    cache = _get_worker_template_cache()
    if (
        cache.workspace_template is not None
        and cache.workspace_template[1].is_dir()
    ):
        return cache.workspace_template
    git_template = get_git_template()
    for name in ("cargo-workspace-ws", "cargo-workspace-snapshot"):
        path = cache.root / name
        if path.exists():
            shutil.rmtree(path)
    cache.workspace_template = _build_workspace_template(cache.root, git_template)
    return cache.workspace_template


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
        with mock.patch.object(mod, "sha256_file", side_effect=AssertionError("manifest write must not hash when blob_oid exists")):
            prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        entry = manifest["files"]["crates/alpha/src/lib.rs"]
        self.assertNotIn("sha256", entry)
        self.assertIn("blob_oid", entry)
        self.assertEqual(len(entry["blob_oid"]), 40)
        self.assertEqual(entry["size"], expected_size)
        self.assertEqual(entry["mtime_ns"], recorded_ns)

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
        expected_sha256 = hashlib.sha256(tracked.read_bytes()).hexdigest()
        legacy_manifest = {
            "version": 1,
            "files": {
                "crates/alpha/src/lib.rs": {
                    "sha256": expected_sha256,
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
    def test_restore_mtimes_skips_entries_missing_blob_identity_and_sha256(self) -> None:
        from unittest import mock

        from scripts import prune_target_cache as mod

        repo = self.tmp_root / "missing-identity-repo"
        (repo / "crates" / "alpha" / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        tracked = repo / "crates" / "alpha" / "src" / "lib.rs"
        tracked.write_text("pub fn skip_me() -> u32 { 3 }\n", encoding="utf-8")
        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        target = repo / "target"
        target.mkdir(parents=True)
        manifest_path = target / ".ci-source-mtimes.json"

        recorded_ns = 1_700_000_000_111_222_300
        fresh_ns = int((time.time() + 5.0) * 1_000_000_000)
        os.utime(tracked, ns=(fresh_ns, fresh_ns))
        fresh_actual_ns = tracked.stat().st_mtime_ns
        expected_size = tracked.stat().st_size

        incomplete_entries = [
            {"mtime_ns": recorded_ns},
            {"blob_oid": "a" * 40, "mtime_ns": recorded_ns},
            {"size": expected_size, "mtime_ns": recorded_ns},
            {"blob_oid": "", "size": expected_size, "sha256": "", "mtime_ns": recorded_ns},
        ]
        for entry in incomplete_entries:
            manifest_path.write_text(
                json.dumps({"version": 1, "files": {"crates/alpha/src/lib.rs": entry}}) + "\n",
                encoding="utf-8",
            )
            with mock.patch.object(mod, "sha256_file", side_effect=AssertionError("incomplete entry must not hash")):
                proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("skipped", proc.stdout)
            self.assertEqual(tracked.stat().st_mtime_ns, fresh_actual_ns)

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

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_restore_mtimes_refresh_threshold_and_github_output(self) -> None:
        repo = self.tmp_root / "drift-repo"
        src_dir = repo / "crates" / "drift" / "src"
        src_dir.mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        f1 = src_dir / "a.rs"
        f2 = src_dir / "b.rs"
        f3 = src_dir / "c.rs"
        f1.write_text("pub const A: u32 = 1;\n", encoding="utf-8")
        f2.write_text("pub const B: u32 = 2;\n", encoding="utf-8")
        f3.write_text("pub const C: u32 = 3;\n", encoding="utf-8")
        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        target = repo / "target"
        target.mkdir(parents=True)
        self.assertEqual(self.run_script("--target", str(target), cwd=repo).returncode, 0)

        # Modify 2 tracked files (mismatched=2) and add 1 new tracked file (uncached=1) -> drifted=3.
        f1.write_text("pub const A: u32 = 10;\n", encoding="utf-8")
        f2.write_text("pub const B: u32 = 20;\n", encoding="utf-8")
        (src_dir / "d.rs").write_text("pub const D: u32 = 4;\n", encoding="utf-8")
        self.git_commit_all(repo, "drift three files")

        def _parse_kv(path: Path) -> dict[str, str]:
            return dict(
                line.split("=", 1)
                for line in path.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )

        # Below threshold (drifted=3 < 4) -> needs_refresh=false.
        out_below = self.tmp_root / "out-below.txt"
        proc_below = self.run_script(
            "--restore-mtimes",
            "--target",
            str(target),
            "--refresh-threshold",
            "4",
            "--github-output",
            str(out_below),
            cwd=repo,
        )
        self.assertEqual(proc_below.returncode, 0, proc_below.stdout + proc_below.stderr)
        self.assertEqual(
            _parse_kv(out_below),
            {"mismatched": "2", "uncached": "1", "drifted": "3", "needs_refresh": "false"},
        )

        # Equal to threshold (drifted=3 >= 3) -> needs_refresh=true.
        out_eq = self.tmp_root / "out-eq.txt"
        proc_eq = self.run_script(
            "--restore-mtimes",
            "--target",
            str(target),
            "--refresh-threshold",
            "3",
            "--github-output",
            str(out_eq),
            cwd=repo,
        )
        self.assertEqual(proc_eq.returncode, 0, proc_eq.stdout + proc_eq.stderr)
        self.assertEqual(
            _parse_kv(out_eq),
            {"mismatched": "2", "uncached": "1", "drifted": "3", "needs_refresh": "true"},
        )

        # Above threshold (drifted=3 >= 2) using GITHUB_OUTPUT env var fallback.
        out_env = self.tmp_root / "out-env.txt"
        env = dict(os.environ, GITHUB_OUTPUT=str(out_env))
        proc_env = self.run_script(
            "--restore-mtimes",
            "--target",
            str(target),
            "--refresh-threshold",
            "2",
            cwd=repo,
            env=env,
        )
        self.assertEqual(proc_env.returncode, 0, proc_env.stdout + proc_env.stderr)
        self.assertEqual(
            _parse_kv(out_env),
            {"mismatched": "2", "uncached": "1", "drifted": "3", "needs_refresh": "true"},
        )

        # Missing manifest emits needs_refresh=false even when threshold is 0.
        manifest_path = target / ".ci-source-mtimes.json"
        manifest_path.unlink()
        out_missing = self.tmp_root / "out-missing.txt"
        proc_missing = self.run_script(
            "--restore-mtimes",
            "--target",
            str(target),
            "--refresh-threshold",
            "0",
            "--github-output",
            str(out_missing),
            cwd=repo,
        )
        self.assertEqual(proc_missing.returncode, 0, proc_missing.stdout + proc_missing.stderr)
        self.assertEqual(
            _parse_kv(out_missing),
            {"mismatched": "0", "uncached": "0", "drifted": "0", "needs_refresh": "false"},
        )

        # Unreadable/malformed manifest emits needs_refresh=false.
        manifest_path.write_text("{not-json", encoding="utf-8")
        out_bad = self.tmp_root / "out-bad.txt"
        proc_bad = self.run_script(
            "--restore-mtimes",
            "--target",
            str(target),
            "--refresh-threshold",
            "1",
            "--github-output",
            str(out_bad),
            cwd=repo,
        )
        self.assertEqual(proc_bad.returncode, 0, proc_bad.stdout + proc_bad.stderr)
        self.assertEqual(
            _parse_kv(out_bad),
            {"mismatched": "0", "uncached": "0", "drifted": "0", "needs_refresh": "false"},
        )

    def test_refresh_threshold_cli_validation(self) -> None:
        bad_no_restore = self.run_script("--refresh-threshold", "40")
        self.assertEqual(bad_no_restore.returncode, 2)
        self.assertIn("--refresh-threshold requires --restore-mtimes", bad_no_restore.stderr)

        bad_neg = self.run_script("--restore-mtimes", "--refresh-threshold", "-1")
        self.assertEqual(bad_neg.returncode, 2)
        self.assertIn("--refresh-threshold must be >= 0", bad_neg.stderr)

        bad_out = self.run_script("--prepare", "--marker", str(self.tmp_root / "m.json"), "--github-output", str(self.tmp_root / "o.txt"))
        self.assertEqual(bad_out.returncode, 2)
        self.assertIn("--github-output cannot be used with --prepare alone", bad_out.stderr)

        bad_rebuilt = self.run_script("--restore-mtimes", "--require-rebuilt-to-save")
        self.assertEqual(bad_rebuilt.returncode, 2)
        self.assertIn("--require-rebuilt-to-save cannot be combined", bad_rebuilt.stderr)

    def test_check_duration_refresh_and_fail_open_handling(self) -> None:
        from scripts import prune_target_cache as mod

        def _parse_kv(path: Path) -> dict[str, str]:
            return dict(
                line.split("=", 1)
                for line in path.read_text(encoding="utf-8").splitlines()
                if "=" in line
            )

        marker = self.tmp_root / "duration-marker.json"
        now = 1_700_000_100.0
        marker.write_text(json.dumps({"build_start": now - 30.0, "atime_supported": False}), encoding="utf-8")

        # Below threshold (30s < 45s) -> duration_refresh=false.
        out_below = self.tmp_root / "dur-below.txt"
        rc_below = mod.check_duration_refresh(marker, 45.0, github_output=out_below, now=now)
        self.assertEqual(rc_below, 0)
        self.assertEqual(_parse_kv(out_below), {"elapsed_seconds": "30.00", "duration_refresh": "false"})

        # Equal to threshold (30s >= 30s) -> duration_refresh=true.
        out_eq = self.tmp_root / "dur-eq.txt"
        rc_eq = mod.check_duration_refresh(marker, 30.0, github_output=out_eq, now=now)
        self.assertEqual(rc_eq, 0)
        self.assertEqual(_parse_kv(out_eq), {"elapsed_seconds": "30.00", "duration_refresh": "true"})

        # Above threshold via CLI + GITHUB_OUTPUT env var fallback.
        marker_old = self.tmp_root / "duration-marker-old.json"
        marker_old.write_text(
            json.dumps({"build_start": time.time() - 60.0, "atime_supported": False}),
            encoding="utf-8",
        )
        out_env = self.tmp_root / "dur-env.txt"
        env = dict(os.environ, GITHUB_OUTPUT=str(out_env))
        proc_env = self.run_script(
            "--check-duration",
            "--marker",
            str(marker_old),
            "--min-duration-seconds",
            "45",
            env=env,
        )
        self.assertEqual(proc_env.returncode, 0, proc_env.stdout + proc_env.stderr)
        parsed_env = _parse_kv(out_env)
        self.assertEqual(parsed_env["duration_refresh"], "true")
        self.assertGreaterEqual(float(parsed_env["elapsed_seconds"]), 45.0)

        # Missing marker fails open with exit 0 and duration_refresh=false (even when threshold is 0).
        out_missing = self.tmp_root / "dur-missing.txt"
        proc_missing = self.run_script(
            "--check-duration",
            "--marker",
            str(self.tmp_root / "nonexistent-marker.json"),
            "--min-duration-seconds",
            "0",
            "--github-output",
            str(out_missing),
        )
        self.assertEqual(proc_missing.returncode, 0, proc_missing.stdout + proc_missing.stderr)
        self.assertEqual(_parse_kv(out_missing), {"elapsed_seconds": "0.00", "duration_refresh": "false"})

        # Malformed JSON, boolean build_start, and future build_start (clock skew) all fail open.
        for label, content in (
            ("malformed", "{not-json"),
            ("missing-key", json.dumps({"atime_supported": False})),
            ("bool-start", json.dumps({"build_start": True})),
            ("future-start", json.dumps({"build_start": now + 15.0})),
        ):
            with self.subTest(case=label):
                bad_marker = self.tmp_root / f"bad-marker-{label}.json"
                bad_marker.write_text(content, encoding="utf-8")
                out_bad = self.tmp_root / f"dur-bad-{label}.txt"
                rc_bad = mod.check_duration_refresh(bad_marker, 0.0, github_output=out_bad, now=now)
                self.assertEqual(rc_bad, 0)
                self.assertEqual(_parse_kv(out_bad), {"elapsed_seconds": "0.00", "duration_refresh": "false"})

    def test_check_duration_cli_validation(self) -> None:
        marker = str(self.tmp_root / "m.json")
        for args, expected_err in (
            (("--check-duration", "--min-duration-seconds", "45"), "--check-duration requires --marker PATH"),
            (("--check-duration", "--marker", marker), "--check-duration requires --min-duration-seconds SECONDS"),
            (("--min-duration-seconds", "45"), "--min-duration-seconds requires --check-duration"),
            (("--check-duration", "--marker", marker, "--min-duration-seconds", "-1"), "--min-duration-seconds must be a finite number >= 0"),
            (("--check-duration", "--marker", marker, "--min-duration-seconds", "nan"), "--min-duration-seconds must be a finite number >= 0"),
            (("--check-duration", "--prepare", "--marker", marker, "--min-duration-seconds", "45"), "--check-duration cannot be combined with --prepare or --restore-mtimes"),
            (("--check-duration", "--dry-run", "--marker", marker, "--min-duration-seconds", "45"), "--dry-run cannot be combined"),
        ):
            with self.subTest(args=args):
                proc = self.run_script(*args)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(expected_err, proc.stderr)
