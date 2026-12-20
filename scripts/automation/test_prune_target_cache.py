import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "prune-target-cache.py"


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)


def _git_commit_all(repo: Path, message: str) -> None:
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", message], cwd=repo, check=True)


class PruneTargetCacheTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_script(
        self,
        *args: str,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_missing_target_dir_exits_zero(self) -> None:
        missing = self.tmp_root / "does-not-exist"
        proc = self.run_script("--target", str(missing))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("does not exist", proc.stdout)

    def test_removes_non_reusable_dirs_and_empty_dirs(self) -> None:
        target = self.tmp_root / "target"
        for name in ("doc", "tmp", "nextest", "package", "criterion", "llvm-cov-target"):
            d = target / name / "nested"
            d.mkdir(parents=True)
            (d / "artifact.bin").write_bytes(b"12345")

        inc = target / "debug" / "incremental" / "crate-abc"
        inc.mkdir(parents=True)
        (inc / "query-cache.bin").write_bytes(b"inc")

        empty_dir = target / "debug" / "empty-subdir"
        empty_dir.mkdir(parents=True)

        keep_file = target / "CACHEDIR.TAG"
        keep_file.write_text("Signature: 8a477f597d28d172789f06886806bc55\n", encoding="utf-8")

        proc = self.run_script("--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        for name in ("doc", "tmp", "nextest", "package", "criterion", "llvm-cov-target"):
            self.assertFalse((target / name).exists(), f"{name} should be removed")
        self.assertFalse((target / "debug" / "incremental").exists())
        self.assertFalse(empty_dir.exists())
        self.assertTrue(keep_file.exists())

    def test_atime_mode_prunes_untouched_modern_and_classic_units(self) -> None:
        target = self.tmp_root / "target"
        marker = self.tmp_root / "marker.json"

        now = time.time()
        old = now - 3600.0
        build_start = now - 60.0
        recent = now - 10.0

        # Modern Cargo 1.100+ layout: one touched unit, one untouched unit.
        touched_unit = target / "debug" / "build" / "dep_a" / "0123456789abcdef"
        (touched_unit / "fingerprint").mkdir(parents=True)
        (touched_unit / "out").mkdir(parents=True)
        fp_touched = touched_unit / "fingerprint" / "lib-dep_a"
        out_touched = touched_unit / "out" / "libdep_a-0123456789abcdef.rlib"
        fp_touched.write_bytes(b"fp")
        out_touched.write_bytes(b"rlib-reused")
        # Fingerprint was read during build (atime >= build_start), rlib untouched.
        os.utime(fp_touched, (recent, old))
        os.utime(out_touched, (old, old))

        stale_unit = target / "debug" / "build" / "dep_a" / "fedcba9876543210"
        (stale_unit / "fingerprint").mkdir(parents=True)
        (stale_unit / "out").mkdir(parents=True)
        fp_stale = stale_unit / "fingerprint" / "lib-dep_a"
        out_stale = stale_unit / "out" / "libdep_a-fedcba9876543210.rlib"
        fp_stale.write_bytes(b"old-fp")
        out_stale.write_bytes(b"old-rlib")
        os.utime(fp_stale, (old, old))
        os.utime(out_stale, (old, old))

        # Classic layout: one active hash, one stale hash.
        classic_fp_active = target / "release" / ".fingerprint" / "foo-1111222233334444"
        classic_fp_stale = target / "release" / ".fingerprint" / "foo-5555666677778888"
        classic_deps = target / "release" / "deps"
        classic_fp_active.mkdir(parents=True)
        classic_fp_stale.mkdir(parents=True)
        classic_deps.mkdir(parents=True)

        f_active = classic_fp_active / "lib-foo"
        f_stale = classic_fp_stale / "lib-foo"
        d_active = classic_deps / "libfoo-1111222233334444.rlib"
        d_stale = classic_deps / "libfoo-5555666677778888.rlib"
        f_active.write_bytes(b"active")
        f_stale.write_bytes(b"stale")
        d_active.write_bytes(b"active-rlib")
        d_stale.write_bytes(b"stale-rlib")
        os.utime(f_active, (recent, old))
        os.utime(d_active, (old, old))
        os.utime(f_stale, (old, old))
        os.utime(d_stale, (old, old))

        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": True}),
            encoding="utf-8",
        )

        proc = self.run_script("--target", str(target), "--marker", str(marker))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=atime", proc.stdout)

        # Warm-reused modern unit and its rlib must remain intact.
        self.assertTrue(fp_touched.exists())
        self.assertTrue(out_touched.exists())
        # Untouched modern unit must be removed.
        self.assertFalse(stale_unit.exists())

        # Warm-reused classic unit and its deps artifact must remain intact.
        self.assertTrue(f_active.exists())
        self.assertTrue(d_active.exists())
        # Stale classic unit and its deps artifact must be removed.
        self.assertFalse(classic_fp_stale.exists())
        self.assertFalse(d_stale.exists())

    def test_mtime_fallback_preserves_recent_units_and_prunes_old_ones(self) -> None:
        target = self.tmp_root / "target"
        marker = self.tmp_root / "marker.json"

        now = time.time()
        two_days_ago = now - (2 * 86400.0)
        ten_days_ago = now - (10 * 86400.0)

        recent_unit = target / "debug" / "build" / "aws_lc_sys" / "aaaaaaaaaaaaaaaa"
        old_unit = target / "debug" / "build" / "aws_lc_sys" / "bbbbbbbbbbbbbbbb"
        (recent_unit / "out").mkdir(parents=True)
        (old_unit / "out").mkdir(parents=True)

        f_recent = recent_unit / "out" / "libaws_lc_sys.a"
        f_old = old_unit / "out" / "libaws_lc_sys.a"
        f_recent.write_bytes(b"recent")
        f_old.write_bytes(b"old")
        os.utime(f_recent, (two_days_ago, two_days_ago))
        os.utime(f_old, (ten_days_ago, ten_days_ago))

        # Marker indicates atime is not supported (e.g. Windows NTFS DisableLastAccess).
        marker.write_text(
            json.dumps({"build_start": now - 10.0, "atime_supported": False}),
            encoding="utf-8",
        )

        proc = self.run_script("--target", str(target), "--marker", str(marker), "--max-age-days", "7")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("mode=mtime>7d", proc.stdout)
        self.assertTrue(f_recent.exists())
        self.assertFalse(old_unit.exists())

    @unittest.skipUnless(shutil.which("cargo"), "cargo integration test requires cargo")
    def test_prepare_and_prune_keeps_warm_cargo_cache_and_removes_stale_unit(self) -> None:
        ws = self.tmp_root / "ws"
        (ws / "src").mkdir(parents=True)
        (ws / "Cargo.toml").write_text(
            '[package]\nname = "sample"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "src" / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")

        old_src = time.time() - 86400.0
        os.utime(ws / "Cargo.toml", (old_src, old_src))
        os.utime(ws / "src" / "lib.rs", (old_src, old_src))

        env = dict(os.environ, CARGO_INCREMENTAL="0")
        subprocess.run(["cargo", "check"], cwd=ws, env=env, check=True, capture_output=True)

        target = ws / "target"
        # Inject an obsolete unit and non-reusable target/doc output.
        obsolete = target / "debug" / "build" / "sample" / "0000000000000000"
        (obsolete / "out").mkdir(parents=True)
        obsolete_file = obsolete / "out" / "stale.rlib"
        obsolete_file.write_bytes(b"stale")
        (target / "doc").mkdir(parents=True)
        (target / "doc" / "index.html").write_text("<html/>", encoding="utf-8")

        # Set target/ timestamps slightly older than now (newer than old_src).
        cached_ts = time.time() - 3600.0
        for item in target.rglob("*"):
            if item.is_file():
                os.utime(item, (cached_ts, cached_ts))

        marker = self.tmp_root / "cargo-marker.json"
        prep = self.run_script("--prepare", "--target", str(target), "--marker", str(marker))
        self.assertEqual(prep.returncode, 0, prep.stdout + prep.stderr)

        # Warm build should reuse `sample` without recompiling.
        warm1 = subprocess.run(
            ["cargo", "check"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking sample", warm1.stderr)

        prune_proc = self.run_script("--target", str(target), "--marker", str(marker))
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        self.assertFalse((target / "doc").exists())
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        if marker_data["atime_supported"]:
            self.assertFalse(obsolete.exists(), "untouched obsolete unit should be pruned")

        # Subsequent build must STILL be a warm cache hit (nothing corrupted).
        warm2 = subprocess.run(
            ["cargo", "check"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking sample", warm2.stderr)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_prune_writes_and_preserves_source_mtimes_manifest(self) -> None:
        repo = self.tmp_root / "repo"
        (repo / "crates" / "alpha" / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        tracked = repo / "crates" / "alpha" / "src" / "lib.rs"
        tracked.write_text("pub fn a() -> u32 { 1 }\n", encoding="utf-8")
        dirty_file = repo / "dirty.txt"
        dirty_file.write_text("clean\n", encoding="utf-8")

        _init_git_repo(repo)
        _git_commit_all(repo, "initial")

        # Make dirty_file dirty and add an untracked file; neither should be recorded.
        dirty_file.write_text("modified\n", encoding="utf-8")
        untracked = repo / "untracked.txt"
        untracked.write_text("untracked\n", encoding="utf-8")

        # Set a deterministic sub-second mtime on the clean tracked file.
        expected_mtime_ns = 1_700_000_000_123_456_700
        os.utime(tracked, ns=(expected_mtime_ns, expected_mtime_ns))
        actual_recorded_ns = tracked.stat().st_mtime_ns

        target = repo / "target"
        (target / "doc").mkdir(parents=True)
        (target / "doc" / "index.html").write_text("<html/>", encoding="utf-8")

        proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((target / "doc").exists())

        manifest_path = target / ".ci-source-mtimes.json"
        self.assertTrue(manifest_path.is_file(), "manifest should be created in target/")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["version"], 1)
        files = manifest["files"]
        self.assertIn("crates/alpha/src/lib.rs", files)
        self.assertNotIn("dirty.txt", files)
        self.assertNotIn("untracked.txt", files)

        entry = files["crates/alpha/src/lib.rs"]
        expected_sha = hashlib.sha256(tracked.read_bytes()).hexdigest()
        self.assertEqual(entry["sha256"], expected_sha)
        self.assertEqual(entry["mtime_ns"], actual_recorded_ns)

        # Running prune again must preserve the manifest file.
        proc2 = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(proc2.returncode, 0, proc2.stdout + proc2.stderr)
        self.assertTrue(manifest_path.is_file())

    def test_prune_preserves_existing_manifest_in_non_git_directory(self) -> None:
        target = self.tmp_root / "target"
        (target / "doc").mkdir(parents=True)
        (target / "doc" / "index.html").write_text("<html/>", encoding="utf-8")
        manifest_path = target / ".ci-source-mtimes.json"
        original_content = json.dumps({"version": 1, "files": {}}) + "\n"
        manifest_path.write_text(original_content, encoding="utf-8")

        proc = self.run_script("--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse((target / "doc").exists())
        self.assertTrue(manifest_path.is_file())
        self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_content)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_restore_mtimes_exact_match_and_skips_modified_dirty_untracked(self) -> None:
        repo = self.tmp_root / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        unchanged = repo / "src" / "unchanged.rs"
        changed = repo / "src" / "changed.rs"
        dirty = repo / "src" / "dirty.rs"
        unchanged.write_text("pub const A: u32 = 1;\n", encoding="utf-8")
        changed.write_text("pub const B: u32 = 1;\n", encoding="utf-8")
        dirty.write_text("pub const C: u32 = 1;\n", encoding="utf-8")

        _init_git_repo(repo)
        _git_commit_all(repo, "base")

        old_ns = 1_700_000_000_234_567_800
        for f in (unchanged, changed, dirty):
            os.utime(f, ns=(old_ns, old_ns))
        recorded_unchanged_ns = unchanged.stat().st_mtime_ns

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        # Simulate a PR modifying `changed.rs` (committed), local edit to `dirty.rs`,
        # an untracked file, and fresh checkout timestamps on everything.
        changed.write_text("pub const B: u32 = 2;\n", encoding="utf-8")
        _git_commit_all(repo, "pr change")

        dirty.write_text("pub const C: u32 = 99;\n", encoding="utf-8")
        untracked = repo / "src" / "untracked.rs"
        untracked.write_text("pub const U: u32 = 0;\n", encoding="utf-8")

        fresh_ns = int(time.time() * 1_000_000_000)
        for f in (unchanged, changed, dirty, untracked):
            os.utime(f, ns=(fresh_ns, fresh_ns))
        changed_fresh_ns = changed.stat().st_mtime_ns
        dirty_fresh_ns = dirty.stat().st_mtime_ns
        untracked_fresh_ns = untracked.stat().st_mtime_ns

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)
        self.assertIn("restored mtimes for", restore_proc.stdout)
        self.assertIn("hash-mismatch", restore_proc.stdout)

        # Exact mtime_ns restored for matching digest.
        self.assertEqual(unchanged.stat().st_mtime_ns, recorded_unchanged_ns)
        # Modified, dirty, and untracked files retain fresh timestamps.
        self.assertEqual(changed.stat().st_mtime_ns, changed_fresh_ns)
        self.assertEqual(dirty.stat().st_mtime_ns, dirty_fresh_ns)
        self.assertEqual(untracked.stat().st_mtime_ns, untracked_fresh_ns)

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_manifest_and_restore_skip_symlinks(self) -> None:
        repo = self.tmp_root / "repo"
        repo.mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")
        real_file = repo / "real.txt"
        real_file.write_text("hello\n", encoding="utf-8")
        link_file = repo / "link.txt"
        try:
            os.symlink("real.txt", link_file)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable on this platform")

        _init_git_repo(repo)
        _git_commit_all(repo, "with symlink")

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertIn("real.txt", manifest["files"])
        self.assertNotIn("link.txt", manifest["files"])

        # Even if a manifest is manually crafted with an entry for the symlink,
        # --restore-mtimes must skip the symlink and leave the target untouched.
        fresh_ns = int(time.time() * 1_000_000_000)
        os.utime(real_file, ns=(fresh_ns, fresh_ns))
        real_fresh_ns = real_file.stat().st_mtime_ns

        crafted = {
            "version": 1,
            "files": {
                "link.txt": {
                    "sha256": hashlib.sha256(real_file.read_bytes()).hexdigest(),
                    "mtime_ns": 1_700_000_000_000_000_000,
                }
            },
        }
        manifest_path.write_text(json.dumps(crafted) + "\n", encoding="utf-8")

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)
        self.assertEqual(real_file.stat().st_mtime_ns, real_fresh_ns)

    def test_restore_mtimes_fails_open_on_missing_malformed_or_unknown_version(self) -> None:
        target = self.tmp_root / "target"

        # 1. Missing target / missing manifest.
        proc = self.run_script("--restore-mtimes", "--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("warning", proc.stderr.lower())

        target.mkdir(parents=True)
        manifest_path = target / ".ci-source-mtimes.json"

        # 2. Malformed JSON.
        manifest_path.write_text("{not valid json", encoding="utf-8")
        proc = self.run_script("--restore-mtimes", "--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("warning", proc.stderr.lower())

        # 3. Unrecognized version (future version, string version, boolean True).
        for bad_version in (2, "1", True):
            manifest_path.write_text(
                json.dumps({"version": bad_version, "files": {}}),
                encoding="utf-8",
            )
            proc = self.run_script("--restore-mtimes", "--target", str(target))
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("unrecognized", proc.stderr.lower())

        # 4. Malformed files map.
        manifest_path.write_text(json.dumps({"version": 1, "files": []}), encoding="utf-8")
        proc = self.run_script("--restore-mtimes", "--target", str(target))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("malformed", proc.stderr.lower())

    def test_fail_open_when_git_is_unavailable(self) -> None:
        target = self.tmp_root / "target"
        target.mkdir(parents=True)
        manifest_path = target / ".ci-source-mtimes.json"
        manifest_path.write_text(json.dumps({"version": 1, "files": {}}), encoding="utf-8")

        no_git_env = dict(os.environ)
        no_git_env["PATH"] = ""

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), env=no_git_env)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)
        self.assertIn("git unavailable", restore_proc.stderr.lower())

        prune_proc = self.run_script("--target", str(target), env=no_git_env)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertIn("git unavailable", prune_proc.stderr.lower())
        self.assertTrue(manifest_path.is_file())

    @unittest.skipUnless(
        shutil.which("cargo") and shutil.which("git"),
        "cargo workspace mtime simulation requires cargo and git",
    )
    def test_cargo_workspace_reuses_cache_after_checkout_touch_and_selective_pr_edit(self) -> None:
        ws = self.tmp_root / "cargo-ws"
        (ws / "crates" / "crate_a" / "src").mkdir(parents=True)
        (ws / "crates" / "crate_b" / "src").mkdir(parents=True)
        (ws / "crates" / "crate_c" / "src").mkdir(parents=True)

        (ws / ".gitignore").write_text("/target/\n", encoding="utf-8")
        (ws / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["crates/crate_a", "crates/crate_b", "crates/crate_c"]\n',
            encoding="utf-8",
        )
        (ws / "crates" / "crate_a" / "Cargo.toml").write_text(
            '[package]\nname = "crate_a"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "crates" / "crate_a" / "src" / "lib.rs").write_text(
            "pub fn a() -> u32 { 1 }\n",
            encoding="utf-8",
        )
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
        (ws / "crates" / "crate_c" / "src" / "lib.rs").write_text(
            "pub fn c() -> u32 { 42 }\n",
            encoding="utf-8",
        )

        _init_git_repo(ws)
        _git_commit_all(ws, "initial workspace")

        # Initial main build + prune (saves target/.ci-source-mtimes.json).
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(ws / "target"))
        cold = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("Checking crate_a", cold.stderr)
        self.assertIn("Checking crate_b", cold.stderr)
        self.assertIn("Checking crate_c", cold.stderr)

        target = ws / "target"
        prune_proc = self.run_script("--target", str(target), cwd=ws)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)
        self.assertTrue((target / ".ci-source-mtimes.json").is_file())

        def touch_all_tracked(ts_ns: int) -> None:
            ls = subprocess.run(
                ["git", "ls-files", "-z"],
                cwd=ws,
                check=True,
                capture_output=True,
            )
            for raw in ls.stdout.split(b"\x00"):
                if not raw:
                    continue
                p = ws.joinpath(*raw.decode("utf-8").split("/"))
                if p.is_file() and not p.is_symlink():
                    os.utime(p, ns=(ts_ns, ts_ns))

        # Scenario 1: Zero-Rust-change run after fresh shallow checkout (newer mtimes).
        future_ns = int((time.time() + 10.0) * 1_000_000_000)
        touch_all_tracked(future_ns)

        restore1 = self.run_script("--restore-mtimes", "--target", str(target), cwd=ws)
        self.assertEqual(restore1.returncode, 0, restore1.stdout + restore1.stderr)

        warm = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Checking crate_a", warm.stderr)
        self.assertNotIn("Checking crate_b", warm.stderr)
        self.assertNotIn("Checking crate_c", warm.stderr)

        # Scenario 2: PR modifies only crate_a; crate_b depends on crate_a, crate_c is untouched.
        (ws / "crates" / "crate_a" / "src" / "lib.rs").write_text(
            "pub fn a() -> u32 { 2 }\n",
            encoding="utf-8",
        )
        _git_commit_all(ws, "modify crate_a")

        future_ns_2 = int((time.time() + 20.0) * 1_000_000_000)
        touch_all_tracked(future_ns_2)

        restore2 = self.run_script("--restore-mtimes", "--target", str(target), cwd=ws)
        self.assertEqual(restore2.returncode, 0, restore2.stdout + restore2.stderr)

        pr_build = subprocess.run(
            ["cargo", "check", "--workspace"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertIn("Checking crate_a", pr_build.stderr)
        self.assertIn("Checking crate_b", pr_build.stderr)
        self.assertNotIn("Checking crate_c", pr_build.stderr)


if __name__ == "__main__":
    unittest.main()
