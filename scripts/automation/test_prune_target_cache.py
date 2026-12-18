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


class PruneTargetCacheTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_script(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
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


if __name__ == "__main__":
    unittest.main()
