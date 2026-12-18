import importlib.util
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


def load_prune_module():
    spec = importlib.util.spec_from_file_location("prune_target_cache", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class PruneTargetCacheTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_script(
        self,
        *args: str,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            cwd=cwd,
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

    @unittest.skipUnless(shutil.which("cargo"), "workspace metadata test requires cargo")
    def test_removes_workspace_artifacts_across_modern_and_classic_layouts_while_keeping_external_deps(
        self,
    ) -> None:
        ws = self.tmp_root / "ws"
        (ws / "crates" / "ws-lib" / "src").mkdir(parents=True)
        (ws / "crates" / "ws-cli" / "src" / "bin").mkdir(parents=True)
        (ws / "crates" / "ws-cli" / "examples").mkdir(parents=True)
        (ws / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["crates/ws-lib", "crates/ws-cli"]\n',
            encoding="utf-8",
        )
        (ws / "crates" / "ws-lib" / "Cargo.toml").write_text(
            '[package]\nname = "ws-lib"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ws / "crates" / "ws-lib" / "src" / "lib.rs").write_text(
            "pub fn v() -> u32 { 1 }\n", encoding="utf-8"
        )
        (ws / "crates" / "ws-lib" / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
        (ws / "crates" / "ws-cli" / "Cargo.toml").write_text(
            '[package]\nname = "ws-cli"\nversion = "0.1.0"\nedition = "2021"\n'
            '[[bin]]\nname = "ord"\npath = "src/main.rs"\n'
            '[[bin]]\nname = "pqvcs-sign"\npath = "src/bin/pqvcs-sign.rs"\n'
            '[[example]]\nname = "demo"\npath = "examples/demo.rs"\n',
            encoding="utf-8",
        )
        (ws / "crates" / "ws-cli" / "src" / "lib.rs").write_text(
            "pub fn c() -> u32 { 2 }\n", encoding="utf-8"
        )
        (ws / "crates" / "ws-cli" / "src" / "main.rs").write_text(
            "fn main() {}\n", encoding="utf-8"
        )
        (ws / "crates" / "ws-cli" / "src" / "bin" / "pqvcs-sign.rs").write_text(
            "fn main() {}\n", encoding="utf-8"
        )
        (ws / "crates" / "ws-cli" / "examples" / "demo.rs").write_text(
            "fn main() {}\n", encoding="utf-8"
        )

        target = ws / "target"
        marker = self.tmp_root / "ws-marker.json"
        now = time.time()
        build_start = now - 60.0
        recent = now - 10.0

        # Modern Cargo 1.100+ layout: workspace crates + external deps, all recently touched.
        ws_lib_modern = target / "debug" / "build" / "ws-lib" / "1111111111111111" / "out"
        ws_cli_modern = target / "debug" / "build" / "ws-cli" / "2222222222222222" / "out"
        ext_sys_modern = target / "debug" / "build" / "aws-lc-sys" / "3333333333333333" / "out"
        ext_rs_modern = target / "debug" / "build" / "aws-lc-rs" / "4444444444444444" / "out"
        for d in (ws_lib_modern, ws_cli_modern, ext_sys_modern, ext_rs_modern):
            d.mkdir(parents=True)
        (ws_lib_modern / "libws_lib.rlib").write_bytes(b"ws-lib")
        (ws_cli_modern / "ord").write_bytes(b"ws-cli")
        ext_sys_file = ext_sys_modern / "libaws_lc_sys.a"
        ext_rs_file = ext_rs_modern / "libaws_lc_rs.rlib"
        ext_sys_file.write_bytes(b"aws-lc-sys")
        ext_rs_file.write_bytes(b"aws-lc-rs")

        # Top-level executables, libraries, examples, and Windows/POSIX sidecars.
        debug_dir = target / "debug"
        examples_dir = debug_dir / "examples"
        examples_dir.mkdir(parents=True)
        top_level_workspace_files = [
            debug_dir / "ord",
            debug_dir / "ord.exe",
            debug_dir / "ord.d",
            debug_dir / "ord.pdb",
            debug_dir / "pqvcs-sign",
            debug_dir / "pqvcs-sign.exe",
            debug_dir / "pqvcs-sign.d",
            debug_dir / "pqvcs_sign.pdb",
            debug_dir / "libws_lib.rlib",
            debug_dir / "libws_lib.d",
            examples_dir / "demo",
            examples_dir / "demo.exe",
            examples_dir / "demo.d",
            examples_dir / "demo.pdb",
        ]
        for path in top_level_workspace_files:
            path.write_bytes(b"artifact")

        # Classic layout in target/release: workspace crates + external dep, all recently touched.
        rel_fp = target / "release" / ".fingerprint"
        rel_build = target / "release" / "build"
        rel_deps = target / "release" / "deps"
        for d in (
            rel_fp / "ws-cli-aaaaaaaaaaaaaaaa",
            rel_fp / "ws-lib-bbbbbbbbbbbbbbbb",
            rel_fp / "aws-lc-sys-cccccccccccccccc",
            rel_build / "ws-lib-bbbbbbbbbbbbbbbb" / "out",
            rel_build / "aws-lc-sys-cccccccccccccccc" / "out",
            rel_deps,
        ):
            d.mkdir(parents=True)

        (rel_fp / "ws-cli-aaaaaaaaaaaaaaaa" / "bin-ord").write_bytes(b"fp")
        (rel_fp / "ws-lib-bbbbbbbbbbbbbbbb" / "run-build-script").write_bytes(b"fp")
        ext_classic_fp = rel_fp / "aws-lc-sys-cccccccccccccccc" / "lib-aws_lc_sys"
        ext_classic_fp.write_bytes(b"fp")

        (rel_build / "ws-lib-bbbbbbbbbbbbbbbb" / "out" / "generated.rs").write_bytes(b"gen")
        ext_classic_build = rel_build / "aws-lc-sys-cccccccccccccccc" / "out" / "libaws_lc_sys.a"
        ext_classic_build.write_bytes(b"ext-build")

        ws_classic_deps = [
            rel_deps / "ord-aaaaaaaaaaaaaaaa",
            rel_deps / "ord-aaaaaaaaaaaaaaaa.d",
            rel_deps / "integration-aaaaaaaaaaaaaaaa",
            rel_deps / "build_script_build-bbbbbbbbbbbbbbbb",
            rel_deps / "libws_lib-dddddddddddddddd.rlib",
        ]
        for path in ws_classic_deps:
            path.write_bytes(b"ws-dep")

        ext_classic_dep = rel_deps / "libaws_lc_sys-cccccccccccccccc.rlib"
        ext_classic_dep.write_bytes(b"ext-dep")

        for item in target.rglob("*"):
            if item.is_file():
                os.utime(item, (recent, recent))

        marker.write_text(
            json.dumps({"build_start": build_start, "atime_supported": True}),
            encoding="utf-8",
        )

        proc = self.run_script("--target", str(target), "--marker", str(marker), cwd=ws)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("workspace_pkgs=2", proc.stdout)

        # Workspace modern units must be removed.
        self.assertFalse((target / "debug" / "build" / "ws-lib").exists())
        self.assertFalse((target / "debug" / "build" / "ws-cli").exists())
        # Workspace top-level binaries, libs, examples, and sidecars must be removed.
        for path in top_level_workspace_files:
            self.assertFalse(path.exists(), f"{path} should be removed")
        # Workspace classic fingerprints, build-script outputs, and deps must be removed.
        self.assertFalse((rel_fp / "ws-cli-aaaaaaaaaaaaaaaa").exists())
        self.assertFalse((rel_fp / "ws-lib-bbbbbbbbbbbbbbbb").exists())
        self.assertFalse((rel_build / "ws-lib-bbbbbbbbbbbbbbbb").exists())
        for path in ws_classic_deps:
            self.assertFalse(path.exists(), f"{path} should be removed")

        # External dependencies must stay intact across both layouts.
        self.assertTrue(ext_sys_file.exists())
        self.assertTrue(ext_rs_file.exists())
        self.assertTrue(ext_classic_fp.exists())
        self.assertTrue(ext_classic_build.exists())
        self.assertTrue(ext_classic_dep.exists())

    @unittest.skipUnless(shutil.which("cargo"), "workspace metadata test requires cargo")
    def test_discovers_all_repository_workspace_members_and_binaries(self) -> None:
        mod = load_prune_module()
        prev_cwd = Path.cwd()
        try:
            os.chdir(self.tmp_root)
            workspace = mod.discover_workspace_metadata(ROOT / "target", ROOT / "Cargo.toml")
        finally:
            os.chdir(prev_cwd)

        expected_members = {
            "pqvcs-kernel",
            "pqvcs-bench",
            "pqvcs-sign",
            "pqvcs-cli",
            "pqvcs-keystore",
            "pqvcs-build-firewall",
            "pqvcs-server-error",
            "pqvcs-server-qualification",
            "pqvcs-server-core",
            "pqvcs-server-sim",
            "pqvcs-e5-test-adapter",
            "pqvcs-feature-qualification-adapter",
            "pqvcs-evidence-gate-adapter",
        }
        self.assertEqual(workspace.package_names, expected_members)
        self.assertIn("ord", workspace.top_level_stems)
        self.assertIn("pqvcs-sign", workspace.top_level_stems)
        self.assertIn("pqvcs_sign", workspace.top_level_stems)
        self.assertIn("pqvcs-feature-qualification-adapter", workspace.top_level_stems)

    @unittest.skipUnless(shutil.which("cargo"), "cargo integration test requires cargo")
    def test_prepare_and_prune_recompiles_modified_workspace_crate_and_keeps_external_dep_warm(
        self,
    ) -> None:
        ext = self.tmp_root / "ext-dep"
        (ext / "src").mkdir(parents=True)
        (ext / "Cargo.toml").write_text(
            '[package]\nname = "ext-dep"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        (ext / "src" / "lib.rs").write_text("pub fn base() -> u32 { 40 }\n", encoding="utf-8")

        ws = self.tmp_root / "ws"
        (ws / "crates" / "ws-lib" / "src").mkdir(parents=True)
        (ws / "crates" / "ws-cli" / "src").mkdir(parents=True)
        (ws / "Cargo.toml").write_text(
            '[workspace]\nresolver = "2"\nmembers = ["crates/ws-lib", "crates/ws-cli"]\n',
            encoding="utf-8",
        )
        ext_toml_path = ext.as_posix()
        (ws / "crates" / "ws-lib" / "Cargo.toml").write_text(
            '[package]\nname = "ws-lib"\nversion = "0.1.0"\nedition = "2021"\n'
            f'[dependencies]\next-dep = {{ path = "{ext_toml_path}" }}\n',
            encoding="utf-8",
        )
        ws_lib_rs = ws / "crates" / "ws-lib" / "src" / "lib.rs"
        ws_lib_rs.write_text("pub fn answer() -> u32 { ext_dep::base() + 2 }\n", encoding="utf-8")
        (ws / "crates" / "ws-cli" / "Cargo.toml").write_text(
            '[package]\nname = "ws-cli"\nversion = "0.1.0"\nedition = "2021"\n'
            '[[bin]]\nname = "ord"\npath = "src/main.rs"\n'
            '[dependencies]\nws-lib = { path = "../ws-lib" }\n',
            encoding="utf-8",
        )
        (ws / "crates" / "ws-cli" / "src" / "main.rs").write_text(
            'fn main() { println!("{}", ws_lib::answer()); }\n', encoding="utf-8"
        )

        old_src = time.time() - 86400.0
        for src_file in (
            ext / "Cargo.toml",
            ext / "src" / "lib.rs",
            ws / "Cargo.toml",
            ws / "crates" / "ws-lib" / "Cargo.toml",
            ws_lib_rs,
            ws / "crates" / "ws-cli" / "Cargo.toml",
            ws / "crates" / "ws-cli" / "src" / "main.rs",
        ):
            os.utime(src_file, (old_src, old_src))

        env = dict(os.environ, CARGO_INCREMENTAL="0")
        subprocess.run(["cargo", "build"], cwd=ws, env=env, check=True, capture_output=True)

        target = ws / "target"
        # Inject an obsolete external unit and non-reusable target/doc output.
        obsolete = target / "debug" / "build" / "ext-dep" / "0000000000000000"
        (obsolete / "out").mkdir(parents=True)
        (obsolete / "out" / "stale.rlib").write_bytes(b"stale")
        (target / "doc").mkdir(parents=True)
        (target / "doc" / "index.html").write_text("<html/>", encoding="utf-8")

        # Set target/ timestamps older than now (newer than old_src).
        cached_ts = time.time() - 3600.0
        for item in target.rglob("*"):
            if item.is_file():
                os.utime(item, (cached_ts, cached_ts))

        marker = self.tmp_root / "cargo-marker.json"
        prep = self.run_script("--prepare", "--target", str(target), "--marker", str(marker), cwd=ws)
        self.assertEqual(prep.returncode, 0, prep.stdout + prep.stderr)

        # Warm build touches active external dep units without recompiling.
        warm = subprocess.run(
            ["cargo", "build"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Compiling ext-dep", warm.stderr)

        prune_proc = self.run_script(
            "--target", str(target), "--marker", str(marker), cwd=ws
        )
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        self.assertFalse((target / "doc").exists())
        marker_data = json.loads(marker.read_text(encoding="utf-8"))
        if marker_data["atime_supported"]:
            self.assertFalse(obsolete.exists(), "untouched obsolete unit should be pruned")

        # Workspace crate outputs and top-level binary must be stripped before cache save.
        exe_name = "ord.exe" if os.name == "nt" else "ord"
        self.assertFalse((target / "debug" / exe_name).exists())
        self.assertFalse((target / "debug" / "ord.d").exists())
        self.assertFalse((target / "debug" / "build" / "ws-lib").exists())
        self.assertFalse((target / "debug" / "build" / "ws-cli").exists())
        self.assertTrue((target / "debug" / "build" / "ext-dep").exists())

        # Simulate restoring target/ with newer wall-clock timestamps than a modified
        # workspace source file (the exact condition that caused cache poisoning).
        restored_ts = time.time() - 60.0
        for item in target.rglob("*"):
            if item.is_file():
                os.utime(item, (restored_ts, restored_ts))

        ws_lib_rs.write_text("pub fn answer() -> u32 { ext_dep::base() + 59 }\n", encoding="utf-8")
        older_modified_ts = restored_ts - 3600.0
        os.utime(ws_lib_rs, (older_modified_ts, older_modified_ts))

        rebuild = subprocess.run(
            ["cargo", "build"],
            cwd=ws,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Compiling ext-dep", rebuild.stderr)
        self.assertIn("Compiling ws-lib", rebuild.stderr)
        self.assertIn("Compiling ws-cli", rebuild.stderr)

        run_bin = subprocess.run(
            [str(target / "debug" / exe_name)],
            cwd=ws,
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(run_bin.stdout.strip(), "99")


if __name__ == "__main__":
    unittest.main()
