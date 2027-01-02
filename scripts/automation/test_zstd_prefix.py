import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import zstd_prefix as _zstd_prefix

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "zstd-prefix.py"
ACTION_YML = ROOT / "actions" / "restore-zstd-prefix" / "action.yml"
CHECK_YML = ROOT / ".github" / "workflows" / "check.yml"
REPRO_YML = ROOT / ".github" / "workflows" / "repro.yml"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"
PREVIEW_RELEASE_YML = ROOT / ".github" / "workflows" / "preview-release.yml"
BENCHER_YML = ROOT / ".github" / "workflows" / "bencher.yml"
NIGHTLY_YML = ROOT / ".github" / "workflows" / "nightly.yml"

SAMPLE_CARGO_LOCK = """version = 4

[[package]]
name = "zstd-sys"
version = "2.2.1+zstd.1.6.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""

SAMPLE_CARGO_TOML = """[profile.dev.package.zstd-sys]
opt-level = 1
"""


class ZstdPrefixTest(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _zstd_prefix
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cargo_lock = self.root / "Cargo.lock"
        self.cargo_toml = self.root / "Cargo.toml"
        self.cargo_lock.write_text(SAMPLE_CARGO_LOCK, encoding="utf-8")
        self.cargo_toml.write_text(SAMPLE_CARGO_TOML, encoding="utf-8")

    def _create_fake_build(
        self,
        *,
        layout: str = "nested",
        target_os: str = "linux",
        target_triple: str = "",
        archive_bytes: bytes = b"!<arch>\nfake-zstd-archive\n",
    ) -> tuple[Path, Path]:
        target_dir = self.root / f"target_{layout}_{target_os}"
        if layout == "nested":
            out_dir = target_dir / "debug" / "build" / "zstd-sys" / "0123456789abcdef" / "out"
        else:
            out_dir = target_dir / "debug" / "build" / "zstd-sys-0123456789abcdef" / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        archive_name = self.mod.archive_filename(target_os, target_triple)
        (out_dir / archive_name).write_bytes(archive_bytes)

        cargo_home = self.root / f"cargo_home_{layout}_{target_os}"
        headers_dir = (
            cargo_home / "registry" / "src" / "index.crates.io-test"
            / "zstd-sys-2.2.1+zstd.1.6.0" / "zstd" / "lib"
        )
        headers_dir.mkdir(parents=True, exist_ok=True)
        for hdr in ("zstd.h", "zdict.h", "zstd_errors.h"):
            (headers_dir / hdr).write_text(f"/* {hdr} */\n", encoding="utf-8")
        return target_dir, cargo_home

    def test_cache_key_changes_with_version_opt_level_os_arch_target_and_compiler(self) -> None:
        base = self.mod.compute_cache_key(
            cargo_lock=self.cargo_lock,
            cargo_toml=self.cargo_toml,
            runner_os="Linux",
            runner_arch="X64",
            compiler_version="cc (Ubuntu 13.3.0) 13.3.0",
        )
        self.assertEqual(base["version"], "2.2.1+zstd.1.6.0")
        self.assertEqual(base["opt_level"], "1")
        self.assertEqual(base["target"], "x86_64-unknown-linux-gnu")
        self.assertTrue(base["key"].startswith("zstd-prefix-v1-Linux-X64-2.2.1+zstd.1.6.0-"))

        diff_cc = self.mod.compute_cache_key(
            cargo_lock=self.cargo_lock,
            cargo_toml=self.cargo_toml,
            runner_os="Linux",
            runner_arch="X64",
            compiler_version="cc (Ubuntu 14.2.0) 14.2.0",
        )
        self.assertNotEqual(base["key"], diff_cc["key"])

        diff_os = self.mod.compute_cache_key(
            cargo_lock=self.cargo_lock,
            cargo_toml=self.cargo_toml,
            runner_os="Windows",
            runner_arch="X64",
            compiler_version="cc (Ubuntu 13.3.0) 13.3.0",
        )
        self.assertNotEqual(base["key"], diff_os["key"])

        diff_arch = self.mod.compute_cache_key(
            cargo_lock=self.cargo_lock,
            cargo_toml=self.cargo_toml,
            runner_os="Linux",
            runner_arch="ARM64",
            compiler_version="cc (Ubuntu 13.3.0) 13.3.0",
        )
        self.assertNotEqual(base["key"], diff_arch["key"])

        diff_target = self.mod.compute_cache_key(
            cargo_lock=self.cargo_lock,
            cargo_toml=self.cargo_toml,
            runner_os="Linux",
            runner_arch="X64",
            target_triple="x86_64-unknown-linux-musl",
            compiler_version="cc (Ubuntu 13.3.0) 13.3.0",
        )
        self.assertNotEqual(base["key"], diff_target["key"])

        other_toml = self.root / "Cargo.opt3.toml"
        other_toml.write_text("[profile.dev.package.zstd-sys]\nopt-level = 3\n", encoding="utf-8")
        diff_opt = self.mod.compute_cache_key(
            cargo_lock=self.cargo_lock,
            cargo_toml=other_toml,
            runner_os="Linux",
            runner_arch="X64",
            compiler_version="cc (Ubuntu 13.3.0) 13.3.0",
        )
        self.assertNotEqual(base["key"], diff_opt["key"])

        other_lock = self.root / "Cargo.next.lock"
        other_lock.write_text(
            SAMPLE_CARGO_LOCK.replace("2.2.1+zstd.1.6.0", "2.2.2+zstd.1.6.1"),
            encoding="utf-8",
        )
        diff_ver = self.mod.compute_cache_key(
            cargo_lock=other_lock,
            cargo_toml=self.cargo_toml,
            runner_os="Linux",
            runner_arch="X64",
            compiler_version="cc (Ubuntu 13.3.0) 13.3.0",
        )
        self.assertNotEqual(base["key"], diff_ver["key"])

    def test_extract_and_verify_nested_and_legacy_layouts_unix_and_windows(self) -> None:
        for layout in ("nested", "legacy"):
            for target_os, runner_os, expected_archive in (
                ("linux", "Linux", "libzstd.a"),
                ("macos", "macOS", "libzstd.a"),
                ("windows", "Windows", "zstd.lib"),
            ):
                with self.subTest(layout=layout, target_os=target_os):
                    target_dir, cargo_home = self._create_fake_build(
                        layout=layout,
                        target_os=target_os,
                    )
                    prefix = self.root / f"prefix_{layout}_{target_os}"
                    gh_env = self.root / f"gh_env_{layout}_{target_os}"
                    gh_out = self.root / f"gh_out_{layout}_{target_os}"

                    rc = self.mod.main([
                        "extract",
                        "--prefix", str(prefix),
                        "--target-dir", str(target_dir),
                        "--cargo-lock", str(self.cargo_lock),
                        "--cargo-home", str(cargo_home),
                        "--repo-root", str(self.root),
                        "--os", runner_os,
                        "--arch", "X64",
                    ])
                    self.assertEqual(rc, 0)
                    self.assertTrue((prefix / "lib" / expected_archive).is_file())
                    self.assertTrue((prefix / "include" / "zstd.h").is_file())
                    pc_file = prefix / "lib" / "pkgconfig" / "libzstd.pc"
                    self.assertTrue(pc_file.is_file())
                    pc_text = pc_file.read_text(encoding="utf-8")
                    self.assertIn("prefix=${pcfiledir}/../..", pc_text)
                    self.assertIn("Name: libzstd", pc_text)
                    self.assertIn("Version: 1.6.0", pc_text)
                    self.assertIn("Libs: -L${libdir} -lzstd", pc_text)

                    manifest = json.loads((prefix / "zstd-prefix.json").read_text(encoding="utf-8"))
                    self.assertEqual(manifest["schema"], "v1")
                    self.assertEqual(manifest["zstd_sys_version"], "2.2.1+zstd.1.6.0")
                    self.assertEqual(manifest["libzstd_version"], "1.6.0")
                    self.assertEqual(manifest["archive_filename"], expected_archive)

                    with mock.patch.dict(os.environ, {"PKG_CONFIG_PATH": "/existing/pc"}, clear=False):
                        rc = self.mod.main([
                            "verify",
                            "--prefix", str(prefix),
                            "--cargo-lock", str(self.cargo_lock),
                            "--os", runner_os,
                            "--arch", "X64",
                            "--github-env", str(gh_env),
                            "--github-output", str(gh_out),
                        ])
                    self.assertEqual(rc, 0)
                    env_lines = dict(
                        line.split("=", 1)
                        for line in gh_env.read_text(encoding="utf-8").splitlines()
                        if "=" in line
                    )
                    self.assertEqual(env_lines["ZSTD_SYS_USE_PKG_CONFIG"], "1")
                    self.assertEqual(
                        env_lines["PKG_CONFIG_PATH"],
                        f"{prefix.resolve() / 'lib' / 'pkgconfig'}{os.pathsep}/existing/pc",
                    )
                    self.assertIn("valid=true", gh_out.read_text(encoding="utf-8"))

    def test_verify_rejects_missing_corrupt_and_mismatched_prefixes(self) -> None:
        # Missing prefix
        missing = self.root / "does_not_exist"
        gh_out = self.root / "missing.out"
        rc = self.mod.main([
            "verify",
            "--prefix", str(missing),
            "--cargo-lock", str(self.cargo_lock),
            "--os", "Linux",
            "--arch", "X64",
            "--allow-missing",
            "--github-output", str(gh_out),
        ])
        self.assertEqual(rc, 0)
        self.assertIn("valid=false", gh_out.read_text(encoding="utf-8"))

        rc_strict = self.mod.main([
            "verify",
            "--prefix", str(missing),
            "--cargo-lock", str(self.cargo_lock),
            "--os", "Linux",
            "--arch", "X64",
        ])
        self.assertEqual(rc_strict, 1)

        # Build valid prefix then tamper with archive, pc file, and manifest
        target_dir, cargo_home = self._create_fake_build(layout="nested", target_os="linux")
        prefix = self.root / "prefix_tamper"
        self.mod.extract_prefix(
            prefix=prefix,
            target_dir=target_dir,
            profile="debug",
            cargo_lock=self.cargo_lock,
            cargo_home=cargo_home,
            repo_root=self.root,
            target_os="linux",
            target_arch="x64",
        )

        # Tamper archive bytes (same length -> caught by full SHA-256, different length -> caught by --fast)
        archive = prefix / "lib" / "libzstd.a"
        orig_bytes = archive.read_bytes()
        archive.write_bytes(b"X" * len(orig_bytes))
        ok, msg = self.mod.verify_prefix(
            prefix=prefix, cargo_lock=self.cargo_lock, target_os="linux", target_arch="x64", fast=False
        )
        self.assertFalse(ok)
        self.assertIn("SHA-256 mismatch", msg)

        archive.write_bytes(orig_bytes + b"extra")
        ok_fast, msg_fast = self.mod.verify_prefix(
            prefix=prefix, cargo_lock=self.cargo_lock, target_os="linux", target_arch="x64", fast=True
        )
        self.assertFalse(ok_fast)
        self.assertIn("archive size mismatch", msg_fast)
        archive.write_bytes(orig_bytes)

        # Tamper libzstd.pc
        pc = prefix / "lib" / "pkgconfig" / "libzstd.pc"
        orig_pc = pc.read_text(encoding="utf-8")
        pc.write_text(orig_pc + "# tampered\n", encoding="utf-8")
        ok_pc, msg_pc = self.mod.verify_prefix(
            prefix=prefix, cargo_lock=self.cargo_lock, target_os="linux", target_arch="x64"
        )
        self.assertFalse(ok_pc)
        self.assertIn("pkg-config SHA-256 mismatch", msg_pc)
        pc.write_text(orig_pc, encoding="utf-8")

        # Version mismatch
        ok_ver, msg_ver = self.mod.verify_prefix(
            prefix=prefix,
            cargo_lock=self.cargo_lock,
            target_os="linux",
            target_arch="x64",
            version="2.9.9+zstd.1.9.9",
        )
        self.assertFalse(ok_ver)
        self.assertIn("1.9.9", msg_ver)

        # Missing pkg-config binary with require_pkg_config=True falls back cleanly
        with mock.patch.dict(os.environ, {"PKG_CONFIG": ""}, clear=False), mock.patch.object(
            self.mod.shutil, "which", return_value=None
        ):
            ok_nopic, msg_nopic = self.mod.verify_prefix(
                prefix=prefix,
                cargo_lock=self.cargo_lock,
                target_os="linux",
                target_arch="x64",
                require_pkg_config=True,
            )
        self.assertFalse(ok_nopic)
        self.assertIn("pkg-config binary not found", msg_nopic)

    def test_probe_pkg_config_falls_back_on_windows_batch_wrapper_and_timeout(self) -> None:
        wrapper = r"C:\Strawberry\perl\bin\pkg-config.BAT"
        tools = self.root / "native-tools"
        tools.mkdir()
        with mock.patch.dict(os.environ, {"PKG_CONFIG": "", "PATH": str(tools)}, clear=False), \
                mock.patch.object(self.mod.shutil, "which", return_value=wrapper), \
                mock.patch.object(self.mod.subprocess, "run") as run:
            ok, msg = self.mod.probe_pkg_config(self.root)
            self.assertFalse(ok)
            self.assertIn("batch wrapper", msg)
            run.assert_not_called()

            native = tools / "pkg-config.exe"
            native.write_bytes(b"")
            run.return_value = subprocess.CompletedProcess([], 0, stdout="-lzstd", stderr="")
            ok, msg = self.mod.probe_pkg_config(self.root)
            self.assertTrue(ok, msg)
            self.assertEqual(run.call_args.args[0][0], str(native))

            run.side_effect = subprocess.TimeoutExpired([str(native)], 15)
            ok, msg = self.mod.probe_pkg_config(self.root)
            self.assertFalse(ok)
            self.assertIn("timed out", msg)

    def test_cli_shim_cache_key_subcommand(self) -> None:
        gh_out = self.root / "cli_key.out"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "cache-key",
                "--cargo-lock", str(self.cargo_lock),
                "--cargo-toml", str(self.cargo_toml),
                "--os", "Linux",
                "--arch", "X64",
                "--compiler-version", "cc (Test 1.0) 1.0",
                "--github-output", str(gh_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out_text = gh_out.read_text(encoding="utf-8")
        self.assertIn("key=zstd-prefix-v1-Linux-X64-2.2.1+zstd.1.6.0-", out_text)
        self.assertIn("version=2.2.1+zstd.1.6.0", out_text)
        self.assertIn("target=x86_64-unknown-linux-gnu", out_text)

    def test_restore_zstd_prefix_action_and_workflow_contracts(self) -> None:
        action_text = ACTION_YML.read_text(encoding="utf-8")
        for token in (
            'default: "~/.cache/zstd-prefix"',
            "scripts/zstd-prefix.py",
            "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0",
            "--require-pkg-config",
            "--allow-missing",
            "retry-on-miss",
            "cache-hit:",
            "value: ${{ (steps.cache.outputs.cache-hit == 'true' || steps.cache_retry_1.outputs.cache-hit == 'true' || steps.cache_retry_2.outputs.cache-hit == 'true') && 'true' || 'false' }}",
        ):
            self.assertIn(token, action_text)

        check_text = "\n".join(
            (CHECK_YML.parent / name).read_text(encoding="utf-8")
            for name in ("check.yml", "windows-checks.yml", "macos-checks.yml")
        )
        self.assertIn("uses: ./actions/restore-zstd-prefix", check_text)
        self.assertIn("Extract Zstd static prefix", check_text)
        self.assertIn("Save Zstd static prefix cache", check_text)
        self.assertEqual(check_text.count("- name: Extract Zstd static prefix"), 3)
        self.assertEqual(check_text.count("- name: Save Zstd static prefix cache"), 3)
        self.assertEqual(
            check_text.count(
                "- name: Extract Zstd static prefix\n"
                "        if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.zstd_prefix.outputs.cache-hit != 'true'"
            ),
            3,
        )
        self.assertEqual(
            check_text.count(
                "- name: Save Zstd static prefix cache\n"
                "        if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.zstd_prefix.outputs.cache-hit != 'true'"
            ),
            3,
        )
        self.assertNotIn("steps.zstd_prefix.outputs.valid != 'true'", check_text)

        # Release and reproducibility workflows must never enable ZSTD_SYS_USE_PKG_CONFIG
        # and must explicitly unset it before every repro-record invocation.
        for wf_path, expected_bash_unsets, expected_pwsh_unsets in (
            (REPRO_YML, 1, 1),
            (RELEASE_YML, 1, 1),
            (PREVIEW_RELEASE_YML, 2, 2),
        ):
            wf_text = wf_path.read_text(encoding="utf-8")
            self.assertNotIn("restore-zstd-prefix", wf_text, f"{wf_path.name} must not restore zstd prefix")
            self.assertNotIn("ZSTD_SYS_USE_PKG_CONFIG=1", wf_text, f"{wf_path.name} must not enable pkg-config")
            self.assertNotIn("ZSTD_SYS_USE_PKG_CONFIG: \"1\"", wf_text)
            self.assertEqual(
                wf_text.count("unset ZSTD_SYS_USE_PKG_CONFIG"),
                expected_bash_unsets,
                f"{wf_path.name} bash unset count mismatch",
            )
            self.assertEqual(
                wf_text.count("Remove-Item Env:ZSTD_SYS_USE_PKG_CONFIG -ErrorAction SilentlyContinue"),
                expected_pwsh_unsets,
                f"{wf_path.name} pwsh Remove-Item count mismatch",
            )

        # Nightly and bencher workflows also restore zstd prefix for shared rust-target-* caches.
        self.assertIn("uses: ./actions/restore-zstd-prefix", NIGHTLY_YML.read_text(encoding="utf-8"))
        self.assertIn("uses: ./actions/restore-zstd-prefix", BENCHER_YML.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
