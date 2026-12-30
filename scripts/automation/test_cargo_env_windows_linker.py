import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def write_executable(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)
    if os.name == "nt" and content.startswith("#!") and path.suffix == "":
        sh_exe = shutil.which("sh")
        if sh_exe:
            cmd_path = path.with_suffix(".cmd")
            with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as handle:
                handle.write(f'@echo off\n"{sh_exe}" "%~dp0{path.name}" %*\n')


def write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def shell_path(path):
    return str(path).replace("\\", "/")


@unittest.skipUnless(
    shutil.which("sh"),
    "cargo-env regression tests need sh",
)
class CargoEnvWindowsLinkerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.sh = shutil.which("sh")

    def make_stub_bin(
        self,
        name,
        *,
        uname_s="MINGW64_NT-10.0",
        with_lld_link=False,
        rustc_script=None,
    ):
        bin_dir = self.tmp_root / name
        bin_dir.mkdir(parents=True, exist_ok=True)
        write_executable(
            bin_dir / "uname",
            f"#!/bin/sh\nif [ \"${{1:-}}\" = \"-m\" ]; then\n  printf 'x86_64\\n'\nelse\n  printf '{uname_s}\\n'\nfi\n",
        )
        if with_lld_link:
            write_executable(bin_dir / "lld-link", "#!/bin/sh\nexit 0\n")
        if rustc_script is not None:
            write_executable(bin_dir / "rustc", rustc_script)
        return bin_dir

    def make_sysroot(self, name, *, with_gcc_ld=False, with_rust_lld=False):
        sysroot = self.tmp_root / name
        bin_dir = sysroot / "lib" / "rustlib" / "x86_64-pc-windows-msvc" / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        if with_gcc_ld:
            write_text(bin_dir / "gcc-ld" / "lld-link.exe", "stub")
        if with_rust_lld:
            write_text(bin_dir / "rust-lld.exe", "stub")
        return sysroot

    def source_cargo_env_vars(self, bin_dir, *, preset_linker=None, extra_env=None):
        env = {"PATH": str(bin_dir)}
        if preset_linker is not None:
            env["CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"] = preset_linker
        if extra_env:
            env.update(extra_env)
        script = (
            "set -eu\n"
            f'. "{shell_path(ROOT / "scripts" / "cargo-env.sh")}"\n'
            'printf \'LINKER=%s\\n\' "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER-<unset>}"\n'
            'printf \'MSVC_RUSTFLAGS=%s\\n\' "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS-<unset>}"\n'
            "if command -v _cargo_env_sccache_live >/dev/null 2>&1; then\n"
            "  printf 'LEAKED_FN=_cargo_env_sccache_live\\n'\n"
            "fi\n"
            "printf '===VARS===\\n'\n"
            "set\n"
        )
        cargo_env_text = (ROOT / "scripts" / "cargo-env.sh").read_text(encoding="utf-8")
        self.assertNotIn("_cargo_env_mold_link_works", cargo_env_text)
        self.assertNotIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", cargo_env_text)
        result = subprocess.run(
            [self.sh, "-c", script],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        header, _, vars_dump = result.stdout.partition("===VARS===\n")
        linker = None
        msvc_rustflags = None
        for line in header.splitlines():
            if line.startswith("LINKER="):
                linker = line.split("=", 1)[1]
            elif line.startswith("MSVC_RUSTFLAGS="):
                msvc_rustflags = line.split("=", 1)[1]
            self.assertFalse(line.startswith("LEAKED_FN="), f"leaked helper function: {line}")
        leaked_vars = [
            line.split("=", 1)[0]
            for line in vars_dump.splitlines()
            if line.startswith("_cargo_env_")
        ]
        self.assertEqual(leaked_vars, [], f"leaked temporary variables: {leaked_vars}")
        return linker, msvc_rustflags

    def source_cargo_env(self, bin_dir, *, preset_linker=None):
        linker, _ = self.source_cargo_env_vars(bin_dir, preset_linker=preset_linker)
        return linker

    def test_preserves_caller_override(self):
        sysroot = self.make_sysroot("sysroot_override", with_gcc_ld=True, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_override",
            with_lld_link=True,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir, preset_linker="custom-linker.exe")
        self.assertEqual(linker, "custom-linker.exe")

    def test_prefers_path_lld_link_over_sysroot(self):
        sysroot = self.make_sysroot("sysroot_path_first", with_gcc_ld=True, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_path_first",
            with_lld_link=True,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir)
        self.assertEqual(linker, "lld-link")

    def test_falls_back_to_sysroot_gcc_ld_lld_link_with_crlf_output(self):
        sysroot = self.make_sysroot("sysroot_gcc_ld", with_gcc_ld=True, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_gcc_ld",
            with_lld_link=False,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir)
        self.assertEqual(
            linker,
            f"{shell_path(sysroot)}/lib/rustlib/x86_64-pc-windows-msvc/bin/gcc-ld/lld-link.exe",
        )

    def test_falls_back_to_sysroot_rust_lld_when_gcc_ld_is_absent(self):
        sysroot = self.make_sysroot("sysroot_rust_lld", with_gcc_ld=False, with_rust_lld=True)
        bin_dir = self.make_stub_bin(
            "bin_rust_lld",
            with_lld_link=False,
            rustc_script=f"#!/bin/sh\nprintf '{shell_path(sysroot)}\\r\\n'\n",
        )
        linker = self.source_cargo_env(bin_dir)
        self.assertEqual(
            linker,
            f"{shell_path(sysroot)}/lib/rustlib/x86_64-pc-windows-msvc/bin/rust-lld.exe",
        )

    def test_noop_when_sysroot_binaries_and_rustc_are_absent_or_failing(self):
        empty_sysroot = self.make_sysroot("sysroot_empty", with_gcc_ld=False, with_rust_lld=False)
        cases = (
            ("missing_binaries", f"#!/bin/sh\nprintf '{shell_path(empty_sysroot)}\\r\\n'\n"),
            ("failing_rustc", "#!/bin/sh\nexit 1\n"),
            ("missing_rustc", None),
        )
        for name, rustc_script in cases:
            with self.subTest(case=name):
                bin_dir = self.make_stub_bin(
                    f"bin_{name}",
                    with_lld_link=False,
                    rustc_script=rustc_script,
                )
                linker = self.source_cargo_env(bin_dir)
                self.assertEqual(linker, "<unset>")

    def test_appends_debug_none_on_windows_when_dev_or_test_debug_is_zero(self):
        bin_dir = self.make_stub_bin("bin_debug_none", with_lld_link=True)
        default_flags = "-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF"
        cases = (
            ("dev_zero_unset_rustflags", {"CARGO_PROFILE_DEV_DEBUG": "0"}, default_flags),
            ("test_zero_unset_rustflags", {"CARGO_PROFILE_TEST_DEBUG": "0"}, default_flags),
            (
                "test_zero_with_nonzero_dev",
                {"CARGO_PROFILE_DEV_DEBUG": "2", "CARGO_PROFILE_TEST_DEBUG": "0"},
                default_flags,
            ),
            (
                "append_to_existing_flags",
                {
                    "CARGO_PROFILE_DEV_DEBUG": "0",
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C target-feature=+crt-static",
                },
                f"-C target-feature=+crt-static {default_flags}",
            ),
            (
                "non_debug_prefix_still_appends",
                {
                    "CARGO_PROFILE_DEV_DEBUG": "0",
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C link-arg=/DEBUGTYPE:CV",
                },
                f"-C link-arg=/DEBUGTYPE:CV {default_flags}",
            ),
            (
                "non_opt_prefix_still_appends",
                {
                    "CARGO_PROFILE_DEV_DEBUG": "0",
                    "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": "-C link-arg=/OPTIC:1",
                },
                f"-C link-arg=/OPTIC:1 {default_flags}",
            ),
            (
                "nonzero_debug_leaves_unset",
                {"CARGO_PROFILE_DEV_DEBUG": "2", "CARGO_PROFILE_TEST_DEBUG": "1"},
                "<unset>",
            ),
            ("unset_debug_leaves_unset", {}, "<unset>"),
        )
        for name, extra_env, expected in cases:
            with self.subTest(case=name):
                _, rustflags = self.source_cargo_env_vars(bin_dir, extra_env=extra_env)
                self.assertEqual(rustflags, expected)

    def test_preserves_existing_case_insensitive_debug_flag(self):
        bin_dir = self.make_stub_bin("bin_debug_preserve", with_lld_link=True)
        for existing in (
            "-C link-arg=/DEBUG:FULL",
            "-C link-arg=/debug:fastlink",
            "-C link-arg=/Debug",
            "/DEBUG",
        ):
            with self.subTest(existing=existing):
                _, rustflags = self.source_cargo_env_vars(
                    bin_dir,
                    extra_env={
                        "CARGO_PROFILE_DEV_DEBUG": "0",
                        "CARGO_PROFILE_TEST_DEBUG": "0",
                        "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": existing,
                    },
                )
                self.assertEqual(rustflags, existing)

    def test_preserves_existing_case_insensitive_opt_flag(self):
        bin_dir = self.make_stub_bin("bin_opt_preserve", with_lld_link=True)
        for existing in (
            "-C link-arg=/OPT:REF",
            "-C link-arg=/opt:icf",
            "-C link-arg=/Opt:NoRef",
            "-C link-arg=/Opt",
            "/OPT",
        ):
            with self.subTest(existing=existing):
                _, rustflags = self.source_cargo_env_vars(
                    bin_dir,
                    extra_env={
                        "CARGO_PROFILE_DEV_DEBUG": "0",
                        "CARGO_PROFILE_TEST_DEBUG": "0",
                        "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS": existing,
                    },
                )
                self.assertEqual(rustflags, f"{existing} -C link-arg=/DEBUG:NONE")

    def test_non_windows_does_not_append_msvc_debug_none(self):
        bin_dir = self.make_stub_bin("bin_linux_debug_none", uname_s="Linux")
        _, rustflags = self.source_cargo_env_vars(
            bin_dir,
            extra_env={"CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_PROFILE_TEST_DEBUG": "0"},
        )
        self.assertEqual(rustflags, "<unset>")

    def _source_cc_vars(self, bin_dir, *, extra_env=None):
        env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
        if extra_env:
            env.update(extra_env)
        script = (
            "set -eu\n"
            f'. "{shell_path(ROOT / "scripts" / "cargo-env.sh")}"\n'
            'printf \'CC=%s\\n\' "${CC-<unset>}"\n'
            'printf \'AWS_LC_SYS_CC=%s\\n\' "${AWS_LC_SYS_CC-<unset>}"\n'
            "if command -v _cargo_env_sccache_live >/dev/null 2>&1; then\n"
            "  printf 'LEAKED_FN=_cargo_env_sccache_live\\n'\n"
            "fi\n"
            "printf '===VARS===\\n'\n"
            "set\n"
        )
        result = subprocess.run(
            [self.sh, "-c", script],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        header, _, vars_dump = result.stdout.partition("===VARS===\n")
        cc = None
        aws_lc_cc = None
        for line in header.splitlines():
            if line.startswith("CC="):
                cc = line.split("=", 1)[1]
            elif line.startswith("AWS_LC_SYS_CC="):
                aws_lc_cc = line.split("=", 1)[1]
            self.assertFalse(line.startswith("LEAKED_FN="), f"leaked helper function: {line}")
        leaked_vars = [
            line.split("=", 1)[0]
            for line in vars_dump.splitlines()
            if line.startswith("_cargo_env_")
        ]
        self.assertEqual(leaked_vars, [], f"leaked temporary variables: {leaked_vars}")
        return cc, aws_lc_cc

    def test_exports_cc_and_aws_lc_sys_cc_when_sccache_server_is_live(self):
        bin_dir = self.make_stub_bin("bin_sccache_live", uname_s="Linux")
        write_executable(bin_dir / "cc", "#!/bin/sh\nexit 0\n")
        write_executable(
            bin_dir / "sccache",
            '#!/bin/sh\nprintf \'{"effective_cache_mode":"Local"}\\n\'\n',
        )
        self.assertEqual(self._source_cc_vars(bin_dir), ("sccache cc", "sccache cc"))
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"CC": "clang"}),
            ("clang", "sccache clang"),
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"CC": ""}),
            ("", "sccache cc"),
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"CC": "sccache gcc"}),
            ("sccache gcc", "sccache gcc"),
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"AWS_LC_SYS_CC": "clang"}),
            ("sccache cc", "clang"),
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"AWS_LC_SYS_CC": ""}),
            ("sccache cc", ""),
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"RUSTC_WRAPPER": ""}),
            ("<unset>", "<unset>"),
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"CARGO_BUILD_RUSTC_WRAPPER": ""}),
            ("<unset>", "<unset>"),
        )
        spaced_dir = self.tmp_root / "path with spaces"
        spaced_dir.mkdir()
        spaced_sccache = spaced_dir / "sccache"
        write_executable(
            spaced_sccache,
            '#!/bin/sh\nprintf \'{"effective_cache_mode":"Local"}\\n\'\n',
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"RUSTC_WRAPPER": str(spaced_sccache)}),
            ("sccache cc", "sccache cc"),
        )
        self.assertEqual(
            self._source_cc_vars(bin_dir, extra_env={"SCCACHE_GHA_ENABLED": "true"}),
            ("<unset>", "<unset>"),
        )

    def test_skips_cc_and_aws_lc_sys_cc_when_sccache_is_offline(self):
        bin_dir = self.make_stub_bin("bin_sccache_offline", uname_s="Linux")
        write_executable(bin_dir / "cc", "#!/bin/sh\nexit 0\n")
        write_executable(
            bin_dir / "sccache",
            '#!/bin/sh\nprintf \'{"effective_cache_mode":null}\\n\'\n',
        )
        self.assertEqual(self._source_cc_vars(bin_dir), ("<unset>", "<unset>"))

    def _run_cargo_env_with_counting_uname(
        self,
        name,
        *,
        uname_script,
        pre_source_shell="",
        with_lld_link=True,
        extra_env=None,
    ):
        bin_dir = self.tmp_root / name
        bin_dir.mkdir(parents=True, exist_ok=True)
        count_file = self.tmp_root / f"{name}_uname.log"
        write_executable(
            bin_dir / "uname",
            f'#!/bin/sh\nprintf "1\\n" >> "{shell_path(count_file)}"\n{uname_script}\n',
        )
        if with_lld_link:
            write_executable(bin_dir / "lld-link", "#!/bin/sh\nexit 0\n")
        env = {"PATH": str(bin_dir)}
        if extra_env:
            env.update(extra_env)
        script = (
            "set -eu\n"
            f"{pre_source_shell}\n"
            f'. "{shell_path(ROOT / "scripts" / "cargo-env.sh")}"\n'
            'printf \'LINKER=%s\\n\' "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER-<unset>}"\n'
            'printf \'MSVC_RUSTFLAGS=%s\\n\' "${CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS-<unset>}"\n'
            'printf \'CACHED=%s\\n\' "${hook_host_uname_s-<unset>}"\n'
            "if command -v _cargo_env_sccache_live >/dev/null 2>&1; then\n"
            "  printf 'LEAKED_FN=_cargo_env_sccache_live\\n'\n"
            "fi\n"
            "printf '===VARS===\\n'\n"
            "set\n"
        )
        result = subprocess.run(
            [self.sh, "-c", script],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        header, _, vars_dump = result.stdout.partition("===VARS===\n")
        values = {}
        for line in header.splitlines():
            self.assertFalse(line.startswith("LEAKED_FN="), f"leaked helper function: {line}")
            if "=" in line:
                key, val = line.split("=", 1)
                values[key] = val
        leaked_vars = [
            line.split("=", 1)[0]
            for line in vars_dump.splitlines()
            if line.startswith("_cargo_env_")
        ]
        self.assertEqual(leaked_vars, [], f"leaked temporary variables: {leaked_vars}")
        uname_calls = len(count_file.read_text(encoding="utf-8").splitlines()) if count_file.exists() else 0
        return values, uname_calls

    def test_reuses_caller_cached_hook_host_uname_s_without_forking_uname(self):
        # Cached Windows value skips uname even when PATH uname would return Linux.
        win_vals, win_calls = self._run_cargo_env_with_counting_uname(
            "bin_cached_win",
            uname_script="printf 'Linux\\n'",
            pre_source_shell="hook_host_uname_s='MINGW64_NT-10.0'",
            extra_env={"CARGO_PROFILE_DEV_DEBUG": "0"},
        )
        self.assertEqual(win_calls, 0)
        self.assertEqual(win_vals["LINKER"], "lld-link")
        self.assertEqual(
            win_vals["MSVC_RUSTFLAGS"],
            "-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF",
        )
        self.assertEqual(win_vals["CACHED"], "MINGW64_NT-10.0")

        # Cached Linux value skips uname even when PATH uname would return MINGW64_NT-10.0.
        linux_vals, linux_calls = self._run_cargo_env_with_counting_uname(
            "bin_cached_linux",
            uname_script="printf 'MINGW64_NT-10.0\\n'",
            pre_source_shell="hook_host_uname_s='Linux'",
            extra_env={"CARGO_PROFILE_DEV_DEBUG": "0"},
        )
        self.assertEqual(linux_calls, 0)
        self.assertEqual(linux_vals["LINKER"], "<unset>")
        self.assertEqual(linux_vals["MSVC_RUSTFLAGS"], "<unset>")
        self.assertEqual(linux_vals["CACHED"], "Linux")

        # Empty cached value (e.g. caller uname failed) falls back to OS without re-forking uname.
        empty_vals, empty_calls = self._run_cargo_env_with_counting_uname(
            "bin_cached_empty",
            uname_script="printf 'Linux\\n'",
            pre_source_shell="hook_host_uname_s=''",
            extra_env={"OS": "Windows_NT"},
        )
        self.assertEqual(empty_calls, 0)
        self.assertEqual(empty_vals["LINKER"], "lld-link")

    def test_standalone_sourcing_invokes_uname_once_and_falls_back_to_os(self):
        # Standalone sourcing invokes uname once.
        standalone_vals, standalone_calls = self._run_cargo_env_with_counting_uname(
            "bin_standalone_win",
            uname_script="printf 'MINGW64_NT-10.0\\n'",
        )
        self.assertEqual(standalone_calls, 1)
        self.assertEqual(standalone_vals["LINKER"], "lld-link")

        # Failing uname falls back to OS=Windows_NT.
        fail_vals, fail_calls = self._run_cargo_env_with_counting_uname(
            "bin_standalone_fail",
            uname_script="exit 1",
            extra_env={"OS": "Windows_NT"},
        )
        self.assertEqual(fail_calls, 1)
        self.assertEqual(fail_vals["LINKER"], "lld-link")

        # Empty uname output also falls back to OS=Windows_NT.
        empty_vals, empty_calls = self._run_cargo_env_with_counting_uname(
            "bin_standalone_empty",
            uname_script="exit 0",
            extra_env={"OS": "Windows_NT"},
        )
        self.assertEqual(empty_calls, 1)
        self.assertEqual(empty_vals["LINKER"], "lld-link")
