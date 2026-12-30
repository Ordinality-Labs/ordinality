"""Hook launcher environment isolation and cargo-env.sh tests."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        NOOP_STUB_MARKER,
        NOOP_UNITTEST_FAIL_STUB,
        NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER,
        ROOT,
        git,
        link_tool,
        posix_arg_log_stub,
        posix_exit_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        GitHooksTestBase,
        NOOP_STUB_MARKER,
        NOOP_UNITTEST_FAIL_STUB,
        NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER,
        ROOT,
        git,
        link_tool,
        posix_arg_log_stub,
        posix_exit_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )


class CargoEnvConfigTest(GitHooksTestBase):
    @unittest.skipIf(sys.platform == "win32", "Git for Windows sh prefers /usr/bin/uname over the fake Linux uname on PATH; Linux CI covers this")
    def test_cargo_env_exports_linux_split_debuginfo_defaults_and_respects_overrides(self):
        cargo_config = tomllib.loads((ROOT / ".cargo" / "config.toml").read_text(encoding="utf-8"))
        targets = cargo_config.get("target", {})
        self.assertEqual(
            targets.get('cfg(target_os = "linux")', {}).get("rustflags"),
            ["-C", "split-debuginfo=unpacked"],
        )
        self.assertEqual(
            targets.get("x86_64-unknown-linux-gnu", {}).get("linker"),
            ".cargo/linux-x86_64-linker.sh",
        )
        self.assertEqual(
            targets.get("x86_64-unknown-linux-gnu", {}).get("rustflags"),
            ["-C", "link-arg=-Wl,-z,pack-relative-relocs"],
        )
        self.assertEqual(
            targets.get("aarch64-unknown-linux-gnu", {}).get("rustflags"),
            ["-C", "link-arg=-Wl,-z,pack-relative-relocs"],
        )

        cargo_env = ROOT / "scripts" / "cargo-env.sh"
        probe_dir = self.tmp_root / "cargo_env_bin"
        probe_dir.mkdir()
        write_executable(
            probe_dir / "uname",
            "#!/bin/sh\nif [ \"$1\" = \"-m\" ]; then echo x86_64; else echo Linux; fi\n",
        )
        # Put a stub mold on PATH to prove cargo-env.sh no longer exports mold RUSTFLAGS.
        write_executable(probe_dir / "mold", "#!/bin/sh\nexit 0\n")
        base_env = os.environ.copy()
        base_env["PATH"] = str(probe_dir)
        base_env.pop("CARGO_PROFILE_DEV_SPLIT_DEBUGINFO", None)
        base_env.pop("CARGO_PROFILE_TEST_SPLIT_DEBUGINFO", None)
        base_env.pop("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", None)

        cmd = (
            f'. "{shell_path(cargo_env)}" && '
            'printf "DEV=%s\\nTEST=%s\\nRUSTFLAGS=%s\\n" '
            '"${CARGO_PROFILE_DEV_SPLIT_DEBUGINFO-<unset>}" '
            '"${CARGO_PROFILE_TEST_SPLIT_DEBUGINFO-<unset>}" '
            '"${CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS-<unset>}"'
        )
        default_res = subprocess.run(
            [self.sh, "-c", cmd],
            env=base_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(default_res.returncode, 0, default_res.stdout + default_res.stderr)
        self.assertEqual(default_res.stdout, "DEV=<unset>\nTEST=<unset>\nRUSTFLAGS=<unset>\n")

        override_env = base_env.copy()
        override_env["CARGO_PROFILE_DEV_SPLIT_DEBUGINFO"] = "off"
        override_env["CARGO_PROFILE_TEST_SPLIT_DEBUGINFO"] = "packed"
        override_res = subprocess.run(
            [self.sh, "-c", cmd],
            env=override_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(override_res.returncode, 0, override_res.stdout + override_res.stderr)
        self.assertEqual(override_res.stdout, "DEV=off\nTEST=packed\nRUSTFLAGS=<unset>\n")

    @unittest.skipIf(sys.platform == "win32", "Linux x86-64 linker wrapper requires POSIX sh")
    def test_linux_x86_64_linker_wrapper_selects_mold_lld_or_default_cc(self):
        wrapper = ROOT / ".cargo" / "linux-x86_64-linker.sh"
        self.assertTrue(wrapper.is_file(), f"missing linker wrapper {wrapper}")
        self.assertTrue(os.access(wrapper, os.X_OK), f"linker wrapper must be executable: {wrapper}")

        def run_wrapper(case_name, *, with_mold=False, with_lld=False, cc_script=None, extra_env=None):
            bin_dir = self.tmp_root / f"linker_{case_name}"
            bin_dir.mkdir(parents=True, exist_ok=True)
            log_file = bin_dir / "invocations.log"
            if cc_script is None:
                cc_script = (
                    "#!/bin/sh\n"
                    f'printf "%s\\n" "$*" >> "{shell_path(log_file)}"\n'
                    "exit 0\n"
                )
            write_executable(bin_dir / "cc", cc_script)
            if with_mold:
                write_executable(bin_dir / "mold", "#!/bin/sh\nexit 0\n")
            if with_lld:
                write_executable(bin_dir / "ld.lld", "#!/bin/sh\nexit 0\n")
            env = {"PATH": str(bin_dir)}
            if extra_env:
                env.update(extra_env)
            res = subprocess.run(
                [str(wrapper), "-o", "out.bin", "main.o"],
                env=env,
                capture_output=True,
                text=True,
            )
            calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
            return res, calls

        # 1. Uses mold when available and supported.
        res, calls = run_wrapper("mold", with_mold=True, with_lld=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, ["-fuse-ld=mold -o out.bin main.o"])

        # 2. Respects ORD_DISABLE_MOLD=1 opt-out and falls back to lld.
        res, calls = run_wrapper(
            "opt_out_lld",
            with_mold=True,
            with_lld=True,
            extra_env={"ORD_DISABLE_MOLD": "1"},
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, ["-fuse-ld=lld -o out.bin main.o"])

        # 3. Falls back to lld when mold is absent.
        res, calls = run_wrapper("lld_only", with_mold=False, with_lld=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, ["-fuse-ld=lld -o out.bin main.o"])

        # 4. Falls back to default cc when neither mold nor ld.lld is available.
        res, calls = run_wrapper("cc_only", with_mold=False, with_lld=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(calls, ["-o out.bin main.o"])

        # 5. Falls back to lld when driver rejects -fuse-ld=mold (e.g. unpatched GCC 11).
        gcc11_log = self.tmp_root / "linker_gcc11" / "invocations.log"
        gcc11_cc = (
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{shell_path(gcc11_log)}"\n'
            'if [ "${1:-}" = "-fuse-ld=mold" ]; then\n'
            '  printf "cc: error: unrecognized argument in option \'-fuse-ld=mold\'\\n" >&2\n'
            "  exit 1\n"
            "fi\n"
            "exit 0\n"
        )
        res, calls = run_wrapper("gcc11", with_mold=True, with_lld=True, cc_script=gcc11_cc)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(
            calls,
            [
                "-fuse-ld=mold -o out.bin main.o",
                "-fuse-ld=mold -Wl,--version",
                "-fuse-ld=lld -o out.bin main.o",
            ],
        )

        # 6. Preserves genuine link errors without re-linking under lld.
        real_err_log = self.tmp_root / "linker_real_err" / "invocations.log"
        real_err_cc = (
            "#!/bin/sh\n"
            f'printf "%s\\n" "$*" >> "{shell_path(real_err_log)}"\n'
            'if [ "${2:-}" = "-Wl,--version" ]; then\n'
            '  printf "mold 3.0.0\\n"\n'
            "  exit 0\n"
            "fi\n"
            'printf "mold: error: undefined symbol: missing_fn\\n" >&2\n'
            "exit 2\n"
        )
        res, calls = run_wrapper("real_err", with_mold=True, with_lld=True, cc_script=real_err_cc)
        self.assertEqual(res.returncode, 2)
        self.assertIn("undefined symbol: missing_fn", res.stderr)
        self.assertEqual(
            calls,
            [
                "-fuse-ld=mold -o out.bin main.o",
                "-fuse-ld=mold -Wl,--version",
            ],
        )


class PrePushLauncherTest(unittest.TestCase):
    def extract_shell_function(self, function_name, hook_name="pre-push"):
        hook_text = (ROOT / ".githooks" / hook_name).read_text(encoding="utf-8")
        pattern = rf"^{function_name}\(\) \{{.*?\n\}}"
        match = re.search(pattern, hook_text, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(match, f"missing shell function {hook_name}:{function_name}")
        return match.group(0)

    def extract_python_snippet(self, function_name, hook_name="pre-push"):
        func_body = self.extract_shell_function(function_name, hook_name=hook_name)
        match = re.search(r"-c '([^']+)'", func_body, re.DOTALL)
        self.assertIsNotNone(match, f"missing python snippet for {hook_name}:{function_name}")
        return match.group(1)

    def _run_shell_launcher(self, shell_bin, hook_name, func_name, args, env):
        helper_def = self.extract_shell_function("_exec_without_hook_git_environment", hook_name=hook_name)
        func_def = self.extract_shell_function(func_name, hook_name=hook_name)
        script = f"set -eu\n{helper_def}\n{func_def}\n{func_name} \"$@\"\n"
        return subprocess.run(
            [shell_bin, "-c", script, "hook-launcher-test", *args],
            env=env,
            capture_output=True,
            text=True,
        )

    def _write_child_script(self, temp_dir):
        child_script = Path(temp_dir) / "child.py"
        child_script.write_text(
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "time.sleep(0.02)\n"
            "leaked = sorted(k for k in os.environ if k.startswith('GIT_'))\n"
            "payload = {'leaked': leaked, 'args': sys.argv[2:]}\n"
            "Path(sys.argv[1]).write_text(json.dumps(payload), encoding='utf-8')\n"
            "print('child-stdout-line')\n"
            "print('child-stderr-line', file=sys.stderr)\n"
            "sys.exit(42)\n",
            encoding="utf-8",
        )
        return child_script

    def _git_polluted_env(self, temp_dir):
        env = os.environ.copy()
        env["GIT_DIR"] = str(Path(temp_dir) / "fake.git")
        env["GIT_WORK_TREE"] = str(temp_dir)
        env["GIT_INDEX_FILE"] = str(Path(temp_dir) / "fake.index")
        env["MULTILINE_NON_GIT"] = "line1\nexport GIT_FAKE=1\n*"
        return env

    def _git_clean_env(self):
        return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def test_pre_push_launchers_block_strip_git_env_and_propagate_exit_code(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test hook launchers")
        shells = [sh_bin]
        bash_bin = shutil.which("bash")
        if bash_bin and os.name != "nt":
            shells.append(bash_bin)

        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "finished.txt"
            child_script = self._write_child_script(temp)

            for shell_bin in shells:
                for env_name, env in (
                    ("polluted", self._git_polluted_env(temp)),
                    ("clean", self._git_clean_env()),
                ):
                    for func_name, launcher_args in (
                        (
                            "without_hook_git_environment",
                            [sys.executable, str(child_script), str(marker), "-m", "unittest"],
                        ),
                        (
                            "without_hook_git_environment_command",
                            [
                                "not-a-python-binary" if os.name != "nt" else sys.executable,
                                sys.executable,
                                str(child_script),
                                str(marker),
                                "-m",
                                "unittest",
                            ],
                        ),
                    ):
                        with self.subTest(shell=Path(shell_bin).name, env=env_name, function=func_name):
                            if marker.exists():
                                marker.unlink()
                            result = self._run_shell_launcher(
                                shell_bin, "pre-push", func_name, launcher_args, env
                            )
                            self.assertTrue(marker.exists(), "launcher returned before child finished")
                            self.assertEqual(
                                marker.read_text(encoding="utf-8"),
                                '{"leaked": [], "args": ["-m", "unittest"]}',
                            )
                            self.assertIn("child-stdout-line", result.stdout)
                            self.assertIn("child-stderr-line", result.stderr)
                            self.assertEqual(result.returncode, 42, result.stdout + result.stderr)

    def test_pre_commit_launcher_blocks_strips_git_env_and_propagates_exit_code(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test hook launchers")
        shells = [sh_bin]
        bash_bin = shutil.which("bash")
        if bash_bin and os.name != "nt":
            shells.append(bash_bin)

        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "finished.txt"
            child_script = self._write_child_script(temp)
            forwarded = ["-m", "unittest", "discover", "-s", "scripts/automation"]
            for shell_bin in shells:
                for env_name, env in (
                    ("polluted", self._git_polluted_env(temp)),
                    ("clean", self._git_clean_env()),
                ):
                    with self.subTest(shell=Path(shell_bin).name, env=env_name):
                        if marker.exists():
                            marker.unlink()
                        result = self._run_shell_launcher(
                            shell_bin,
                            "pre-commit",
                            "without_hook_git_environment",
                            [sys.executable, str(child_script), str(marker), *forwarded],
                            env,
                        )
                        self.assertTrue(marker.exists(), "launcher returned before child finished")
                        self.assertEqual(
                            marker.read_text(encoding="utf-8"),
                            '{"leaked": [], "args": ["-m", "unittest", "discover", "-s", "scripts/automation"]}',
                        )
                        self.assertIn("child-stdout-line", result.stdout)
                        self.assertIn("child-stderr-line", result.stderr)
                        self.assertEqual(result.returncode, 42, result.stdout + result.stderr)

    def test_hook_launchers_windows_branch_uses_subprocess_run_and_propagates_exit_code(self):
        windows_harness = (
            "import os, subprocess, sys\n"
            "snippet = sys.argv[1]\n"
            "sys.argv = ['-c', *sys.argv[2:]]\n"
            "os.name = 'nt'\n"
            "def _forbid_execvp(*_args, **_kwargs):\n"
            "    raise AssertionError('os.execvp must not be called when os.name == \"nt\"')\n"
            "os.execvp = _forbid_execvp\n"
            "exec(compile(snippet, '<hook-launcher>', 'exec'), {})\n"
        )
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "finished.txt"
            child_script = self._write_child_script(temp)
            env = self._git_polluted_env(temp)

            cases = (
                ("pre-commit", "without_hook_git_environment", []),
                ("pre-push", "without_hook_git_environment", []),
                ("pre-push", "without_hook_git_environment_command", ["hook-environment-launcher"]),
            )
            for hook_name, func_name, extra_args in cases:
                with self.subTest(hook=hook_name, function=func_name, mode="python_snippet"):
                    if marker.exists():
                        marker.unlink()
                    snippet = self.extract_python_snippet(func_name, hook_name=hook_name)
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-c",
                            windows_harness,
                            snippet,
                            *extra_args,
                            sys.executable,
                            str(child_script),
                            str(marker),
                            "-m",
                            "unittest",
                        ],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertTrue(
                        marker.exists(),
                        f"{hook_name}:{func_name} Windows branch returned before child finished",
                    )
                    self.assertEqual(
                        marker.read_text(encoding="utf-8"),
                        '{"leaked": [], "args": ["-m", "unittest"]}',
                    )
                    self.assertIn("child-stdout-line", result.stdout)
                    self.assertIn("child-stderr-line", result.stderr)
                    self.assertEqual(result.returncode, 42, result.stdout + result.stderr)

            sh_bin = shutil.which("sh")
            if sh_bin:
                win_env = self._git_polluted_env(temp)
                win_env["OS"] = "Windows_NT"
                for hook_name, func_name, launcher_args in (
                    (
                        "pre-commit",
                        "without_hook_git_environment",
                        [sys.executable, str(child_script), str(marker), "-m", "unittest"],
                    ),
                    (
                        "pre-push",
                        "without_hook_git_environment",
                        [sys.executable, str(child_script), str(marker), "-m", "unittest"],
                    ),
                    (
                        "pre-push",
                        "without_hook_git_environment_command",
                        [sys.executable, sys.executable, str(child_script), str(marker), "-m", "unittest"],
                    ),
                ):
                    with self.subTest(hook=hook_name, function=func_name, mode="shell_windows_dispatch"):
                        if marker.exists():
                            marker.unlink()
                        result = self._run_shell_launcher(
                            sh_bin, hook_name, func_name, launcher_args, win_env
                        )
                        self.assertTrue(
                            marker.exists(),
                            f"{hook_name}:{func_name} Windows dispatch returned before child finished",
                        )
                        self.assertEqual(
                            marker.read_text(encoding="utf-8"),
                            '{"leaked": [], "args": ["-m", "unittest"]}',
                        )
                        self.assertIn("child-stdout-line", result.stdout)
                        self.assertIn("child-stderr-line", result.stderr)
                        self.assertEqual(result.returncode, 42, result.stdout + result.stderr)

    @unittest.skipIf(os.name == "nt", "python3_noop_shim_script is a POSIX sh wrapper")
    def test_python3_noop_shim_short_circuits_stub_unittest_discover_and_falls_through(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test python3_noop_shim_script")
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            fake_python = tmp_root / "fake_python"
            write_executable(fake_python, "#!/bin/sh\nprintf 'FELL_THROUGH:%s\\n' \"$*\"\nexit 99\n")
            shim = tmp_root / "python3"
            shim_content = python3_noop_shim_script().replace(
                shell_path(sys.executable),
                shell_path(fake_python),
            )
            write_executable(shim, shim_content)

            def run_shim(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sh_bin, str(shim), *args],
                    cwd=tmp_root,
                    env=env,
                    capture_output=True,
                    text=True,
                )

            # Pure NOOP_STUB_MARKER and NOOP_UNITTEST_STUB files short-circuit without invoking CPython.
            stub_dir = tmp_root / "stub_suite"
            write_text(stub_dir / "test_pure.py", f"{NOOP_STUB_MARKER}\n\n")
            write_text(stub_dir / "test_unit.py", NOOP_UNITTEST_STUB)
            res_default = run_shim("-m", "unittest", "discover", "-s", str(stub_dir))
            self.assertEqual(res_default.returncode, 0, res_default.stdout + res_default.stderr)
            self.assertEqual(res_default.stdout, "")

            res_pattern = run_shim("-m", "unittest", "discover", "-s", str(stub_dir), "-p", "test_*.py")
            self.assertEqual(res_pattern.returncode, 0, res_pattern.stdout + res_pattern.stderr)
            self.assertEqual(res_pattern.stdout, "")

            # Real/failing test file falls through to CPython.
            real_dir = tmp_root / "real_suite"
            write_text(real_dir / "test_stub.py", NOOP_UNITTEST_STUB)
            write_text(real_dir / "test_real.py", "import unittest\n")
            res_real = run_shim("-m", "unittest", "discover", "-s", str(real_dir), "-p", "test_*.py")
            self.assertEqual(res_real.returncode, 99, res_real.stdout + res_real.stderr)
            self.assertIn("FELL_THROUGH:-m unittest discover", res_real.stdout)

            # Appended code after NOOP_STUB_MARKER falls through to CPython.
            appended_dir = tmp_root / "appended_suite"
            write_text(appended_dir / "test_appended.py", f"{NOOP_UNITTEST_STUB}raise SystemExit(1)\n")
            res_appended = run_shim("-m", "unittest", "discover", "-s", str(appended_dir), "-p", "test_*.py")
            self.assertEqual(res_appended.returncode, 99, res_appended.stdout + res_appended.stderr)

            # Non-existent start directory and subpackage with __init__.py fall through to CPython.
            res_missing = run_shim("-m", "unittest", "discover", "-s", str(tmp_root / "missing_dir"))
            self.assertEqual(res_missing.returncode, 99, res_missing.stdout + res_missing.stderr)

            subpkg_dir = tmp_root / "subpkg_suite"
            write_text(subpkg_dir / "test_ok.py", NOOP_UNITTEST_STUB)
            write_text(subpkg_dir / "nested" / "__init__.py", "")
            res_subpkg = run_shim("-m", "unittest", "discover", "-s", str(subpkg_dir), "-p", "test_*.py")
            self.assertEqual(res_subpkg.returncode, 99, res_subpkg.stdout + res_subpkg.stderr)

            # NOOP_UNITTEST_FAIL_STUB short-circuits with exit 1 without invoking CPython.
            fail_suite_dir = tmp_root / "fail_stub_suite"
            write_text(fail_suite_dir / "test_fail.py", NOOP_UNITTEST_FAIL_STUB)
            res_fail_suite = run_shim("-m", "unittest", "discover", "-s", str(fail_suite_dir), "-p", "test_*.py")
            self.assertEqual(res_fail_suite.returncode, 1, res_fail_suite.stdout + res_fail_suite.stderr)
            self.assertNotIn("FELL_THROUGH", res_fail_suite.stdout)

            # Marked POSIX arg-logging and exit-code stubs short-circuit without invoking CPython.
            args_log = tmp_root / "shim_args.log"
            arg_stub = tmp_root / "arg_stub.py"
            write_text(arg_stub, posix_arg_log_stub("SHIM_TEST_ARGS_LOG"))
            env_base = dict(os.environ, SHIM_TEST_ARGS_LOG=str(args_log))
            res_arg = run_shim(str(arg_stub), "--rev-range", "abc..def", env=env_base)
            self.assertEqual(res_arg.returncode, 0, res_arg.stdout + res_arg.stderr)
            self.assertEqual(args_log.read_text(encoding="utf-8").splitlines(), ['["--rev-range", "abc..def"]'])

            exit_stub = tmp_root / "exit_stub.py"
            write_text(
                exit_stub,
                posix_exit_stub(exit_code=7, exit_env="SHIM_TEST_RC", stdout="hello-out", stderr="hello-err"),
            )
            res_default_rc = run_shim(str(exit_stub), env=env_base)
            self.assertEqual(res_default_rc.returncode, 7)
            self.assertEqual(res_default_rc.stdout.strip(), "hello-out")
            self.assertEqual(res_default_rc.stderr.strip(), "hello-err")

            res_env_rc = run_shim(str(exit_stub), env=dict(env_base, SHIM_TEST_RC="0"))
            self.assertEqual(res_env_rc.returncode, 0)
            self.assertNotIn("FELL_THROUGH", res_env_rc.stdout)

            # Unmarked scripts and malformed marked stubs still fall through to CPython.
            unmarked = tmp_root / "real_script.py"
            write_text(unmarked, "print('real')\n")
            res_unmarked = run_shim(str(unmarked), env=env_base)
            self.assertEqual(res_unmarked.returncode, 99)
            self.assertIn("FELL_THROUGH:", res_unmarked.stdout)

            bad_directive = tmp_root / "bad_stub.py"
            write_text(bad_directive, f"{POSIX_SHIM_STUB_MARKER}\n# unknown-key: value\nraise SystemExit(0)\n")
            res_bad = run_shim(str(bad_directive), env=env_base)
            self.assertEqual(res_bad.returncode, 99)
            self.assertIn("FELL_THROUGH:", res_bad.stdout)

            # Verify sleep_seconds + log_env_var + arg logging together in POSIX shim AND direct CPython (Windows parity).
            combo_stub = tmp_root / "combo_stub.py"
            write_text(
                combo_stub,
                posix_exit_stub(
                    exit_code=0,
                    exit_env="TEST_COMBO_RC",
                    stdout="combo-out",
                    stderr="combo-err",
                    log_env="TEST_COMBO_ARGS",
                    sleep_seconds="0.01",
                    log_env_var=("TEST_COMBO_VAR_LOG", "idx", "TEST_COMBO_VAL"),
                ),
            )
            for mode in ("shim", "cpython"):
                c_args = tmp_root / f"combo_args_{mode}.log"
                c_vars = tmp_root / f"combo_vars_{mode}.log"
                c_env = dict(
                    env_base,
                    TEST_COMBO_RC="4",
                    TEST_COMBO_ARGS=str(c_args),
                    TEST_COMBO_VAR_LOG=str(c_vars),
                    TEST_COMBO_VAL="val/with space",
                )
                if mode == "shim":
                    res_c = run_shim(str(combo_stub), "--flag", 'a "b"', env=c_env)
                else:
                    res_c = subprocess.run(
                        [sys.executable, str(combo_stub), "--flag", 'a "b"'],
                        env=c_env,
                        capture_output=True,
                        text=True,
                    )
                self.assertEqual(res_c.returncode, 4, f"{mode}: {res_c.stdout}{res_c.stderr}")
                self.assertEqual(res_c.stdout.strip(), "combo-out")
                self.assertEqual(res_c.stderr.strip(), "combo-err")
                self.assertEqual(json.loads(c_args.read_text(encoding="utf-8").strip()), ["--flag", 'a "b"'])
                self.assertEqual(c_vars.read_text(encoding="utf-8").strip(), "idx:val/with space")

    @unittest.skipIf(os.name == "nt", "POSIX mktemp/rm PATH isolation test runs on POSIX hosts")
    def test_hook_tempfile_helpers_prefer_posix_mktemp_rm_and_fall_back_to_python(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test hook tempfile helpers")
        mk_fn = self.extract_shell_function("make_pre_push_tmp_file", hook_name="pre-push")
        terminate_fn = self.extract_shell_function("terminate_bg_pids", hook_name="pre-push")
        clean_push_fn = self.extract_shell_function("cleanup_pre_push_tmp", hook_name="pre-push")
        clean_commit_fn = self.extract_shell_function("cleanup_pre_commit_tmp", hook_name="pre-commit")

        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            # 1. With mktemp and rm on PATH, neither pre-push nor pre-commit invokes python_bin.
            posix_bin = tmp_root / "posix_bin"
            posix_bin.mkdir()
            for tool in ("mktemp", "rm", "tr"):
                found = shutil.which(tool)
                self.assertIsNotNone(found, f"missing required tool {tool}")
                link_tool(found, posix_bin / tool)
            fail_py = tmp_root / "fail_python"
            write_executable(fail_py, "#!/bin/sh\necho 'python should not run' >&2\nexit 99\n")

            posix_script = (
                "set -eu\n"
                f'python_bin="{shell_path(fail_py)}"\n'
                'pre_push_bg_pids="" pre_push_tmp="" pre_commit_bg_pids="" pre_commit_tmp=""\n'
                f"{mk_fn}\n{terminate_fn}\n{clean_push_fn}\n{clean_commit_fn}\n"
                'deps_metadata_json="$(make_pre_push_tmp_file "ord-pre-push-metadata-")"\n'
                'worker_changed_files_file="$(make_pre_push_tmp_file "ord-pre-push-changed-")"\n'
                'printf "META=%s\\nCHANGED=%s\\n" "$deps_metadata_json" "$worker_changed_files_file"\n'
                'test -f "$deps_metadata_json" && test -f "$worker_changed_files_file"\n'
                'p_meta="$deps_metadata_json" p_chg="$worker_changed_files_file"\n'
                "cleanup_pre_push_tmp\n"
                'test ! -e "$p_meta" && test ! -e "$p_chg"\n'
                'deps_metadata_json="$(make_pre_push_tmp_file "ord-pre-commit-metadata-")"\n'
                'p_pc="$deps_metadata_json"\n'
                'test -f "$p_pc"\n'
                "cleanup_pre_commit_tmp\n"
                'test ! -e "$p_pc"\n'
            )
            posix_res = subprocess.run(
                [sh_bin, "-c", posix_script],
                env={"PATH": str(posix_bin), "TMPDIR": str(tmp_root)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(posix_res.returncode, 0, posix_res.stdout + posix_res.stderr)
            self.assertIn("ord-pre-push-metadata-", posix_res.stdout)
            self.assertIn("ord-pre-push-changed-", posix_res.stdout)

            # 2. Without mktemp and rm on PATH, both creation and cleanup fall back to python_bin.
            fallback_bin = tmp_root / "fallback_bin"
            fallback_bin.mkdir()
            tr_bin = shutil.which("tr")
            self.assertIsNotNone(tr_bin)
            link_tool(tr_bin, fallback_bin / "tr")

            fallback_script = (
                "set -eu\n"
                f'python_bin="{shell_path(sys.executable)}"\n'
                'pre_push_bg_pids="" pre_push_tmp="" pre_commit_bg_pids="" pre_commit_tmp=""\n'
                f"{mk_fn}\n{terminate_fn}\n{clean_push_fn}\n{clean_commit_fn}\n"
                'deps_metadata_json="$(make_pre_push_tmp_file "ord-pre-push-metadata-")"\n'
                'worker_changed_files_file="$(make_pre_push_tmp_file "ord-pre-push-changed-")"\n'
                'printf "META=%s\\nCHANGED=%s\\n" "$deps_metadata_json" "$worker_changed_files_file"\n'
                'test -f "$deps_metadata_json" && test -f "$worker_changed_files_file"\n'
                'p_meta="$deps_metadata_json" p_chg="$worker_changed_files_file"\n'
                "cleanup_pre_push_tmp\n"
                'test ! -e "$p_meta" && test ! -e "$p_chg"\n'
                'deps_metadata_json="$(make_pre_push_tmp_file "ord-pre-commit-metadata-")"\n'
                'p_pc="$deps_metadata_json"\n'
                'test -f "$p_pc"\n'
                "cleanup_pre_commit_tmp\n"
                'test ! -e "$p_pc"\n'
            )
            fallback_res = subprocess.run(
                [sh_bin, "-c", fallback_script],
                env={"PATH": str(fallback_bin), "TMPDIR": str(tmp_root)},
                capture_output=True,
                text=True,
            )
            self.assertEqual(fallback_res.returncode, 0, fallback_res.stdout + fallback_res.stderr)
            self.assertIn("ord-pre-push-metadata-", fallback_res.stdout)
            self.assertIn("ord-pre-push-changed-", fallback_res.stdout)


class HookUnameCacheTest(GitHooksTestBase):
    def _write_counting_uname(self, bin_dir, count_file, value):
        write_executable(
            bin_dir / "uname",
            "#!/bin/sh\n"
            f'printf "1\\n" >> "{shell_path(count_file)}"\n'
            f"printf '{value}\\n'\n",
        )
        write_text(self.tmp_root / "uname_value", f"{value}\n")

    def _uname_count(self, count_file):
        return len(count_file.read_text(encoding="utf-8").splitlines()) if count_file.exists() else 0

    @unittest.skipIf(os.name == "nt", "Git for Windows sh prefers /usr/bin/uname over PATH stub; POSIX CI covers counting stub")
    def test_pre_commit_invokes_uname_at_most_once_and_keeps_cache_unexported(self):
        self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\n"
            'printf "%s|exported=%s\\n" "$*" "${hook_host_uname_s-<unset>}" >> "$HOOK_TEST_CARGO_LOG"\n'
            "exit 0\n",
        )

        # Linux host: scripts/check.sh triggers automation, cargo-env.sh, and cargo clippy.
        linux_count = self.tmp_root / "pc_linux_uname.log"
        self._write_counting_uname(bin_dir, linux_count, "Linux")
        cargo_log = self.tmp_root / "pc_linux_cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, hook_host_uname_s="STALE_VALUE")
        write_text(self.repo / "scripts" / "check.sh", "#!/usr/bin/env bash\n# linux edit\n")
        git(self.repo, "add", "scripts/check.sh")
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self._uname_count(linux_count), 1)
        cargo_out = cargo_log.read_text(encoding="utf-8")
        self.assertIn("clippy", cargo_out)
        self.assertIn("exported=<unset>", cargo_out)

        # Windows host: scripts/check.ps1 triggers automation, cargo-env.sh, and cargo clippy.
        git(self.repo, "reset", "HEAD", "scripts/check.sh")
        write_text(self.repo / "scripts" / "check.ps1", "# windows edit\n")
        git(self.repo, "add", "scripts/check.ps1")
        win_count = self.tmp_root / "pc_win_uname.log"
        self._write_counting_uname(bin_dir, win_count, "MINGW64_NT-10.0")
        cargo_log = self.tmp_root / "pc_win_cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, hook_host_uname_s="STALE_VALUE")
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self._uname_count(win_count), 1)
        cargo_out = cargo_log.read_text(encoding="utf-8")
        self.assertIn("clippy", cargo_out)
        self.assertIn("exported=<unset>", cargo_out)

    @unittest.skipIf(os.name == "nt", "Git for Windows sh prefers /usr/bin/uname over PATH stub; POSIX CI covers counting stub")
    def test_pre_push_invokes_uname_at_most_once_across_worker_and_full_modes(self):
        base_sha = self.init_hook_repo()
        bin_dir = self.tmp_root / "pp_uname_bin"
        bin_dir.mkdir()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\n"
            'printf "pwsh:%s|exported=%s\\n" "$*" "${hook_host_uname_s-<unset>}" >> "$HOOK_TEST_CHECK_LOG"\n'
            "exit 0\n",
        )
        write_text(self.repo / "scripts" / "check.ps1", "# windows check edit\n")
        git(self.repo, "add", "scripts/check.ps1")
        git(self.repo, "commit", "-m", "edit check.ps1")
        ps1_sha = git(self.repo, "rev-parse", "HEAD")

        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\n"
            'printf "sh:%s|exported=%s\\n" "$*" "${hook_host_uname_s-<unset>}" >> "$HOOK_TEST_CHECK_LOG"\n',
        )
        git(self.repo, "add", "scripts/check.sh")
        git(self.repo, "commit", "-m", "edit check.sh")
        sh_sha = git(self.repo, "rev-parse", "HEAD")

        cases = (
            ("linux_worker", "Linux", f"refs/heads/main {sh_sha} refs/heads/main {ps1_sha}\n", {}, "sh:--worker --workspace|exported=<unset>"),
            ("linux_full", "Linux", f"refs/heads/main {sh_sha} refs/heads/main {ps1_sha}\n", {"ORD_FULL_PREPUSH": "1"}, "sh:|exported=<unset>"),
            ("win_worker", "MINGW64_NT-10.0", f"refs/heads/main {ps1_sha} refs/heads/main {base_sha}\n", {}, "pwsh:scripts/check.ps1 -Worker --workspace|exported=<unset>"),
            ("win_full", "MINGW64_NT-10.0", f"refs/heads/main {ps1_sha} refs/heads/main {base_sha}\n", {"ORD_FULL_PREPUSH": "1"}, "pwsh:scripts/check.ps1|exported=<unset>"),
        )
        for name, uname_val, ref_line, extra, expected in cases:
            with self.subTest(case=name):
                count_file = self.tmp_root / f"pp_{name}_uname.log"
                check_log = self.tmp_root / f"pp_{name}_check.log"
                self._write_counting_uname(bin_dir, count_file, uname_val)
                env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log, hook_host_uname_s="STALE_VALUE", **extra)
                res = self.run_hook(".githooks/pre-push", env, ref_line)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual(self._uname_count(count_file), 1)
                self.assertIn(expected, check_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
