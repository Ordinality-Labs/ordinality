"""POSIX python3 no-op shim tests shared by test_githooks_launcher_env.py."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        NOOP_STUB_MARKER,
        NOOP_UNITTEST_FAIL_STUB,
        NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER,
        posix_arg_log_stub,
        posix_exit_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        NOOP_STUB_MARKER,
        NOOP_UNITTEST_FAIL_STUB,
        NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER,
        posix_arg_log_stub,
        posix_exit_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )


class PosixShimLauncherMixin:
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
