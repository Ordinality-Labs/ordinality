"""Tests for marker-backed POSIX shims in `python3_noop_shim_script`."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        POSIX_STUB_MARKER,
        posix_arg_log_stub,
        posix_guard_stub,
        posix_unittest_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        POSIX_STUB_MARKER,
        posix_arg_log_stub,
        posix_guard_stub,
        posix_unittest_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )


class GitHooksPosixShimTestMixin:
    @unittest.skipIf(os.name == "nt", "python3_noop_shim_script is a POSIX sh wrapper")
    def test_python3_noop_shim_short_circuits_marked_posix_stubs_and_falls_through(self):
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

            def run_shim(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sh_bin, str(shim), *args],
                    cwd=tmp_root,
                    capture_output=True,
                    text=True,
                )

            # Marker-backed POSIX arg-logging stub short-circuits without invoking CPython.
            args_log = tmp_root / "args.log"
            arg_stub = tmp_root / "arg_stub.py"
            write_text(arg_stub, posix_arg_log_stub("TEST_SHIM_ARGS_LOG"))
            env_args = dict(os.environ, TEST_SHIM_ARGS_LOG=str(args_log))
            res_args = subprocess.run(
                [sh_bin, str(shim), str(arg_stub), "--strict-baseline", "--rev-range", "aaa..bbb"],
                cwd=tmp_root,
                env=env_args,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_args.returncode, 0, res_args.stdout + res_args.stderr)
            self.assertEqual(res_args.stdout, "")
            self.assertEqual(
                args_log.read_text(encoding="utf-8").splitlines(),
                ['["--strict-baseline", "--rev-range", "aaa..bbb"]'],
            )
            # Exotic quotes in args fall through to CPython for exact JSON escaping.
            res_quote = subprocess.run(
                [sh_bin, str(shim), str(arg_stub), 'has"quote'],
                cwd=tmp_root,
                env=env_args,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_quote.returncode, 99, res_quote.stdout + res_quote.stderr)
            self.assertIn("FELL_THROUGH:", res_quote.stdout)

            # Marker-backed POSIX guard stub handles exit codes, stdout, and stderr without CPython.
            guard_stub = tmp_root / "guard_stub.py"
            write_text(
                guard_stub,
                posix_guard_stub(stdout="guard-ok", rc_env="TEST_GUARD_RC", stderr_on_fail="guard-err"),
            )
            res_g_ok = subprocess.run(
                [sh_bin, str(shim), str(guard_stub)],
                cwd=tmp_root,
                env=dict(os.environ, TEST_GUARD_RC="0"),
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_g_ok.returncode, 0, res_g_ok.stdout + res_g_ok.stderr)
            self.assertEqual(res_g_ok.stdout.strip(), "guard-ok")
            res_g_fail = subprocess.run(
                [sh_bin, str(shim), str(guard_stub)],
                cwd=tmp_root,
                env=dict(os.environ, TEST_GUARD_RC="7"),
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_g_fail.returncode, 7, res_g_fail.stdout + res_g_fail.stderr)
            self.assertIn("guard-err", res_g_fail.stderr)

            # Marker-backed POSIX unittest stub short-circuits both direct and discover invocations.
            unit_dir = tmp_root / "posix_unit_suite"
            unit_file = unit_dir / "test_posix.py"
            write_text(unit_file, posix_unittest_stub(rc_env="TEST_UNIT_RC", fail_message="unit-boom"))
            res_u_ok = subprocess.run(
                [sh_bin, str(shim), "-m", "unittest", str(unit_file)],
                cwd=tmp_root,
                env=dict(os.environ, TEST_UNIT_RC="0"),
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_u_ok.returncode, 0, res_u_ok.stdout + res_u_ok.stderr)
            res_u_fail = subprocess.run(
                [sh_bin, str(shim), "-m", "unittest", "discover", "-s", str(unit_dir), "-p", "test_*.py"],
                cwd=tmp_root,
                env=dict(os.environ, TEST_UNIT_RC="1"),
                capture_output=True,
                text=True,
            )
            self.assertEqual(res_u_fail.returncode, 1, res_u_fail.stdout + res_u_fail.stderr)
            self.assertIn("unit-boom", res_u_fail.stderr)

            # Unknown directive or missing end marker strictly falls through to CPython.
            bad_directive = tmp_root / "bad_directive.py"
            write_text(bad_directive, f"{POSIX_STUB_MARKER}\n# @unknown=1\n# @end-posix-stub\n")
            res_bad_dir = run_shim(str(bad_directive))
            self.assertEqual(res_bad_dir.returncode, 99, res_bad_dir.stdout + res_bad_dir.stderr)
            self.assertIn("FELL_THROUGH:", res_bad_dir.stdout)

            missing_end = tmp_root / "missing_end.py"
            write_text(missing_end, f"{POSIX_STUB_MARKER}\n# @rc=0\n")
            res_no_end = run_shim(str(missing_end))
            self.assertEqual(res_no_end.returncode, 99, res_no_end.stdout + res_no_end.stderr)
            self.assertIn("FELL_THROUGH:", res_no_end.stdout)
