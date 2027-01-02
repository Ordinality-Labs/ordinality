"""POSIX python3 no-op shim tests shared by test_githooks_launcher_env.py."""

from __future__ import annotations

import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

try:
    from scripts.automation.githooks_posix_shim import (
        WARM_CLIENT_HELPER_NAME,
        warm_python_client_script,
        warm_python_dispatch_sh_snippet,
    )
    from scripts.automation.githooks_test_support import (
        NOOP_STUB_MARKER,
        NOOP_UNITTEST_FAIL_STUB,
        NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER,
        ROOT,
        copy_hook_support_into,
        git,
        posix_arg_log_stub,
        posix_exit_stub,
        posix_key_log_stub,
        posix_unittest_key_log_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )
    from scripts.automation.githooks_warm_python import get_warm_python_dispatcher
except ModuleNotFoundError:
    from githooks_posix_shim import (
        WARM_CLIENT_HELPER_NAME,
        warm_python_client_script,
        warm_python_dispatch_sh_snippet,
    )
    from githooks_test_support import (
        NOOP_STUB_MARKER,
        NOOP_UNITTEST_FAIL_STUB,
        NOOP_UNITTEST_STUB,
        POSIX_SHIM_STUB_MARKER,
        ROOT,
        copy_hook_support_into,
        git,
        posix_arg_log_stub,
        posix_exit_stub,
        posix_key_log_stub,
        posix_unittest_key_log_stub,
        python3_noop_shim_script,
        shell_path,
        write_executable,
        write_text,
    )
    from githooks_warm_python import get_warm_python_dispatcher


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
            raw_shim = python3_noop_shim_script()
            self.assertTrue(raw_shim.startswith("#!/bin/sh\n"), raw_shim.splitlines()[0])
            noop_pos = raw_shim.index(NOOP_STUB_MARKER)
            for fn_name in (
                "_is_noop_unittest_stub_file",
                "_parse_posix_shim_stub",
                "_exec_posix_shim_stub",
                "_maybe_noop_discover",
                "_is_warm_dispatch_eligible",
            ):
                if fn_name in raw_shim:
                    self.assertLess(noop_pos, raw_shim.index(fn_name), f"NOOP fast path must precede {fn_name}")
            shim_content = raw_shim.replace(
                shell_path(sys.executable),
                shell_path(fake_python),
            )
            write_executable(shim, shim_content)
            for shell_name in ("sh", "dash"):
                shell_exe = shutil.which(shell_name)
                if shell_exe:
                    syntax_res = subprocess.run([shell_exe, "-n", str(shim)], capture_output=True, text=True)
                    self.assertEqual(syntax_res.returncode, 0, f"{shell_name} -n failed: {syntax_res.stderr}")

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

            # Single-file unittest stubs short-circuit; unknown flags, non-.py targets, and unmarked files fall through.
            single_noop = tmp_root / "test_single_noop.py"
            single_fail = tmp_root / "test_single_fail.py"
            single_real = tmp_root / "test_single_real.py"
            write_text(single_noop, NOOP_UNITTEST_STUB)
            write_text(single_fail, NOOP_UNITTEST_FAIL_STUB)
            write_text(single_real, "import unittest\n")
            res_s_noop = run_shim("-m", "unittest", str(single_noop))
            self.assertEqual(res_s_noop.returncode, 0, res_s_noop.stdout + res_s_noop.stderr)
            self.assertNotIn("FELL_THROUGH", res_s_noop.stdout)
            res_s_fail = run_shim("-m", "unittest", str(single_fail))
            self.assertEqual(res_s_fail.returncode, 1, res_s_fail.stdout + res_s_fail.stderr)
            self.assertIn("FAIL:", res_s_fail.stderr)
            self.assertNotIn("FELL_THROUGH", res_s_fail.stdout)
            self.assertEqual(run_shim("-m", "unittest", str(single_real)).returncode, 99)
            self.assertEqual(run_shim("-m", "unittest", "-v", str(single_noop)).returncode, 99)
            self.assertEqual(run_shim("-m", "unittest", "pkg.test_mod").returncode, 99)

            # Mixed discover directory (marked stub + unmarked real test) falls through with zero side effects.
            mixed_dir = tmp_root / "mixed_discover"
            mixed_log = tmp_root / "mixed_discover.log"
            write_text(
                mixed_dir / "test_a_stub.py",
                posix_unittest_key_log_stub("SHIM_MIXED_LOG", "stub_a"),
            )
            write_text(mixed_dir / "test_b_real.py", "import unittest\n")
            res_mixed = run_shim(
                "-m",
                "unittest",
                "discover",
                "-s",
                str(mixed_dir),
                "-p",
                "test_*.py",
                env=dict(os.environ, SHIM_MIXED_LOG=str(mixed_log)),
            )
            self.assertEqual(res_mixed.returncode, 99, res_mixed.stdout + res_mixed.stderr)
            self.assertFalse(mixed_log.exists(), "discover fallthrough must not execute partial stub side effects")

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

    @unittest.skipIf(os.name == "nt", "python3_noop_shim_script is a POSIX sh wrapper")
    def test_site_and_single_file_unittest_stubs_match_cpython_parity(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test python3_noop_shim_script")
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            fake_python = tmp_root / "fake_python"
            write_executable(fake_python, "#!/bin/sh\nprintf 'FELL_THROUGH:%s\\n' \"$*\"\nexit 99\n")
            shim = tmp_root / "python3"
            write_executable(
                shim,
                python3_noop_shim_script().replace(
                    shell_path(sys.executable),
                    shell_path(fake_python),
                ),
            )

            def run_mode(mode: str, *args: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
                cmd = [sh_bin, str(shim), *args] if mode == "shim" else [sys.executable, *args]
                return subprocess.run(cmd, cwd=tmp_root, env=env, capture_output=True, text=True)

            # 1. Site-style key-logging stub with args, --json override, fail-env, and stdout-if-arg.
            site_stub = tmp_root / "site_audit.py"
            write_text(
                site_stub,
                posix_key_log_stub(
                    "TEST_SITE_LOG",
                    "site_audit",
                    with_args=True,
                    json_key="site_audit_json",
                    fail_env="TEST_SITE_FAIL",
                    stdout_if_arg=("--json", '{"ok": true}'),
                ),
            )
            cases = [
                ([], "", 0, "", "", ["site_audit"]),
                (["--skip-build"], "", 0, "", "", ["site_audit:--skip-build"]),
                (["--reuse-build"], "", 0, "", "", ["site_audit:--reuse-build"]),
                (["--json"], "", 0, '{"ok": true}\n', "", ["site_audit_json"]),
                (
                    ["--reuse-build"],
                    "site_audit:--reuse-build",
                    1,
                    "",
                    "simulated failure: site_audit:--reuse-build\n",
                    ["site_audit:--reuse-build"],
                ),
                (
                    ["--json"],
                    "site_audit",
                    1,
                    "",
                    "simulated failure: site_audit_json\n",
                    ["site_audit_json"],
                ),
            ]
            for cli_args, fail_val, exp_rc, exp_out, exp_err, exp_log in cases:
                with self.subTest(case="site_audit", args=cli_args, fail=fail_val):
                    for mode in ("shim", "cpython"):
                        log_file = tmp_root / f"site_{mode}_{len(cli_args)}_{fail_val.replace(':', '_')}.log"
                        log_file.unlink(missing_ok=True)
                        env = dict(os.environ, TEST_SITE_LOG=str(log_file))
                        if fail_val:
                            env["TEST_SITE_FAIL"] = fail_val
                        else:
                            env.pop("TEST_SITE_FAIL", None)
                        res = run_mode(mode, str(site_stub), *cli_args, env=env)
                        self.assertEqual(res.returncode, exp_rc, f"{mode}: {res.stdout}{res.stderr}")
                        self.assertEqual(res.stdout, exp_out, mode)
                        self.assertEqual(res.stderr, exp_err, mode)
                        self.assertEqual(log_file.read_text(encoding="utf-8").splitlines(), exp_log, mode)

            # 2. Single-file unittest and unittest discover with # posix-shim-stub test files.
            unit_dir = tmp_root / "site_unit"
            unit_file = unit_dir / "test_site_audit.py"
            write_text(
                unit_file,
                posix_unittest_key_log_stub(
                    "TEST_SITE_LOG",
                    "site_unittest",
                    fail_env="TEST_SITE_FAIL",
                    class_name="SiteStubTest",
                ),
            )
            for invocation in (
                ["-m", "unittest", str(unit_file)],
                ["-m", "unittest", "discover", "-s", str(unit_dir), "-p", "test_*.py"],
            ):
                for fail_val, exp_rc in (("", 0), ("site_unittest", 1)):
                    with self.subTest(invocation=invocation, fail=fail_val):
                        for mode in ("shim", "cpython"):
                            log_file = tmp_root / f"unit_{mode}.log"
                            log_file.unlink(missing_ok=True)
                            env = dict(os.environ, TEST_SITE_LOG=str(log_file))
                            if fail_val:
                                env["TEST_SITE_FAIL"] = fail_val
                            else:
                                env.pop("TEST_SITE_FAIL", None)
                            res = run_mode(mode, *invocation, env=env)
                            self.assertEqual(res.returncode, exp_rc, f"{mode}: {res.stdout}{res.stderr}")
                            self.assertNotIn("FELL_THROUGH", res.stdout)
                            self.assertEqual(log_file.read_text(encoding="utf-8").splitlines(), ["site_unittest"], mode)
                            if exp_rc != 0:
                                self.assertTrue(res.stderr.strip(), mode)

            # 3. Single-file unittest with log-env-val + require-env (replay stub pattern).
            replay_stub = tmp_root / "test_qualification_cases.py"
            write_text(
                replay_stub,
                "# posix-shim-stub\n"
                "# log-env-val: TEST_REPLAY_LOG TEST_REPLAY_BIN\n"
                "# require-env: TEST_REPLAY_BIN\n"
                "import os, unittest\n"
                "class StubReplayTest(unittest.TestCase):\n"
                "    def test_ord_env(self):\n"
                "        marker = os.environ.get('TEST_REPLAY_LOG')\n"
                "        if marker:\n"
                "            with open(marker, 'a', encoding='utf-8') as handle:\n"
                "                handle.write(os.environ.get('TEST_REPLAY_BIN', '') + '\\n')\n"
                "        self.assertTrue(os.environ.get('TEST_REPLAY_BIN'))\n",
            )
            for bin_val, exp_rc in (("/tmp/fake-ord", 0), ("", 1)):
                with self.subTest(case="replay_stub", bin_val=bin_val):
                    for mode in ("shim", "cpython"):
                        log_file = tmp_root / f"replay_{mode}.log"
                        log_file.unlink(missing_ok=True)
                        env = dict(os.environ, TEST_REPLAY_LOG=str(log_file))
                        if bin_val:
                            env["TEST_REPLAY_BIN"] = bin_val
                        else:
                            env.pop("TEST_REPLAY_BIN", None)
                        res = run_mode(mode, "-m", "unittest", str(replay_stub), env=env)
                        self.assertEqual(res.returncode, exp_rc, f"{mode}: {res.stdout}{res.stderr}")
                        self.assertNotIn("FELL_THROUGH", res.stdout)
                        self.assertEqual(log_file.read_text(encoding="utf-8"), f"{bin_val}\n", mode)

    @unittest.skipIf(os.name == "nt", "warm python prefork dispatcher is POSIX-only")
    def test_warm_python_dispatcher_routes_canonical_scripts_and_falls_back_on_edits(self):
        sh_bin = shutil.which("sh")
        self.assertIsNotNone(sh_bin, "sh is required to test warm python dispatch")
        bash_bin = shutil.which("bash")
        self.assertIsNotNone(bash_bin, "bash is required to test warm python dispatch")
        warm_info = get_warm_python_dispatcher()
        self.assertIsNotNone(warm_info)
        addr, token, tmpdir = warm_info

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

            repo = tmp_root / "repo"
            repo.mkdir()
            git(repo, "init")
            git(repo, "config", "user.name", "Warm Test")
            git(repo, "config", "user.email", "12345+warm-test@users.noreply.github.com")
            copy_hook_support_into(repo, real_naming_guard=True)
            write_text(repo / "docs" / "clean.md", "clean .ord doc\n")
            git(repo, "add", "docs/clean.md")

            warm_env = dict(
                os.environ,
                ORD_WARM_PYTHON_ADDR=addr,
                ORD_WARM_PYTHON_TOKEN=token,
                ORD_WARM_PYTHON_TMPDIR=tmpdir,
            )

            def run_warm(
                *args: str, cwd: Path = repo, env: dict[str, str] = warm_env, input_text: str | None = None
            ) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sh_bin, str(shim), *args],
                    cwd=cwd,
                    env=env,
                    input=input_text,
                    capture_output=True,
                    text=True,
                )

            # 1. Canonical naming-guard.py dispatches warm without hitting fake_python.
            ok_res = run_warm("scripts/naming-guard.py", "--staged")
            self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
            self.assertIn("Naming guard passed", ok_res.stdout)
            self.assertNotIn("FELL_THROUGH", ok_res.stdout)

            # 2. Invalid auth token returns FALLBACK and hits fake_python.
            bad_tok_env = dict(warm_env, ORD_WARM_PYTHON_TOKEN="wrong-token")
            bad_tok = run_warm("scripts/naming-guard.py", "--staged", env=bad_tok_env)
            self.assertEqual(bad_tok.returncode, 99)
            self.assertIn("FELL_THROUGH:scripts/naming-guard.py --staged", bad_tok.stdout)

            # 3. -m py_compile and -m zipfile dispatch warm with separated stdout/stderr and exit codes.
            good_py = repo / "ok_mod.py"
            bad_py = repo / "bad_mod.py"
            write_text(good_py, "X = 1\n")
            write_text(bad_py, "def broken(:\n")
            self.assertEqual(run_warm("-m", "py_compile", str(good_py)).returncode, 0)
            bad_compile = run_warm("-m", "py_compile", str(bad_py))
            self.assertEqual(bad_compile.returncode, 1)
            self.assertNotIn("FELL_THROUGH", bad_compile.stdout)
            self.assertTrue(bad_compile.stderr.strip())

            sample_zip = repo / "sample.zip"
            with zipfile.ZipFile(sample_zip, "w") as zf:
                zf.writestr("hello.txt", "world\n")
            zip_res = run_warm("-m", "zipfile", "-t", str(sample_zip))
            self.assertEqual(zip_res.returncode, 0, zip_res.stdout + zip_res.stderr)
            self.assertNotIn("FELL_THROUGH", zip_res.stdout)

            # 4. Concurrent warm requests preserve separated stdout/stderr and exact exit codes.
            def run_concurrent(idx: int) -> tuple[int, str, str]:
                if idx % 2 == 0:
                    proc = run_warm("scripts/naming-guard.py", "--staged")
                else:
                    proc = run_warm("-m", "py_compile", str(bad_py))
                return proc.returncode, proc.stdout, proc.stderr

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(run_concurrent, range(4)))
            for idx, (rc, out, err) in enumerate(results):
                if idx % 2 == 0:
                    self.assertEqual(rc, 0, out + err)
                    self.assertIn("Naming guard passed", out)
                    self.assertEqual(err, "")
                else:
                    self.assertEqual(rc, 1, out + err)
                    self.assertEqual(out, "")
                    self.assertTrue(err.strip())

            # 5. Modifying companion module triggers SHA-256 mismatch and falls back to cold python3.
            impl_path = repo / "scripts" / "naming_guard.py"
            impl_orig = impl_path.read_text(encoding="utf-8")
            write_text(impl_path, impl_orig + "\n# modified companion\n")
            comp_fb = run_warm("scripts/naming-guard.py", "--staged")
            self.assertEqual(comp_fb.returncode, 99)
            self.assertIn("FELL_THROUGH:scripts/naming-guard.py --staged", comp_fb.stdout)

            # 6. Modifying wrapper script triggers SHA-256 mismatch and falls back to cold python3.
            write_text(impl_path, impl_orig)
            write_text(repo / "scripts" / "naming-guard.py", "# edited wrapper\nraise SystemExit(0)\n")
            wrap_fb = run_warm("scripts/naming-guard.py", "--staged")
            self.assertEqual(wrap_fb.returncode, 99)
            self.assertIn("FELL_THROUGH:scripts/naming-guard.py --staged", wrap_fb.stdout)

            # 7. Newly registered worker/review scripts dispatch warm and fall back on SHA-256 mismatch.
            git(repo, "commit", "-m", "initial warm test commit")
            (repo / "crates").mkdir(exist_ok=True)
            write_text(repo / ".config" / "nextest-archive-bins.txt", "ord\n")
            for rel_script, rel_companion, extra_args, expected_out in (
                (
                    "scripts/check-test-target-hygiene.py",
                    "scripts/check_test_target_hygiene.py",
                    (),
                    "ok: checked 0 crate(s)",
                ),
                (
                    "scripts/check-archive-bin-allowlist.py",
                    "scripts/check_archive_bin_allowlist.py",
                    (),
                    "Archive binary allowlist check passed",
                ),
                (
                    "scripts/automation/review_check.py",
                    "scripts/automation/installed_tool.py",
                    ("--base", "HEAD", "--head", "HEAD"),
                    "",
                ),
            ):
                with self.subTest(warm_script=rel_script):
                    script_dst = repo / rel_script
                    comp_dst = repo / rel_companion
                    script_dst.parent.mkdir(parents=True, exist_ok=True)
                    comp_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ROOT / rel_script, script_dst)
                    shutil.copy2(ROOT / rel_companion, comp_dst)

                    ok_extra = run_warm(rel_script, *extra_args)
                    self.assertEqual(ok_extra.returncode, 0, ok_extra.stdout + ok_extra.stderr)
                    self.assertNotIn("FELL_THROUGH", ok_extra.stdout)
                    if expected_out:
                        self.assertIn(expected_out, ok_extra.stdout)

                    comp_orig = comp_dst.read_text(encoding="utf-8")
                    write_text(comp_dst, comp_orig + "\n# modified companion\n")
                    comp_fb_extra = run_warm(rel_script, *extra_args)
                    self.assertEqual(comp_fb_extra.returncode, 99, comp_fb_extra.stdout + comp_fb_extra.stderr)
                    self.assertIn(f"FELL_THROUGH:{rel_script}", comp_fb_extra.stdout)

                    write_text(comp_dst, comp_orig)
                    script_orig = script_dst.read_text(encoding="utf-8")
                    write_text(script_dst, script_orig + "\n# modified script\n")
                    script_fb_extra = run_warm(rel_script, *extra_args)
                    self.assertEqual(script_fb_extra.returncode, 99, script_fb_extra.stdout + script_fb_extra.stderr)
                    self.assertIn(f"FELL_THROUGH:{rel_script}", script_fb_extra.stdout)
                    write_text(script_dst, script_orig)

            # 8. Newly registered doc_honesty_scanner (--paths-stdin), check-cli-docs-coverage, and check-feature-parity.
            for rel_file in (
                "scripts/doc_honesty_scanner.py",
                "scripts/doc_honesty_appliance.py",
                "scripts/doc_honesty_appliance_cli.py",
                "scripts/doc_honesty_appliance_flags.py",
                "scripts/doc_honesty_billing.py",
                "scripts/doc_honesty_homebrew.py",
                "scripts/doc_honesty_onboarding.py",
                "scripts/doc_honesty_spec_paths.py",
                "scripts/check-cli-docs-coverage.py",
                "scripts/check_cli_docs_coverage.py",
                "scripts/cli_docs_drift.py",
                "scripts/cli_docs_guide_checks.py",
                "scripts/cli_docs_hosted_checks.py",
                "scripts/cli_docs_parity.py",
                "scripts/clap_manual_parser.py",
                "scripts/check-feature-parity.py",
                "scripts/check_feature_parity.py",
            ):
                dst = repo / rel_file
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel_file, dst)

            write_text(repo / "crates" / "pqvcs-cli" / "src" / "cli.rs", "pub enum Command {\n    Status,\n}\n")
            write_text(repo / "editors" / "vscode" / "README.md", "# VS Code\n")
            meta_json = repo / "minimal_meta.json"
            write_text(
                meta_json,
                json.dumps(
                    {
                        "packages": [{"id": "pkg-a", "name": "pkg-a", "dependencies": [], "features": {}}],
                        "workspace_members": ["pkg-a"],
                    }
                ),
            )
            for rel_script, rel_companion, extra_args, stdin_text, expected_out in (
                (
                    "scripts/doc_honesty_scanner.py",
                    "scripts/doc_honesty_spec_paths.py",
                    ("--paths-stdin",),
                    "docs/clean.md\n",
                    "Documentation honesty check OK (1 changed path(s)).",
                ),
                (
                    "scripts/check-cli-docs-coverage.py",
                    "scripts/cli_docs_drift.py",
                    ("--changed-files", "editors/vscode/README.md"),
                    None,
                    "CLI documentation coverage OK",
                ),
                (
                    "scripts/check-feature-parity.py",
                    "scripts/check_feature_parity.py",
                    ("--internal-forwarding-only", "--metadata-path", str(meta_json)),
                    None,
                    "Internal feature forwarding check passed",
                ),
            ):
                with self.subTest(warm_script=rel_script):
                    ok_new = run_warm(rel_script, *extra_args, input_text=stdin_text)
                    self.assertEqual(ok_new.returncode, 0, ok_new.stdout + ok_new.stderr)
                    self.assertNotIn("FELL_THROUGH", ok_new.stdout)
                    self.assertIn(expected_out, ok_new.stdout)

                    comp_dst = repo / rel_companion
                    comp_orig = comp_dst.read_text(encoding="utf-8")
                    write_text(comp_dst, comp_orig + "\n# modified companion\n")
                    comp_fb_new = run_warm(rel_script, *extra_args, input_text=stdin_text)
                    self.assertEqual(comp_fb_new.returncode, 99, comp_fb_new.stdout + comp_fb_new.stderr)
                    self.assertIn(f"FELL_THROUGH:{rel_script}", comp_fb_new.stdout)
                    write_text(comp_dst, comp_orig)

                    script_dst = repo / rel_script
                    script_orig = script_dst.read_text(encoding="utf-8")
                    write_text(script_dst, script_orig + "\n# modified script\n")
                    script_fb_new = run_warm(rel_script, *extra_args, input_text=stdin_text)
                    self.assertEqual(script_fb_new.returncode, 99, script_fb_new.stdout + script_fb_new.stderr)
                    self.assertIn(f"FELL_THROUGH:{rel_script}", script_fb_new.stdout)
                    write_text(script_dst, script_orig)

            # 9. Pre-written warm client helper works without cat/rm on the OK path and server cleans temp files.
            snippet = warm_python_dispatch_sh_snippet(shell_path(fake_python))
            ok_branch = snippet.split('"OK "*)', 1)[1].split(";;", 1)[0]
            self.assertNotIn("cat", ok_branch)
            self.assertNotIn("rm", ok_branch)

            client_helper = tmp_root / WARM_CLIENT_HELPER_NAME
            write_executable(client_helper, warm_python_client_script(shell_path(fake_python)))
            helper_syntax = subprocess.run([bash_bin, "-n", str(client_helper)], capture_output=True, text=True)
            self.assertEqual(helper_syntax.returncode, 0, helper_syntax.stderr)

            shim_with_helper = tmp_root / "python3_helper"
            helper_shim_src = python3_noop_shim_script(warm_client_path=client_helper)
            self.assertNotIn(" -c ", helper_shim_src)
            write_executable(shim_with_helper, helper_shim_src)
            for shell_name in ("sh", "dash"):
                shell_exe = shutil.which(shell_name)
                if shell_exe:
                    syn = subprocess.run([shell_exe, "-n", str(shim_with_helper)], capture_output=True, text=True)
                    self.assertEqual(syn.returncode, 0, f"{shell_name} -n failed: {syn.stderr}")

            helper_res = subprocess.run(
                [sh_bin, str(shim_with_helper), "scripts/doc_honesty_scanner.py", "--paths-stdin"],
                cwd=repo,
                env=warm_env,
                input="docs/clean.md\n",
                capture_output=True,
                text=True,
            )
            self.assertEqual(helper_res.returncode, 0, helper_res.stdout + helper_res.stderr)
            self.assertIn("Documentation honesty check OK (1 changed path(s)).", helper_res.stdout)
            self.assertNotIn("FELL_THROUGH", helper_res.stdout)

            # Give the warm dispatcher loop a moment to process EOF on client_sock and unlink temp files.
            deadline = time.monotonic() + 2.0
            while list(Path(tmpdir).iterdir()) and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(list(Path(tmpdir).iterdir()), [])

    def test_hook_env_injects_ci_scope_helper_by_default_and_respects_override(self):
        try:
            from scripts.automation.githooks_test_support import GitHooksTestBase
        except ModuleNotFoundError:
            from githooks_test_support import GitHooksTestBase

        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            bin_dir = tmp_root / "helper_env_bin"
            bin_dir.mkdir(exist_ok=True)
            dummy = GitHooksTestBase()
            dummy.tmp_root = tmp_root
            default_env = dummy.hook_env(bin_dir)
            self.assertTrue(default_env.get("CI_SCOPE_HELPER_ADDR", "").startswith("127.0.0.1:"))
            self.assertTrue(default_env.get("CI_SCOPE_HELPER_TOKEN", ""))

            override_env = dummy.hook_env(bin_dir, CI_SCOPE_HELPER_ADDR="", CI_SCOPE_HELPER_TOKEN="")
            self.assertEqual(override_env["CI_SCOPE_HELPER_ADDR"], "")
            self.assertEqual(override_env["CI_SCOPE_HELPER_TOKEN"], "")
        _ = ROOT
