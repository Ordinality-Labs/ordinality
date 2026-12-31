"""Git hooks template cache unit tests imported by test_run_tests.py."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation import githooks_test_support
except ModuleNotFoundError:
    import githooks_test_support


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook template cache tests need git, sh, and bash",
)
class GitHooksTemplateCacheTest(unittest.TestCase):
    def test_template_cache_reused_across_setupclass_and_remains_unmodified(self) -> None:
        githooks_test_support.GitHooksTestBase.setUpClass()
        first_rename = githooks_test_support.GitHooksTestBase._template_rename_repo
        first_hook = githooks_test_support.GitHooksTestBase._template_hook_repo
        self.assertTrue(first_rename.is_dir())
        self.assertTrue(first_hook.is_dir())

        # Second setUpClass in the same worker process reuses the exact same template dirs.
        githooks_test_support.GitHooksTestBase.tearDownClass()
        githooks_test_support.GitHooksTestBase.setUpClass()
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_rename_repo, first_rename)
        self.assertEqual(githooks_test_support.GitHooksTestBase._template_hook_repo, first_hook)

        # Copying into a per-test directory and mutating it never touches the template repos.
        case = githooks_test_support.GitHooksTestBase("setUp")
        case.setUp()
        try:
            case.init_rename_repo()
            (case.repo / "mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_rename / "mutated.txt").exists())
            case.init_hook_repo()
            (case.repo / "hook_mutated.txt").write_text("mutation\n", encoding="utf-8")
            self.assertFalse((first_hook / "hook_mutated.txt").exists())
        finally:
            case.doCleanups()

    def test_cleanup_template_cache_tolerates_missing_directory(self) -> None:
        fixture = githooks_test_support.get_default_template_fixture()
        tmp_dir = Path(fixture[0].name)
        self.assertTrue(tmp_dir.exists())

        # Simulate directory already removed before atexit cleanup runs.
        shutil.rmtree(tmp_dir)
        self.assertFalse(tmp_dir.exists())
        githooks_test_support.cleanup_template_cache()
        self.assertIsNone(githooks_test_support._TEMPLATE_CACHE)

        # Subsequent call re-initializes cleanly.
        rebuilt = githooks_test_support.get_default_template_fixture()
        self.assertTrue(rebuilt[1].exists())
        self.assertTrue(rebuilt[3].exists())

    @unittest.skipIf(os.name == "nt", "POSIX python3 no-op shim targets POSIX sh")
    def test_python3_noop_shim_short_circuits_stubs_and_forwards_real_invocations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shim = tmp_root / "python3"
            githooks_test_support.write_executable(
                shim, githooks_test_support.python3_noop_shim_script()
            )
            stub = tmp_root / "stub.py"
            stub.write_text("# no-op test stub\n", encoding="utf-8")
            real = tmp_root / "real.py"
            real.write_text("import sys; print('real:' + ','.join(sys.argv[1:]))\n", encoding="utf-8")
            stub_with_code = tmp_root / "stub_with_code.py"
            stub_with_code.write_text("# no-op test stub\nprint('not-noop')\n", encoding="utf-8")

            res_stub = subprocess.run([str(shim), str(stub), "--staged"], capture_output=True, text=True, check=False)
            self.assertEqual(res_stub.returncode, 0, res_stub.stderr)
            self.assertEqual(res_stub.stdout, "")

            res_real = subprocess.run([str(shim), str(real), "a", "b"], capture_output=True, text=True, check=False)
            self.assertEqual(res_real.returncode, 0, res_real.stderr)
            self.assertEqual(res_real.stdout.strip(), "real:a,b")

            res_code = subprocess.run([str(shim), str(stub_with_code)], capture_output=True, text=True, check=False)
            self.assertEqual(res_code.returncode, 0, res_code.stderr)
            self.assertEqual(res_code.stdout.strip(), "not-noop")

            res_c = subprocess.run([str(shim), "-c", "print('from-c')"], capture_output=True, text=True, check=False)
            self.assertEqual(res_c.returncode, 0, res_c.stderr)
            self.assertEqual(res_c.stdout.strip(), "from-c")

            res_m = subprocess.run([str(shim), "-m", "json.tool"], input='{"a":1}\n', capture_output=True, text=True, check=False)
            self.assertEqual(res_m.returncode, 0, res_m.stderr)
            self.assertIn('"a": 1', res_m.stdout)

            res_stdin = subprocess.run([str(shim), "-"], input="print('from-stdin')\n", capture_output=True, text=True, check=False)
            self.assertEqual(res_stdin.returncode, 0, res_stdin.stderr)
            self.assertEqual(res_stdin.stdout.strip(), "from-stdin")
