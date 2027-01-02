"""Pre-commit and pre-push hook tests for scripts/check-python-imports.py."""

from __future__ import annotations

import shutil
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        NOREPLY_EMAIL,
        POSIX_SHIM_STUB_MARKER,
        ROOT,
        fast_import_branches,
        fast_import_head,
        git,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        NOREPLY_EMAIL,
        POSIX_SHIM_STUB_MARKER,
        ROOT,
        fast_import_branches,
        fast_import_head,
        git,
        write_executable,
        write_text,
    )


def _install_python_imports_logger_stub(repo: Path, *, fail_when_env: str = "HOOK_TEST_FAIL_PY_IMPORTS") -> None:
    """Install a check-python-imports.py stub that logs invocations and optionally fails."""
    write_text(
        repo / "scripts" / "check-python-imports.py",
        f"{POSIX_SHIM_STUB_MARKER}\n"
        "# log-key: HOOK_TEST_PY_IMPORTS_LOG ran\n"
        f"# exit-env: {fail_when_env}\n"
        "import os, sys\n"
        "log_path = os.environ.get('HOOK_TEST_PY_IMPORTS_LOG')\n"
        "if log_path:\n"
        "    with open(log_path, 'a', encoding='utf-8') as fh:\n"
        "        fh.write('ran\\n')\n"
        f"if os.environ.get('{fail_when_env}') == '1':\n"
        "    print('simulated python import violation', file=sys.stderr)\n"
        "    raise SystemExit(1)\n",
    )


class PreCommitPythonImportsHooksMixin:
    def test_pre_commit_runs_python_imports_only_for_scripts_python_and_fail_open(self) -> None:
        self.init_hook_repo(cargo_env_fails=True)
        _install_python_imports_logger_stub(self.repo)
        fast_import_head(
            self.repo,
            {"scripts/check-python-imports.py": (self.repo / "scripts" / "check-python-imports.py").read_text(encoding="utf-8")},
            "install python imports stub",
            sync_index=True,
        )

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "py_imports_pre_commit_cargo.log"
        py_log = self.tmp_root / "py_imports_pre_commit.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_PY_IMPORTS_LOG=py_log)

        # 1. Unrelated docs edit skips scripts/check-python-imports.py.
        write_text(self.repo / "docs" / "note.md", "hello\n")
        git(self.repo, "add", "docs/note.md")
        docs_res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(docs_res.returncode, 0, docs_res.stdout + docs_res.stderr)
        self.assertFalse(py_log.exists(), "docs-only commit must skip check-python-imports.py")
        self.assertNotIn("python import hygiene check", docs_res.stdout)
        git(self.repo, "reset", "--quiet", "HEAD", "--", "docs/note.md")

        # 2. Empty staged diff skips scripts/check-python-imports.py.
        empty_res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(empty_res.returncode, 0, empty_res.stdout + empty_res.stderr)
        self.assertFalse(py_log.exists(), "empty staged commit must skip check-python-imports.py")

        # 3. Staged Python file under scripts/automation/ runs scripts/check-python-imports.py and skips Cargo.
        write_text(self.repo / "scripts" / "automation" / "helper_tool.py", "VALUE = 1\n")
        git(self.repo, "add", "scripts/automation/helper_tool.py")
        ok_res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertIn("python import hygiene check", ok_res.stdout)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])
        self.assertFalse(cargo_log.exists())

        # 4. Violation exits non-zero.
        py_log.unlink()
        fail_res = self.run_hook(".githooks/pre-commit", dict(env, HOOK_TEST_FAIL_PY_IMPORTS="1"))
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertIn("FAILED [pre-commit]: python import hygiene check", fail_res.stderr)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])

        # 5. Staged Python file under site/ also triggers scripts/check-python-imports.py.
        git(self.repo, "reset", "--quiet", "HEAD", "--", "scripts/automation/helper_tool.py")
        py_log.unlink()
        write_text(self.repo / "site" / "helper_tool.py", "VALUE = 2\n")
        git(self.repo, "add", "site/helper_tool.py")
        site_res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(site_res.returncode, 0, site_res.stdout + site_res.stderr)
        self.assertIn("python import hygiene check", site_res.stdout)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_initial_commit_fails_open_to_python_imports(self) -> None:
        git(self.repo, "init")
        git(self.repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.repo, "config", "user.name", "Hook Test")
        git(self.repo, "config", "user.email", NOREPLY_EMAIL)
        git(self.repo, "config", "commit.gpgsign", "false")
        self.copy_hook_support()
        _install_python_imports_logger_stub(self.repo)
        write_text(self.repo / "docs" / "init.md", "initial\n")
        git(self.repo, "add", ".")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "init_cargo.log"
        py_log = self.tmp_root / "init_py_imports.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_PY_IMPORTS_LOG=py_log)

        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("python import hygiene check", res.stdout)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])


class PrePushPythonImportsHooksMixin:
    def test_pre_push_runs_python_imports_only_for_scripts_python_and_fail_open(self) -> None:
        self.init_hook_repo(cargo_env_fails=True)
        _install_python_imports_logger_stub(self.repo)
        base_sha = fast_import_head(
            self.repo,
            {"scripts/check-python-imports.py": (self.repo / "scripts" / "check-python-imports.py").read_text(encoding="utf-8")},
            "install python imports stub",
        )
        shas = fast_import_branches(
            self.repo,
            [
                ("docs-only", base_sha, {"docs/note.md": "docs change\n"}, "docs only"),
                ("py-helper", "docs-only", {"scripts/automation/helper.py": "X = 1\n"}, "add scripts python helper"),
                (
                    "py-bad",
                    "py-helper",
                    {"scripts/automation/bad_import.py": "import sys\nsys.path.insert(0, '.')\n"},
                    "add real import guard and violation",
                ),
                ("site-py", "docs-only", {"site/helper.py": "Y = 2\n"}, "add site python helper"),
                (
                    "site-py-bad",
                    "site-py",
                    {"site/bad_import.py": "import sys\nsys.path.insert(0, '.')\n"},
                    "add site python violation",
                ),
            ],
        )
        docs_sha = shas["docs-only"]
        py_sha = shas["py-helper"]
        bad_sha = shas["py-bad"]
        site_py_sha = shas["site-py"]
        site_bad_sha = shas["site-py-bad"]

        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            '#!/bin/sh\nprintf \'ran\\n\' >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n',
        )
        check_log = self.tmp_root / "py_imports_pre_push_check.log"
        py_log = self.tmp_root / "py_imports_pre_push.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log, HOOK_TEST_PY_IMPORTS_LOG=py_log)

        # 1. Docs-only push skips scripts/check-python-imports.py.
        docs_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {docs_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(docs_res.returncode, 0, docs_res.stdout + docs_res.stderr)
        self.assertFalse(py_log.exists(), "docs-only push must skip check-python-imports.py")
        self.assertNotIn("python import hygiene check", docs_res.stdout)

        # 2. Pushed Python change under scripts/automation/ runs scripts/check-python-imports.py without check.sh.
        ok_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {py_sha} refs/heads/main {docs_sha}\n",
            "origin",
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
        self.assertIn("python import hygiene check", ok_res.stdout)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])
        self.assertFalse(check_log.exists())

        # 2b. Pushed Python change under site/ also triggers scripts/check-python-imports.py.
        py_log.unlink()
        site_ok_res = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {site_py_sha} refs/heads/main {docs_sha}\n",
            "origin",
        )
        self.assertEqual(site_ok_res.returncode, 0, site_ok_res.stdout + site_ok_res.stderr)
        self.assertIn("python import hygiene check", site_ok_res.stdout)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])
        self.assertFalse(check_log.exists())

        # 3. Violation exits non-zero.
        py_log.unlink()
        fail_res = self.run_hook(
            ".githooks/pre-push",
            dict(env, HOOK_TEST_FAIL_PY_IMPORTS="1"),
            f"refs/heads/main {py_sha} refs/heads/main {docs_sha}\n",
            "origin",
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertIn("FAILED [pre-push]: python import hygiene check", fail_res.stderr)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])

        # 4. Empty stdin fails open and runs scripts/check-python-imports.py.
        py_log.unlink()
        fail_open_res = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(fail_open_res.returncode, 0, fail_open_res.stdout + fail_open_res.stderr)
        self.assertIn("python import hygiene check", fail_open_res.stdout)
        self.assertEqual(py_log.read_text(encoding="utf-8").splitlines(), ["ran"])

        # 5. Real scripts/check-python-imports.py catches a disallowed sys.path mutation.
        shutil.copy2(ROOT / "scripts" / "check-python-imports.py", self.repo / "scripts" / "check-python-imports.py")
        shutil.copy2(ROOT / "scripts" / "check_python_imports.py", self.repo / "scripts" / "check_python_imports.py")
        write_text(self.repo / "scripts" / "automation" / "bad_import.py", "import sys\nsys.path.insert(0, '.')\n")
        real_fail = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {bad_sha} refs/heads/main {py_sha}\n",
            "origin",
        )
        self.assertNotEqual(real_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: python import hygiene check", real_fail.stderr)
        self.assertIn("sys.path.insert", real_fail.stderr)

        # 6. Real scripts/check-python-imports.py catches a disallowed sys.path mutation under site/.
        (self.repo / "scripts" / "automation" / "bad_import.py").unlink()
        write_text(self.repo / "site" / "bad_import.py", "import sys\nsys.path.insert(0, '.')\n")
        site_real_fail = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {site_bad_sha} refs/heads/main {site_py_sha}\n",
            "origin",
        )
        self.assertNotEqual(site_real_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: python import hygiene check", site_real_fail.stderr)
        self.assertIn("site/bad_import.py", site_real_fail.stderr)
        self.assertIn("sys.path.insert", site_real_fail.stderr)
