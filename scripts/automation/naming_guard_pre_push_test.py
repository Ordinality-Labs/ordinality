"""Pre-push hook regression tests for naming-guard.py scoping and strict baseline enforcement."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    from scripts.automation.harness_helpers import git, write_text
except ModuleNotFoundError:
    from harness_helpers import git, write_text

ROOT = Path(__file__).resolve().parents[2]
NOREPLY_EMAIL = "12345+naming-guard-test@users.noreply.github.com"

# Construct synthetic legacy tokens via concatenation so this test module itself
# never contains literal forbidden naming tokens.
LEGACY_WORD = "s" + "or"
LEGACY_CAMEL = "S" + "or"
LEGACY_DOT = "." + LEGACY_WORD


class PrePushNamingGuardHookMixin:
    ZERO_OID = "0" * 40
    PINNED_SHA = "a" * 40

    @staticmethod
    def _write_executable(path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        path.chmod(0o755)
        if os.name == "nt" and content.startswith("#!") and path.suffix == "":
            sh_exe = shutil.which("sh")
            if sh_exe:
                cmd_path = path.with_suffix(".cmd")
                with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as handle:
                    handle.write(f'@echo off\n"{sh_exe}" "%~dp0{path.name}" %*\n')

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)
        self.repo = self.tmp_root / "repo"
        self.repo.mkdir()
        self.sh = shutil.which("sh")
        assert self.sh is not None

        git(self.repo, "init")
        git(self.repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(self.repo, "config", "user.name", "Hook Test")
        git(self.repo, "config", "user.email", NOREPLY_EMAIL)
        git(self.repo, "config", "commit.gpgsign", "false")
        for relative in (".githooks/pre-push", "scripts/ci-scope.sh"):
            target = self.repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        self._write_executable(
            self.repo / "scripts" / "cargo-env.sh",
            "#!/bin/sh\necho 'cargo-env should not be sourced' >&2\nexit 99\n",
        )
        for stub_path in (
            "scripts/privacy-guard.py",
            "scripts/naming-guard.py",
            "scripts/check-action-pins.py",
            "scripts/automation/run_tests.py",
            "scripts/check-cli-docs-coverage.py",
            "docs/prototypes/prototype_audit.py",
        ):
            write_text(self.repo / stub_path, "# no-op test stub\n")
        write_text(
            self.repo / "scripts" / "test_doc_honesty.py",
            "import unittest\n\n\nclass StubDocHonestyTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        write_text(self.repo / "scripts" / "m8_lab" / ".gitkeep", "")
        write_text(
            self.repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
        )
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{self.PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        self._write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\n"
            "if [ -n \"${GIT_DIR:-}\" ] || [ -n \"${GIT_WORK_TREE:-}\" ] || [ -n \"${GIT_INDEX_FILE:-}\" ]; then\n"
            "  printf 'git environment leaked\\n' >&2\n"
            "  exit 99\n"
            "fi\n"
            "printf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "initial")

    def _run_pre_push(
        self, env: dict[str, str], stdin_text: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.sh, ".githooks/pre-push", "origin"],
            cwd=self.repo,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
        )

    def test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required(self) -> None:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        self._write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\nexit 0\n",
        )
        self._write_executable(bin_dir / "cargo-deny", "#!/bin/sh\nexit 0\n")
        self._write_executable(bin_dir / "rustfmt", "#!/bin/sh\nexit 0\n")
        self._write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log, args_log = self.tmp_root / "check.log", self.tmp_root / "naming_args.log"
        env = os.environ.copy()
        env.pop("OS", None)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["HOOK_TEST_CHECK_LOG"] = str(check_log).replace("\\", "/")
        env["HOOK_TEST_NAMING_ARGS_LOG"] = str(args_log).replace("\\", "/")

        def commit(rel: str, content: str, msg: str) -> str:
            write_text(self.repo / rel, content)
            git(self.repo, "add", rel)
            git(self.repo, "commit", "-m", msg)
            return git(self.repo, "rev-parse", "HEAD")

        def run_and_pop_args(stdin_text: str, hook_env: dict[str, str] = env) -> list[str]:
            res = self._run_pre_push(hook_env, stdin_text)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            lines = args_log.read_text(encoding="utf-8").splitlines()
            args_log.unlink()
            return lines

        stub = (
            "import json, os, sys\n"
            "with open(os.environ['HOOK_TEST_NAMING_ARGS_LOG'], 'a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        )
        base_sha = commit("scripts/naming-guard.py", stub, "install arg stub")
        doc_sha = commit("docs/doc-only.md", "clean docs\n", "docs update")
        git(self.repo, "checkout", "-b", "side-docs", base_sha)
        side_sha = commit("docs/side-doc.md", "clean side\n", "side docs")
        git(self.repo, "checkout", "main")

        # Docs-only and multi-ref pushes pass repeatable --rev-range args.
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n"),
            [f'["--rev-range", "{base_sha}..{doc_sha}"]'],
        )
        self.assertEqual(
            run_and_pop_args(
                f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n"
                f"refs/heads/side-docs {side_sha} refs/heads/side-docs {base_sha}\n"
            ),
            [f'["--rev-range", "{base_sha}..{doc_sha}", "--rev-range", "{base_sha}..{side_sha}"]'],
        )

        # ORD_FULL_PREPUSH=1, fail-open new branch, and baseline/script edits fall back;
        # detached HEAD still scopes to the pushed rev range from stdin.
        full_env = {**env, "ORD_FULL_PREPUSH": "1"}
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n", full_env),
            ['["--strict-baseline"]'],
        )
        self.assertEqual(
            run_and_pop_args(f"refs/heads/new-br {doc_sha} refs/heads/new-br {self.ZERO_OID}\n"),
            ['["--strict-baseline"]'],
        )
        git(self.repo, "checkout", "--detach", doc_sha)
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n"),
            [f'["--rev-range", "{base_sha}..{doc_sha}"]'],
        )
        git(self.repo, "checkout", "main")
        base_edit = commit(
            "scripts/naming-guard-baseline.json",
            '{"schema_version": 1, "brand_exemptions": {}, "files": {}}\n',
            "baseline",
        )
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {base_edit} refs/heads/main {doc_sha}\n"),
            ['["--strict-baseline"]'],
        )
        script_edit = commit("scripts/naming-guard.py", stub + "# touch\n", "script")
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {script_edit} refs/heads/main {base_edit}\n"),
            ['["--strict-baseline"]'],
        )

        # End-to-end with real naming-guard.py: untouched legacy file is skipped on docs-only push
        # (including detached HEAD), caught on baseline edit, and newly introduced legacy tokens fail scoped push.
        shutil.copy2(ROOT / "scripts" / "guard_git.py", self.repo / "scripts" / "guard_git.py")
        shutil.copy2(ROOT / "scripts" / "naming-guard.py", self.repo / "scripts" / "naming-guard.py")
        shutil.copy2(ROOT / "scripts" / "naming_guard.py", self.repo / "scripts" / "naming_guard.py")
        write_text(self.repo / "docs" / "preexisting.md", f"preexisting: {LEGACY_WORD}\n")
        git(self.repo, "add", "scripts/guard_git.py", "scripts/naming-guard.py", "scripts/naming_guard.py", "docs/preexisting.md")
        git(self.repo, "commit", "-m", "real guard and preexisting legacy")
        real_base = git(self.repo, "rev-parse", "HEAD")
        real_clean = commit("docs/clean-push.md", "clean .ord doc\n", "clean doc")

        scoped_pass = self._run_pre_push(
            env, f"refs/heads/main {real_clean} refs/heads/main {real_base}\n"
        )
        self.assertEqual(scoped_pass.returncode, 0, scoped_pass.stdout + scoped_pass.stderr)
        self.assertIn("Naming guard passed (1 changed files checked).", scoped_pass.stdout)

        real_bad = commit("docs/new-legacy.md", f"introduced: {LEGACY_DOT}\n", "introduce legacy")
        scoped_fail = self._run_pre_push(
            env, f"refs/heads/main {real_bad} refs/heads/main {real_clean}\n"
        )
        self.assertNotEqual(scoped_fail.returncode, 0)
        self.assertIn("docs/new-legacy.md:1:", scoped_fail.stderr)

        git(self.repo, "reset", "--hard", real_clean)
        real_bl = commit(
            "scripts/naming-guard-baseline.json",
            '{"schema_version": 1, "brand_exemptions": {}, "files": {"docs/other.md": 1}}\n',
            "edit baseline",
        )
        bl_fail = self._run_pre_push(
            env, f"refs/heads/main {real_bl} refs/heads/main {real_clean}\n"
        )
        self.assertNotEqual(bl_fail.returncode, 0)
        self.assertIn("docs/preexisting.md:1:", bl_fail.stderr)

        git(self.repo, "checkout", "--detach", real_clean)
        det_pass = self._run_pre_push(
            env, f"refs/heads/main {real_clean} refs/heads/main {real_base}\n"
        )
        self.assertEqual(det_pass.returncode, 0, det_pass.stdout + det_pass.stderr)
        self.assertIn("Naming guard passed (1 changed files checked).", det_pass.stdout)

        det_bad = self._run_pre_push(
            env, f"refs/heads/main {real_bad} refs/heads/main {real_clean}\n"
        )
        self.assertNotEqual(det_bad.returncode, 0)
        self.assertIn("docs/new-legacy.md:1:", det_bad.stderr)

    def test_pre_push_enforces_strict_naming_guard_baseline(self) -> None:
        bin_dir = self.tmp_root / "strict_bin"
        bin_dir.mkdir()
        self._write_executable(bin_dir / "cargo", "#!/bin/sh\nexit 0\n")
        self._write_executable(bin_dir / "cargo-deny", "#!/bin/sh\nexit 0\n")
        self._write_executable(bin_dir / "rustfmt", "#!/bin/sh\nexit 0\n")
        self._write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "strict-baseline-check.log"
        env = os.environ.copy()
        env.pop("OS", None)
        env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
        env["HOOK_TEST_CHECK_LOG"] = str(check_log).replace("\\", "/")

        # Install real naming-guard.py and commit a baselined legacy file.
        shutil.copy2(ROOT / "scripts" / "naming-guard.py", self.repo / "scripts" / "naming-guard.py")
        shutil.copy2(ROOT / "scripts" / "naming_guard.py", self.repo / "scripts" / "naming_guard.py")
        shutil.copy2(ROOT / "scripts" / "guard_git.py", self.repo / "scripts" / "guard_git.py")
        write_text(self.repo / "docs" / "legacy-baselined.md", f"first: {LEGACY_WORD}\nsecond: Root{LEGACY_CAMEL}\n")
        git(self.repo, "add", "scripts/naming-guard.py", "scripts/naming_guard.py", "scripts/guard_git.py", "docs/legacy-baselined.md")
        git(self.repo, "commit", "-m", "add real guard and legacy doc")
        subprocess.run(
            [sys.executable, "scripts/naming-guard.py", "--update-baseline"],
            cwd=self.repo, check=True, capture_output=True, text=True,
        )
        git(self.repo, "add", "scripts/naming-guard-baseline.json")
        git(self.repo, "commit", "-m", "add matching naming guard baseline")
        baselined_sha = git(self.repo, "rev-parse", "HEAD")

        # Removing one legacy token without ratcheting passes --staged (used by pre-commit)
        # so incremental local cleanup commits still work, but fails pre-push.
        write_text(self.repo / "docs" / "legacy-baselined.md", f"first: {LEGACY_WORD}\nsecond: RootOrd\n")
        git(self.repo, "add", "docs/legacy-baselined.md")
        staged_res = subprocess.run(
            [sys.executable, "scripts/naming-guard.py", "--staged"],
            cwd=self.repo, env=env, capture_output=True, text=True,
        )
        self.assertEqual(staged_res.returncode, 0, staged_res.stdout + staged_res.stderr)
        self.assertIn("stale baseline entry: docs/legacy-baselined.md", staged_res.stdout)

        git(self.repo, "commit", "-m", "remove one legacy token without ratcheting")
        stale_sha = git(self.repo, "rev-parse", "HEAD")

        stale_push = self._run_pre_push(env, f"refs/heads/main {stale_sha} refs/heads/main {baselined_sha}\n")
        self.assertNotEqual(stale_push.returncode, 0)
        self.assertIn("FAILED [pre-push]: naming hygiene guard", stale_push.stderr)
        self.assertIn("stale baseline entry: docs/legacy-baselined.md: baseline allows 2, found 1", stale_push.stderr)
        self.assertIn("--update-baseline", stale_push.stderr)
        self.assertFalse(check_log.exists())

        # Ratcheting the baseline down makes pre-push pass (full strict scan).
        subprocess.run(
            [sys.executable, "scripts/naming-guard.py", "--update-baseline"],
            cwd=self.repo, check=True, capture_output=True, text=True,
        )
        git(self.repo, "add", "scripts/naming-guard-baseline.json")
        git(self.repo, "commit", "-m", "ratchet naming guard baseline")
        ratcheted_sha = git(self.repo, "rev-parse", "HEAD")

        clean_push = self._run_pre_push(env, f"refs/heads/main {ratcheted_sha} refs/heads/main {baselined_sha}\n")
        self.assertEqual(clean_push.returncode, 0, clean_push.stdout + clean_push.stderr)
        self.assertIn("Naming guard passed", clean_push.stdout)
        self.assertFalse(check_log.exists())
