"""Pre-push hook regression tests for the naming guard."""

from __future__ import annotations

import shutil
import subprocess
import sys

try:
    from scripts.automation.githooks_test_support import (
        ROOT,
        fast_import_branches,
        fast_import_head,
        git,
        posix_arg_log_stub,
        read_ref_sha,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        ROOT,
        fast_import_branches,
        fast_import_head,
        git,
        posix_arg_log_stub,
        read_ref_sha,
        write_executable,
        write_text,
    )

LEGACY_WORD = "s" + "or"
LEGACY_CAMEL = "S" + "or"
LEGACY_DOT = "." + LEGACY_WORD


class PrePushNamingGuardHookMixin:
    ZERO_OID = "0" * 40
    PINNED_SHA = "a" * 40

    def setUp(self) -> None:
        super().setUp()
        self.init_hook_repo(cargo_env_fails=True)

    def _run_pre_push(
        self, env: dict[str, str], stdin_text: str
    ) -> subprocess.CompletedProcess[str]:
        return self.run_hook(".githooks/pre-push", env, stdin_text, "origin")

    def test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required(self) -> None:
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log, args_log = self.tmp_root / "check.log", self.tmp_root / "naming_args.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CHECK_LOG=check_log,
            HOOK_TEST_NAMING_ARGS_LOG=args_log,
        )

        def run_and_pop_args(stdin_text: str, hook_env: dict[str, str] = env) -> list[str]:
            res = self._run_pre_push(hook_env, stdin_text)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            lines = args_log.read_text(encoding="utf-8").splitlines()
            args_log.unlink()
            return lines

        init_sha = read_ref_sha(self.repo)
        stub = posix_arg_log_stub("HOOK_TEST_NAMING_ARGS_LOG")
        guard_git_src = (ROOT / "scripts" / "guard_git.py").read_text(encoding="utf-8")
        naming_shim_src = (ROOT / "scripts" / "naming-guard.py").read_text(encoding="utf-8")
        naming_mod_src = (ROOT / "scripts" / "naming_guard.py").read_text(encoding="utf-8")
        shas = fast_import_branches(
            self.repo,
            [
                ("stub-base", init_sha, {"scripts/naming-guard.py": stub}, "install arg stub"),
                ("doc-only", "stub-base", {"docs/doc-only.md": "clean docs\n"}, "docs update"),
                ("side-docs", "stub-base", {"docs/side-doc.md": "clean side\n"}, "side docs"),
                (
                    "base-edit",
                    "doc-only",
                    {"scripts/naming-guard-baseline.json": '{"schema_version": 1, "brand_exemptions": {}, "files": {}}\n'},
                    "baseline",
                ),
                ("script-edit", "base-edit", {"scripts/naming-guard.py": stub + "# touch\n"}, "script"),
                (
                    "real-base",
                    "script-edit",
                    {
                        "scripts/guard_git.py": guard_git_src,
                        "scripts/naming-guard.py": naming_shim_src,
                        "scripts/naming_guard.py": naming_mod_src,
                        "docs/preexisting.md": f"preexisting: {LEGACY_WORD}\n",
                    },
                    "real guard and preexisting legacy",
                ),
                ("real-clean", "real-base", {"docs/clean-push.md": "clean .ord doc\n"}, "clean doc"),
                ("real-bad", "real-clean", {"docs/new-legacy.md": f"introduced: {LEGACY_DOT}\n"}, "introduce legacy"),
                (
                    "real-bl",
                    "real-clean",
                    {"scripts/naming-guard-baseline.json": '{"schema_version": 1, "brand_exemptions": {}, "files": {"docs/other.md": 1}}\n'},
                    "edit baseline",
                ),
            ],
        )
        base_sha = shas["stub-base"]
        doc_sha = shas["doc-only"]
        side_sha = shas["side-docs"]
        base_edit = shas["base-edit"]
        script_edit = shas["script-edit"]
        real_base = shas["real-base"]
        real_clean = shas["real-clean"]
        real_bad = shas["real-bad"]
        real_bl = shas["real-bl"]
        write_text(self.repo / "scripts" / "naming-guard.py", stub)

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

        # ORD_FULL_PREPUSH=1 and baseline/script edits keep --rev-range alongside --strict-baseline;
        # fail-open new branch drops --rev-range; detached HEAD still scopes to stdin rev range.
        full_env = {**env, "ORD_FULL_PREPUSH": "1"}
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n", full_env),
            [f'["--strict-baseline", "--rev-range", "{base_sha}..{doc_sha}"]'],
        )
        self.assertEqual(
            run_and_pop_args(f"refs/heads/new-br {doc_sha} refs/heads/new-br {self.ZERO_OID}\n"),
            ['["--strict-baseline"]'],
        )
        git(self.repo, "checkout", "--force", "--detach", doc_sha)
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n"),
            [f'["--rev-range", "{base_sha}..{doc_sha}"]'],
        )
        git(self.repo, "checkout", "--force", "main")
        write_text(self.repo / "scripts" / "naming-guard.py", stub)
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {base_edit} refs/heads/main {doc_sha}\n"),
            [f'["--strict-baseline", "--rev-range", "{doc_sha}..{base_edit}"]'],
        )
        self.assertEqual(
            run_and_pop_args(f"refs/heads/main {script_edit} refs/heads/main {base_edit}\n"),
            [f'["--strict-baseline", "--rev-range", "{base_edit}..{script_edit}"]'],
        )

        # End-to-end with real naming-guard.py: untouched legacy file is skipped on docs-only push
        # (including detached HEAD), caught on baseline edit, and newly introduced legacy tokens fail scoped push.
        shutil.copy2(ROOT / "scripts" / "guard_git.py", self.repo / "scripts" / "guard_git.py")
        shutil.copy2(ROOT / "scripts" / "naming-guard.py", self.repo / "scripts" / "naming-guard.py")
        shutil.copy2(ROOT / "scripts" / "naming_guard.py", self.repo / "scripts" / "naming_guard.py")

        scoped_pass = self._run_pre_push(
            env, f"refs/heads/main {real_clean} refs/heads/main {real_base}\n"
        )
        self.assertEqual(scoped_pass.returncode, 0, scoped_pass.stdout + scoped_pass.stderr)
        self.assertIn("Naming guard passed (1 changed files checked).", scoped_pass.stdout)

        scoped_fail = self._run_pre_push(
            env, f"refs/heads/main {real_bad} refs/heads/main {real_clean}\n"
        )
        self.assertNotEqual(scoped_fail.returncode, 0)
        self.assertIn("docs/new-legacy.md:1:", scoped_fail.stderr)

        bl_fail = self._run_pre_push(
            env, f"refs/heads/main {real_bl} refs/heads/main {real_clean}\n"
        )
        self.assertNotEqual(bl_fail.returncode, 0)
        self.assertIn("docs/preexisting.md:1:", bl_fail.stderr)

        git(self.repo, "checkout", "--force", "--detach", real_clean)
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
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "strict-baseline-check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        # Install real naming-guard.py and commit a baselined legacy file.
        fast_import_head(
            self.repo,
            {
                "scripts/naming-guard.py": (ROOT / "scripts" / "naming-guard.py").read_text(encoding="utf-8"),
                "scripts/naming_guard.py": (ROOT / "scripts" / "naming_guard.py").read_text(encoding="utf-8"),
                "scripts/guard_git.py": (ROOT / "scripts" / "guard_git.py").read_text(encoding="utf-8"),
                "docs/legacy-baselined.md": f"first: {LEGACY_WORD}\nsecond: Root{LEGACY_CAMEL}\n",
            },
            "add real guard and legacy doc",
            sync_index=True,
        )
        subprocess.run(
            [sys.executable, "scripts/naming-guard.py", "--update-baseline"],
            cwd=self.repo, check=True, capture_output=True, text=True,
        )
        git(self.repo, "add", "scripts/naming-guard-baseline.json")
        git(self.repo, "commit", "-m", "add matching naming guard baseline")
        baselined_sha = read_ref_sha(self.repo)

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
        stale_sha = read_ref_sha(self.repo)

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
        ratcheted_sha = read_ref_sha(self.repo)

        clean_push = self._run_pre_push(env, f"refs/heads/main {ratcheted_sha} refs/heads/main {baselined_sha}\n")
        self.assertEqual(clean_push.returncode, 0, clean_push.stdout + clean_push.stderr)
        self.assertIn("Naming guard passed", clean_push.stdout)
        self.assertFalse(check_log.exists())

    def test_pre_push_naming_full_scans_non_head_branch_tip(self) -> None:
        bin_dir = self.make_cargo_stubs()
        write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        check_log = self.tmp_root / "non-head-strict-check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        base_sha = fast_import_head(
            self.repo,
            {
                "scripts/naming-guard.py": (ROOT / "scripts" / "naming-guard.py").read_text(encoding="utf-8"),
                "scripts/naming_guard.py": (ROOT / "scripts" / "naming_guard.py").read_text(encoding="utf-8"),
                "scripts/guard_git.py": (ROOT / "scripts" / "guard_git.py").read_text(encoding="utf-8"),
                "docs/clean.md": "clean .ord doc\n",
                "scripts/naming-guard-baseline.json": '{"schema_version": 1, "brand_exemptions": {}, "files": {}}\n',
            },
            "install real guard on clean main",
            sync_index=True,
        )
        shas = fast_import_branches(
            self.repo,
            [
                (
                    "side-bad",
                    base_sha,
                    {
                        "docs/side-legacy.md": f"side: {LEGACY_WORD}\n",
                        "scripts/naming-guard-baseline.json": '{"schema_version": 1, "brand_exemptions": {}, "files": {"docs/other.md": 1}}\n',
                    },
                    "side legacy with mismatched baseline",
                ),
                (
                    "side-clean",
                    "side-bad",
                    {"scripts/naming-guard-baseline.json": '{"schema_version": 1, "brand_exemptions": {}, "files": {"docs/side-legacy.md": 1}}\n'},
                    "baseline side legacy",
                ),
            ],
        )
        side_bad_sha = shas["side-bad"]
        side_clean_sha = shas["side-clean"]

        bad_push = self._run_pre_push(
            env, f"refs/heads/side-bad {side_bad_sha} refs/heads/side-bad {base_sha}\n"
        )
        self.assertNotEqual(bad_push.returncode, 0)
        self.assertIn("docs/side-legacy.md:1:", bad_push.stderr)

        write_text(self.repo / "docs" / "clean.md", f"dirty working tree: {LEGACY_WORD}\n")
        write_text(self.repo / "scripts" / "naming-guard-baseline.json", "{invalid json\n")
        clean_push = self._run_pre_push(
            env, f"refs/heads/side-clean {side_clean_sha} refs/heads/side-clean {base_sha}\n"
        )
        self.assertEqual(clean_push.returncode, 0, clean_push.stdout + clean_push.stderr)
        self.assertIn("Naming guard passed", clean_push.stdout)
        self.assertFalse(check_log.exists())
