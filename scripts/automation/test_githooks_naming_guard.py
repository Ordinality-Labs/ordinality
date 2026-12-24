import importlib.util
import shutil
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_GITHOOKS_SPEC = importlib.util.spec_from_file_location(
    "_test_githooks_helpers",
    Path(__file__).resolve().with_name("test_githooks.py"),
)
assert _GITHOOKS_SPEC is not None and _GITHOOKS_SPEC.loader is not None
_GH = importlib.util.module_from_spec(_GITHOOKS_SPEC)
_GITHOOKS_SPEC.loader.exec_module(_GH)

ZERO_OID = _GH.ZERO_OID
LEGACY_WORD = _GH.LEGACY_WORD
LEGACY_DOT = _GH.LEGACY_DOT
git = _GH.git
write_executable = _GH.write_executable
write_text = _GH.write_text


@unittest.skipUnless(
    shutil.which("git") and shutil.which("sh") and shutil.which("bash"),
    "hook regression tests need git, sh, and bash",
)
class GitHooksNamingGuardTest(unittest.TestCase):
    _copy_hook_support_into = _GH.GitHooksTest._copy_hook_support_into
    copy_hook_support = _GH.GitHooksTest.copy_hook_support
    init_hook_repo = _GH.GitHooksTest.init_hook_repo
    make_cargo_stubs = _GH.GitHooksTest.make_cargo_stubs
    hook_env = _GH.GitHooksTest.hook_env
    run_hook = _GH.GitHooksTest.run_hook

    @classmethod
    def setUpClass(cls):
        _GH.GitHooksTest.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        _GH.GitHooksTest.tearDownClass.__func__(cls)

    def setUp(self):
        _GH.GitHooksTest.setUp(self)

    def test_pre_push_scopes_naming_guard_to_rev_range_and_falls_back_when_required(self):
        self.init_hook_repo(cargo_env_fails=True, real_m8_lab=True)
        bin_dir = self.make_cargo_stubs()
        write_executable(bin_dir / "pwsh", "#!/bin/sh\nprintf 'ran\\n' >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n")
        check_log, args_log = self.tmp_root / "check.log", self.tmp_root / "naming_args.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log, HOOK_TEST_NAMING_ARGS_LOG=args_log)

        def commit(rel, content, msg):
            write_text(self.repo / rel, content)
            git(self.repo, "add", rel)
            git(self.repo, "commit", "-m", msg)
            return git(self.repo, "rev-parse", "HEAD")

        def run_and_pop_args(stdin_text, hook_env=env):
            res = self.run_hook(".githooks/pre-push", hook_env, stdin_text, "origin")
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

        # ORD_FULL_PREPUSH=1, fail-open new branch, detached HEAD, and baseline/script edits fall back.
        full_env = {**env, "ORD_FULL_PREPUSH": "1"}
        self.assertEqual(run_and_pop_args(f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n", full_env), ["[]"])
        self.assertEqual(run_and_pop_args(f"refs/heads/new-br {doc_sha} refs/heads/new-br {ZERO_OID}\n"), ["[]"])
        git(self.repo, "checkout", "--detach", doc_sha)
        self.assertEqual(run_and_pop_args(f"refs/heads/main {doc_sha} refs/heads/main {base_sha}\n"), ["[]"])
        git(self.repo, "checkout", "main")
        base_edit = commit("scripts/naming-guard-baseline.json", '{"schema_version": 1, "brand_exemptions": {}, "files": {}}\n', "baseline")
        self.assertEqual(run_and_pop_args(f"refs/heads/main {base_edit} refs/heads/main {doc_sha}\n"), ["[]"])
        script_edit = commit("scripts/naming-guard.py", stub + "# touch\n", "script")
        self.assertEqual(run_and_pop_args(f"refs/heads/main {script_edit} refs/heads/main {base_edit}\n"), ["[]"])

        # End-to-end with real naming-guard.py: untouched legacy file is skipped on docs-only push,
        # caught on baseline edit / detached HEAD, and newly introduced legacy tokens fail scoped push.
        shutil.copy2(ROOT / "scripts" / "naming-guard.py", self.repo / "scripts" / "naming-guard.py")
        write_text(self.repo / "docs" / "preexisting.md", f"preexisting: {LEGACY_WORD}\n")
        git(self.repo, "add", "scripts/naming-guard.py", "docs/preexisting.md")
        git(self.repo, "commit", "-m", "real guard and preexisting legacy")
        real_base = git(self.repo, "rev-parse", "HEAD")
        real_clean = commit("docs/clean-push.md", "clean .ord doc\n", "clean doc")

        scoped_pass = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {real_clean} refs/heads/main {real_base}\n", "origin")
        self.assertEqual(scoped_pass.returncode, 0, scoped_pass.stdout + scoped_pass.stderr)
        self.assertIn("Naming guard passed (1 changed files checked).", scoped_pass.stdout)

        real_bad = commit("docs/new-legacy.md", f"introduced: {LEGACY_DOT}\n", "introduce legacy")
        scoped_fail = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {real_bad} refs/heads/main {real_clean}\n", "origin")
        self.assertNotEqual(scoped_fail.returncode, 0)
        self.assertIn("docs/new-legacy.md:1:", scoped_fail.stderr)

        git(self.repo, "reset", "--hard", real_clean)
        real_bl = commit("scripts/naming-guard-baseline.json", '{"schema_version": 1, "brand_exemptions": {}, "files": {"docs/other.md": 1}}\n', "edit baseline")
        bl_fail = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {real_bl} refs/heads/main {real_clean}\n", "origin")
        self.assertNotEqual(bl_fail.returncode, 0)
        self.assertIn("docs/preexisting.md:1:", bl_fail.stderr)

        git(self.repo, "checkout", "--detach", real_clean)
        det_fail = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {real_clean} refs/heads/main {real_base}\n", "origin")
        self.assertNotEqual(det_fail.returncode, 0)
        self.assertIn("docs/preexisting.md:1:", det_fail.stderr)


if __name__ == "__main__":
    unittest.main()
