from pathlib import Path
import os
import shutil
import subprocess

try:
    from scripts.automation.githooks_test_support import (
        fast_import_branches,
        fast_import_head,
    )
    from scripts.automation.harness_helpers import git as _git
except ModuleNotFoundError:
    from githooks_test_support import (
        fast_import_branches,
        fast_import_head,
    )
    from harness_helpers import git as _git


def _write_executable(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)
    if os.name == "nt" and content.startswith("#!") and path.suffix == "":
        sh_exe = shutil.which("sh")
        if sh_exe:
            cmd_path = path.with_suffix(".cmd")
            with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as handle:
                handle.write(f'@echo off\n"{sh_exe}" "%~dp0{path.name}" %*\n')


def _write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def _shell_path(path):
    return str(path).replace("\\", "/")


class PreCommitBinaryReplayHooksMixin:
    def test_pre_commit_binary_replay_scripts_skip_cargo_and_compile_existing_files(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo_binary_replay.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        replay_paths = (
            "docs/m8/test_qualification_cases.py",
            "docs/m7/protected_journey_evidence.py",
            "scripts/m8-check.py",
            "scripts/m8_replay.py",
        )
        for rel_path in replay_paths:
            with self.subTest(path=rel_path):
                _write_text(self.repo / rel_path, "VALUE = 1\n")
                _git(self.repo, "add", rel_path)
                passed = self.run_hook(".githooks/pre-commit", env)
                self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
                self.assertIn("binary replay syntax check", passed.stdout)
                self.assertFalse(cargo_log.exists(), f"Cargo should not run for {rel_path}")
                _git(self.repo, "reset", "HEAD", rel_path)
                (self.repo / rel_path).unlink()

        # Syntax error in a staged replay script fails pre-commit without invoking Cargo.
        _write_text(self.repo / "scripts" / "m8_replay.py", "def broken(:\n")
        _git(self.repo, "add", "scripts/m8_replay.py")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("FAILED [pre-commit]: binary replay syntax check", failed.stderr)
        self.assertFalse(cargo_log.exists())

        # Deleted replay script is skipped by py_compile and still skips Cargo.
        _write_text(self.repo / "scripts" / "m8_replay.py", "VALUE = 2\n")
        _git(self.repo, "add", "scripts/m8_replay.py")
        _git(self.repo, "commit", "-m", "add replay script")
        _git(self.repo, "rm", "scripts/m8_replay.py")
        deleted = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(deleted.returncode, 0, deleted.stdout + deleted.stderr)
        self.assertNotIn("binary replay syntax check", deleted.stdout)
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_mixed_binary_replay_and_rust_crate_runs_scoped_clippy(self):
        self.init_hook_repo()
        fast_import_head(
            self.repo,
            {
                "Cargo.toml": '[workspace]\nmembers = ["crates/pqvcs-cli"]\n\n[workspace.package]\nedition = "2021"\n',
                "crates/pqvcs-cli/Cargo.toml": '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n',
                "crates/pqvcs-cli/src/main.rs": "fn main() {}\n",
            },
            "add crate",
            sync_index=True,
        )

        _write_text(self.repo / "scripts" / "m8-check.py", "OK = True\n")
        _write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        _git(self.repo, "add", "scripts/m8-check.py", "crates/pqvcs-cli/src/main.rs")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo_mixed.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)
        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("binary replay syntax check", res.stdout)
        self.assertTrue(cargo_log.exists())
        log_text = cargo_log.read_text(encoding="utf-8")
        self.assertIn("clippy --locked -p pqvcs-cli --lib --bins --tests --examples -- -D warnings", log_text)
        self.assertNotIn("--workspace", log_text)


class PrePushBinaryReplayHooksMixin:
    def test_pre_push_binary_replay_scripts_skip_worker_and_run_unittest_or_py_compile(self):
        self.init_hook_repo()
        bin_dir = self.tmp_root / "replay_push_bin"
        bin_dir.mkdir()
        _write_executable(
            bin_dir / "pwsh",
            "#!/bin/sh\nprintf 'pwsh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n",
        )
        prev_sha = fast_import_head(
            self.repo,
            {"scripts/check.sh": ("100755", "#!/usr/bin/env bash\nprintf 'sh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\n")},
            "record check.sh args",
        )

        replay_paths = (
            "docs/m8/test_qualification_cases.py",
            "docs/m7/protected_journey_evidence.py",
            "scripts/m8-check.py",
            "scripts/m8_replay.py",
        )
        stub_replay = (
            "# posix-shim-stub\n"
            "# log-env-val: HOOK_TEST_REPLAY_LOG ORD_M8_REPLAY_BIN\n"
            "# require-env: ORD_M8_REPLAY_BIN\n"
            "import os\nimport unittest\n\n\n"
            "class StubReplayTest(unittest.TestCase):\n"
            "    def test_ord_env(self):\n"
            "        marker = os.environ.get('HOOK_TEST_REPLAY_LOG')\n"
            "        if marker:\n"
            "            with open(marker, 'a', encoding='utf-8') as handle:\n"
            "                handle.write(os.environ.get('ORD_M8_REPLAY_BIN', '') + '\\n')\n"
            "        self.assertTrue(os.environ.get('ORD_M8_REPLAY_BIN'))\n"
        )
        branch_specs = []
        parent = prev_sha
        for idx, rel_path in enumerate(replay_paths):
            _write_text(self.repo / rel_path, stub_replay)
            bname = f"replay-{idx}"
            branch_specs.append((bname, parent, {rel_path: stub_replay}, f"update {rel_path}"))
            parent = bname
        branch_specs.extend(
            [
                ("replay-env", parent, {"scripts/m8_replay.py": "VALUE = 42\n"}, "edit replay with ORD_M8_REPLAY_BIN"),
                ("replay-target", "replay-env", {"scripts/m8-check.py": "VALUE = 43\n"}, "edit m8-check with target/debug/ord"),
                ("replay-bad", "replay-target", {"scripts/m8_replay.py": "def broken(:\n"}, "break replay syntax"),
            ]
        )
        shas = fast_import_branches(self.repo, branch_specs)

        # Without an ord binary, pushing any of the four replay scripts skips check.sh/check.ps1
        # and runs py_compile on the changed replay script.
        for idx, rel_path in enumerate(replay_paths):
            with self.subTest(mode="py_compile", path=rel_path):
                check_log = self.tmp_root / f"check_compile_{Path(rel_path).stem}.log"
                env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)
                env.pop("ORD_M8_REPLAY_BIN", None)
                env["CARGO_TARGET_DIR"] = _shell_path(self.tmp_root / "empty_target")
                cur_sha = shas[f"replay-{idx}"]

                res = self.run_hook(
                    ".githooks/pre-push",
                    env,
                    f"refs/heads/main {cur_sha} refs/heads/main {prev_sha}\n",
                    "origin",
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("binary replay syntax check", res.stdout)
                self.assertIn("skipping full check suite", res.stdout)
                self.assertFalse(check_log.exists(), f"worker check should not run for {rel_path}")
                prev_sha = cur_sha

        # When ORD_M8_REPLAY_BIN is available, pre-push runs unittest on docs/m8/test_qualification_cases.py
        # and still skips scripts/check.sh --worker --workspace.
        fake_ord = self.tmp_root / "fake-ord"
        _write_executable(fake_ord, "#!/bin/sh\nexit 0\n")
        replay_log = self.tmp_root / "replay_unittest_env.log"
        check_log = self.tmp_root / "check_unittest_env.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CHECK_LOG=check_log,
            HOOK_TEST_REPLAY_LOG=replay_log,
            ORD_M8_REPLAY_BIN=fake_ord,
        )
        cur_sha = shas["replay-env"]

        res_env = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {cur_sha} refs/heads/main {prev_sha}\n",
            "origin",
        )
        self.assertEqual(res_env.returncode, 0, res_env.stdout + res_env.stderr)
        self.assertIn("binary replay conformance tests", res_env.stdout)
        self.assertIn("skipping full check suite", res_env.stdout)
        self.assertFalse(check_log.exists())
        self.assertEqual(replay_log.read_text(encoding="utf-8").strip(), _shell_path(fake_ord))
        prev_sha = cur_sha

        # When target/debug/ord exists (without ORD_M8_REPLAY_BIN), pre-push reuses it.
        target_ord = self.repo / "target" / "debug" / "ord"
        target_ord.parent.mkdir(parents=True, exist_ok=True)
        _write_executable(target_ord, "#!/bin/sh\nexit 0\n")
        replay_log_target = self.tmp_root / "replay_unittest_target.log"
        check_log_target = self.tmp_root / "check_unittest_target.log"
        env_target = self.hook_env(
            bin_dir,
            HOOK_TEST_CHECK_LOG=check_log_target,
            HOOK_TEST_REPLAY_LOG=replay_log_target,
        )
        env_target.pop("ORD_M8_REPLAY_BIN", None)
        env_target.pop("CARGO_TARGET_DIR", None)
        cur_sha = shas["replay-target"]

        res_target = self.run_hook(
            ".githooks/pre-push",
            env_target,
            f"refs/heads/main {cur_sha} refs/heads/main {prev_sha}\n",
            "origin",
        )
        self.assertEqual(res_target.returncode, 0, res_target.stdout + res_target.stderr)
        self.assertIn("binary replay conformance tests", res_target.stdout)
        self.assertIn("skipping full check suite", res_target.stdout)
        self.assertFalse(check_log_target.exists())
        self.assertTrue(
            replay_log_target.read_text(encoding="utf-8").strip().endswith("/target/debug/ord"),
            replay_log_target.read_text(encoding="utf-8"),
        )
        prev_sha = cur_sha

        # Syntax error in a pushed replay script fails pre-push when falling back to py_compile.
        target_ord.unlink()
        check_log_bad = self.tmp_root / "check_bad_syntax.log"
        env_bad = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log_bad)
        env_bad.pop("ORD_M8_REPLAY_BIN", None)
        env_bad["CARGO_TARGET_DIR"] = _shell_path(self.tmp_root / "empty_target")
        _write_text(self.repo / "scripts" / "m8_replay.py", "def broken(:\n")
        bad_sha = shas["replay-bad"]

        res_bad = self.run_hook(
            ".githooks/pre-push",
            env_bad,
            f"refs/heads/main {bad_sha} refs/heads/main {prev_sha}\n",
            "origin",
        )
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("FAILED [pre-push]: binary replay syntax check", res_bad.stderr)
        self.assertFalse(check_log_bad.exists())


class BinaryReplayHooksMixin(PreCommitBinaryReplayHooksMixin, PrePushBinaryReplayHooksMixin):
    pass
