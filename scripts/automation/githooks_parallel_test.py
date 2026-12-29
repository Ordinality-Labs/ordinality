import os
import shutil
import signal
import subprocess
import sys
import time

try:
    from scripts.automation.githooks_test_support import git, shell_path, write_executable, write_text
except ModuleNotFoundError:
    from githooks_test_support import git, shell_path, write_executable, write_text

PINNED_SHA = "a" * 40

SLOW_CHILD_AUTOMATION_STUB = (
    "import os, subprocess, sys\n"
    "log_path = os.environ.get('HOOK_TEST_AUTOMATION_LOG')\n"
    "if log_path:\n"
    "    with open(log_path, 'a', encoding='utf-8') as h:\n"
    "        h.write('started\\n')\n"
    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
    "pids_path = os.environ.get('HOOK_TEST_DESCENDANTS_FILE')\n"
    "if pids_path:\n"
    "    with open(pids_path, 'w', encoding='utf-8') as h:\n"
    "        h.write(f'{os.getpid()}\\n{child.pid}\\n')\n"
    "ready_path = os.environ.get('HOOK_TEST_READY_FILE')\n"
    "if ready_path:\n"
    "    with open(ready_path, 'w', encoding='utf-8') as h:\n"
    "        h.write('ready\\n')\n"
    "sys.exit(child.wait())\n"
)


def _wait_for_path(path, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.02)
    return path.exists()


def _is_pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_for_pids_dead(pids, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alive = [pid for pid in pids if _is_pid_alive(pid)]
        if not alive:
            return []
        time.sleep(0.02)
    return [pid for pid in pids if _is_pid_alive(pid)]


def _force_kill_pids(pids):
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _sigint_hook_command(*command):
    return [
        sys.executable,
        "-c",
        "import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); "
        "os.execv(sys.argv[1], sys.argv[1:])",
        *command,
    ]


class ParallelPreCommitHooksMixin:
    def test_pre_commit_concurrent_hygiene_guards_deterministic_output_and_failure_propagation(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "hook_tmp"
        custom_tmp.mkdir()
        index_log = self.tmp_root / "hygiene-index.log"

        write_text(self.repo / "docs" / "concurrent.md", "clean doc\n")
        git(self.repo, "add", "docs/concurrent.md")

        # Stub both guards to verify deterministic ordering, GIT_INDEX_FILE preservation,
        # exact exit code propagation, and temp-dir cleanup.
        write_text(
            self.repo / "scripts" / "privacy-guard.py",
            "import os, sys, time\n"
            "time.sleep(0.05)\n"
            "if os.environ.get('HOOK_TEST_INDEX_LOG'):\n"
            "    with open(os.environ['HOOK_TEST_INDEX_LOG'], 'a', encoding='utf-8') as h:\n"
            "        h.write('privacy:' + os.environ.get('GIT_INDEX_FILE', '') + '\\n')\n"
            "print('privacy-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_PRIVACY_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('privacy-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )
        write_text(
            self.repo / "scripts" / "naming-guard.py",
            "import os, sys\n"
            "if os.environ.get('HOOK_TEST_INDEX_LOG'):\n"
            "    with open(os.environ['HOOK_TEST_INDEX_LOG'], 'a', encoding='utf-8') as h:\n"
            "        h.write('naming:' + os.environ.get('GIT_INDEX_FILE', '') + '\\n')\n"
            "print('naming-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_NAMING_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('naming-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )

        alt_index = self.tmp_root / "concurrent.index"
        shutil.copy2(self.repo / ".git" / "index", alt_index)

        def run_case(privacy_rc, naming_rc):
            if index_log.exists():
                index_log.unlink()
            env = self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_INDEX_LOG=index_log,
                TMPDIR=custom_tmp,
                RUNNER_TEMP=custom_tmp,
                GIT_INDEX_FILE=alt_index,
            )
            env["HOOK_TEST_PRIVACY_RC"] = str(privacy_rc)
            env["HOOK_TEST_NAMING_RC"] = str(naming_rc)
            return self.run_hook(".githooks/pre-commit", env)

        # 1. Both pass: deterministic stdout order even though privacy sleeps longer,
        # GIT_INDEX_FILE preserved for both, and temp dir cleaned up via trap.
        ok = run_case(0, 0)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertLess(
            ok.stdout.index("==> [pre-commit] privacy and hygiene guard"),
            ok.stdout.index("==> [pre-commit] naming hygiene guard"),
        )
        self.assertLess(
            ok.stdout.index("privacy-stdout"),
            ok.stdout.index("naming-stdout"),
        )
        logged_indices = set(index_log.read_text(encoding="utf-8").splitlines())
        self.assertEqual(
            logged_indices,
            {f"privacy:{shell_path(alt_index)}", f"naming:{shell_path(alt_index)}"},
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 2. Only privacy fails -> exact exit code propagated, deterministic output, temp cleaned.
        priv_fail = run_case(7, 0)
        self.assertEqual(priv_fail.returncode, 7, priv_fail.stdout + priv_fail.stderr)
        self.assertIn("privacy-stderr-fail", priv_fail.stderr)
        self.assertIn("FAILED [pre-commit]: privacy and hygiene guard", priv_fail.stderr)
        self.assertNotIn("FAILED [pre-commit]: naming hygiene guard", priv_fail.stderr)
        self.assertIn("==> [pre-commit] naming hygiene guard", priv_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 3. Only naming fails -> exact exit code propagated, deterministic output, temp cleaned.
        name_fail = run_case(0, 9)
        self.assertEqual(name_fail.returncode, 9, name_fail.stdout + name_fail.stderr)
        self.assertIn("naming-stderr-fail", name_fail.stderr)
        self.assertIn("FAILED [pre-commit]: naming hygiene guard", name_fail.stderr)
        self.assertNotIn("FAILED [pre-commit]: privacy and hygiene guard", name_fail.stderr)
        self.assertIn("==> [pre-commit] privacy and hygiene guard", name_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 4. Both fail -> both failure diagnostics emitted in deterministic order.
        both_fail = run_case(5, 6)
        self.assertEqual(both_fail.returncode, 5, both_fail.stdout + both_fail.stderr)
        self.assertLess(
            both_fail.stderr.index("FAILED [pre-commit]: privacy and hygiene guard"),
            both_fail.stderr.index("FAILED [pre-commit]: naming hygiene guard"),
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_runs_multiple_enabled_python_checks_concurrently(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "multi_py_tmp"
        custom_tmp.mkdir()
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )

        # Stage changes enabling action_pins, automation, and m8_lab simultaneously.
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-multi\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
        )
        write_text(
            self.repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(3 + 3, 6)\n",
        )
        git(
            self.repo,
            "add",
            ".github/workflows/sample.yml",
            "scripts/automation/test_sample.py",
            "scripts/m8_lab/test_sample.py",
        )

        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        idx_pins = passed.stdout.index("==> [pre-commit] GitHub Actions SHA pinning")
        idx_auto = passed.stdout.index("==> [pre-commit] automation unit tests")
        idx_m8 = passed.stdout.index("==> [pre-commit] M8 lab unit tests")
        self.assertLess(idx_pins, idx_auto)
        self.assertLess(idx_auto, idx_m8)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        self.assertFalse(cargo_log.exists())

        # Break m8_lab while action_pins and automation remain green -> fails reliably.
        write_text(
            self.repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_broken(self):\n        self.assertEqual(1, 2)\n",
        )
        git(self.repo, "add", "scripts/m8_lab/test_sample.py")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("==> [pre-commit] GitHub Actions SHA pinning", failed.stdout)
        self.assertIn("==> [pre-commit] automation unit tests", failed.stdout)
        self.assertIn("==> [pre-commit] M8 lab unit tests", failed.stdout)
        self.assertIn("FAILED [pre-commit]: M8 lab unit tests", failed.stderr)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_ci_only_and_gitattributes_skip_cargo_and_scope_mixed_crate(self):
        self.init_hook_repo()
        write_text(self.repo / "crates" / "pqvcs-bench" / "Cargo.toml", '[package]\nname = "pqvcs-bench"\nversion = "0.1.0"\n')
        write_text(self.repo / "crates" / "pqvcs-bench" / "src" / "lib.rs", "pub fn bench() {}\n")
        git(self.repo, "add", "crates")
        git(self.repo, "commit", "-m", "add pqvcs-bench stub")

        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo_ci_only.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        for rel_path, content in (
            (".config/linux-shard-weights.json", "{}\n"),
            ("scripts/prune-target-cache.py", "# prune\n"),
            ("actions/setup-ci-tools/action.yml", f"name: setup\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@{PINNED_SHA}\n"),
            ("scripts/agent-workflows-doc-smoke.sh", "#!/usr/bin/env bash\nexit 0\n"),
            (".gitattributes", "* text=auto eol=lf\n"),
        ):
            with self.subTest(standalone_pre_commit=rel_path):
                if cargo_log.exists():
                    cargo_log.unlink()
                write_text(self.repo / rel_path, content)
                git(self.repo, "add", rel_path)
                res = self.run_hook(".githooks/pre-commit", env)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertFalse(cargo_log.exists(), f"{rel_path} should skip Cargo in pre-commit")
                git(self.repo, "reset", "--hard", "HEAD")

        # Mixed leaf crate + CI-only config + .gitattributes scopes clippy to pqvcs-bench.
        write_text(self.repo / "crates" / "pqvcs-bench" / "src" / "lib.rs", "pub fn bench() -> u32 { 1 }\n")
        write_text(self.repo / ".config" / "linux-shard-weights.json", '{"s":1}\n')
        write_text(self.repo / ".gitattributes", "* text=auto eol=lf\n*.bin binary\n")
        git(self.repo, "add", "crates/pqvcs-bench/src/lib.rs", ".config/linux-shard-weights.json", ".gitattributes")
        mixed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(mixed.returncode, 0, mixed.stdout + mixed.stderr)
        mixed_calls = cargo_log.read_text(encoding="utf-8")
        self.assertIn("clippy --locked -p pqvcs-bench --lib --bins --tests --examples -- -D warnings", mixed_calls)
        self.assertNotIn("--workspace", mixed_calls)

    def test_pre_commit_early_hygiene_failure_gates_heavy_jobs_and_exits_fast(self):
        self.init_hook_repo(cargo_env_fails=True, real_action_pins=True, real_m8_lab=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "pre_commit_gate_cargo.log"
        custom_tmp = self.tmp_root / "pre_commit_gate_tmp"
        custom_tmp.mkdir()
        automation_log = self.tmp_root / "pre_commit_automation_started.log"
        descendants_file = self.tmp_root / "pre_commit_descendants.pids"

        write_text(
            self.repo / "scripts" / "privacy-guard.py",
            "import sys\nprint('privacy-hygiene-violation', file=sys.stderr)\nsys.exit(11)\n",
        )
        write_text(self.repo / "scripts" / "automation" / "run_tests.py", SLOW_CHILD_AUTOMATION_STUB)
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-gate\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        write_text(
            self.repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        git(
            self.repo,
            "add",
            ".github/workflows/sample.yml",
            "scripts/automation/test_sample.py",
            "scripts/m8_lab/test_sample.py",
        )

        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_AUTOMATION_LOG=automation_log,
            HOOK_TEST_DESCENDANTS_FILE=descendants_file,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )
        started = time.monotonic()
        result = self.run_hook(".githooks/pre-commit", env)
        elapsed = time.monotonic() - started

        self.assertEqual(result.returncode, 11, result.stdout + result.stderr)
        self.assertIn("FAILED [pre-commit]: privacy and hygiene guard", result.stderr)
        self.assertFalse(automation_log.exists(), "heavy automation stub should not run when hygiene fails")
        self.assertFalse(descendants_file.exists(), "no slow child should be spawned on early hygiene failure")
        self.assertLess(elapsed, 5.0, f"early hygiene failure took too long: {elapsed:.2f}s")
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_sigint_terminates_background_process_trees(self):
        if os.name == "nt":
            self.skipTest("POSIX SIGINT process-tree test")
        self.init_hook_repo(cargo_env_fails=True, real_action_pins=True, real_m8_lab=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "pre_commit_sigint_cargo.log"
        custom_tmp = self.tmp_root / "pre_commit_sigint_tmp"
        custom_tmp.mkdir()
        descendants_file = self.tmp_root / "pre_commit_sigint_descendants.pids"
        ready_file = self.tmp_root / "pre_commit_sigint_ready"

        write_text(self.repo / "scripts" / "automation" / "run_tests.py", SLOW_CHILD_AUTOMATION_STUB)
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-sigint\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        write_text(
            self.repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        git(
            self.repo,
            "add",
            ".github/workflows/sample.yml",
            "scripts/automation/test_sample.py",
            "scripts/m8_lab/test_sample.py",
        )

        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_DESCENDANTS_FILE=descendants_file,
            HOOK_TEST_READY_FILE=ready_file,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )
        recorded_pids = []
        proc = subprocess.Popen(
            _sigint_hook_command(self.sh, ".githooks/pre-commit"),
            cwd=self.repo,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            self.assertTrue(_wait_for_path(ready_file, timeout=5.0), "background automation stub did not become ready")
            recorded_pids = [
                int(line) for line in descendants_file.read_text(encoding="utf-8").splitlines() if line.strip()
            ]
            self.assertEqual(len(recorded_pids), 2)
            self.assertTrue(any(_is_pid_alive(pid) for pid in recorded_pids))

            sent_at = time.monotonic()
            proc.send_signal(signal.SIGINT)
            stdout, stderr = proc.communicate(timeout=5.0)
            elapsed = time.monotonic() - sent_at

            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            self.assertLess(elapsed, 5.0, f"SIGINT teardown hung: {elapsed:.2f}s")
            survivors = _wait_for_pids_dead(recorded_pids, timeout=2.0)
            self.assertEqual(survivors, [], f"surviving descendants after SIGINT: {survivors}")
            self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
            _force_kill_pids(recorded_pids)


class ParallelPrePushHooksMixin:
    def test_pre_push_concurrent_hygiene_guards_deterministic_output_and_failure_propagation(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "pre_push_hygiene_tmp"
        custom_tmp.mkdir()

        write_text(
            self.repo / "scripts" / "privacy-guard.py",
            "import os, sys, time\n"
            "time.sleep(0.05)\n"
            "print('privacy-push-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_PRIVACY_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('privacy-push-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )
        write_text(
            self.repo / "scripts" / "naming-guard.py",
            "import os, sys\n"
            "print('naming-push-stdout')\n"
            "rc = int(os.environ.get('HOOK_TEST_NAMING_RC', '0'))\n"
            "if rc != 0:\n"
            "    print('naming-push-stderr-fail', file=sys.stderr)\n"
            "sys.exit(rc)\n",
        )
        git(self.repo, "add", "scripts/privacy-guard.py", "scripts/naming-guard.py")
        git(self.repo, "commit", "-m", "stub hygiene guards for pre-push")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "commit", "--allow-empty", "-m", "empty commit for hygiene guard test")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        def run_case(privacy_rc, naming_rc):
            env = self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                TMPDIR=custom_tmp,
                RUNNER_TEMP=custom_tmp,
            )
            env["HOOK_TEST_PRIVACY_RC"] = str(privacy_rc)
            env["HOOK_TEST_NAMING_RC"] = str(naming_rc)
            return self.run_hook(".githooks/pre-push", env, stdin_text, "origin")

        ok = run_case(0, 0)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertLess(
            ok.stdout.index("==> [pre-push] privacy and hygiene guard"),
            ok.stdout.index("==> [pre-push] naming hygiene guard"),
        )
        self.assertLess(
            ok.stdout.index("privacy-push-stdout"),
            ok.stdout.index("naming-push-stdout"),
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        priv_fail = run_case(7, 0)
        self.assertEqual(priv_fail.returncode, 7, priv_fail.stdout + priv_fail.stderr)
        self.assertIn("privacy-push-stderr-fail", priv_fail.stderr)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", priv_fail.stderr)
        self.assertNotIn("FAILED [pre-push]: naming hygiene guard", priv_fail.stderr)
        self.assertIn("==> [pre-push] naming hygiene guard", priv_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        name_fail = run_case(0, 9)
        self.assertEqual(name_fail.returncode, 9, name_fail.stdout + name_fail.stderr)
        self.assertIn("naming-push-stderr-fail", name_fail.stderr)
        self.assertIn("FAILED [pre-push]: naming hygiene guard", name_fail.stderr)
        self.assertNotIn("FAILED [pre-push]: privacy and hygiene guard", name_fail.stderr)
        self.assertIn("==> [pre-push] privacy and hygiene guard", name_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        both_fail = run_case(5, 6)
        self.assertEqual(both_fail.returncode, 5, both_fail.stdout + both_fail.stderr)
        self.assertLess(
            both_fail.stderr.index("FAILED [pre-push]: privacy and hygiene guard"),
            both_fail.stderr.index("FAILED [pre-push]: naming hygiene guard"),
        )
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_push_runs_docs_static_and_other_python_checks_concurrently(self):
        self.init_hook_repo(cargo_env_fails=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "cargo.log"
        custom_tmp = self.tmp_root / "pre_push_multi_py_tmp"
        custom_tmp.mkdir()
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )

        # Stub the 3 docs_static checks so we can verify deterministic flush order and failure propagation.
        write_text(
            self.repo / "scripts" / "test_doc_honesty.py",
            "import os, time, unittest\n\n\n"
            "class DocHonestyParallelStub(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        time.sleep(0.05)\n"
            "        if os.environ.get('HOOK_FAIL_STEP') == 'doc_honesty':\n"
            "            self.fail('synthetic doc honesty failure')\n",
        )
        write_text(
            self.repo / "scripts" / "check-cli-docs-coverage.py",
            "import os, sys\n"
            "print('cli-docs-ok')\n"
            "if os.environ.get('HOOK_FAIL_STEP') == 'cli_docs':\n"
            "    print('synthetic cli docs failure', file=sys.stderr)\n"
            "    sys.exit(3)\n",
        )
        write_text(
            self.repo / "docs" / "prototypes" / "prototype_audit.py",
            "import os, sys\n"
            "print('prototype-audit-ok')\n"
            "if os.environ.get('HOOK_FAIL_STEP') == 'prototype_audit':\n"
            "    print('synthetic prototype audit failure', file=sys.stderr)\n"
            "    sys.exit(4)\n",
        )
        git(
            self.repo,
            "add",
            "scripts/test_doc_honesty.py",
            "scripts/check-cli-docs-coverage.py",
            "docs/prototypes/prototype_audit.py",
        )
        git(self.repo, "commit", "-m", "stub docs_static checks for parallel pre-push test")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        # Commit changes triggering docs_static, action_pins, automation, and m8_lab together.
        write_text(self.repo / "docs" / "parallel_check.md", "# Parallel pre-push doc\n")
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-multi\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "trigger.py",
            "# trigger automation scope\n",
        )
        write_text(
            self.repo / "scripts" / "m8_lab" / "trigger.py",
            "# trigger m8_lab scope\n",
        )
        git(
            self.repo,
            "add",
            "docs/parallel_check.md",
            ".github/workflows/sample.yml",
            "scripts/automation/trigger.py",
            "scripts/m8_lab/trigger.py",
        )
        git(self.repo, "commit", "-m", "trigger docs_static + action_pins + automation + m8_lab")
        head_sha = git(self.repo, "rev-parse", "HEAD")
        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        passed = self.run_hook(".githooks/pre-push", env, stdin_text, "origin")
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        headers = [
            "==> [pre-push] documentation honesty check",
            "==> [pre-push] CLI user-guide documentation coverage",
            "==> [pre-push] prototype suite audit",
            "==> [pre-push] GitHub Actions SHA pinning",
            "==> [pre-push] automation unit tests",
            "==> [pre-push] M8 lab unit tests",
        ]
        positions = [passed.stdout.index(h) for h in headers]
        self.assertEqual(positions, sorted(positions), passed.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        self.assertFalse(cargo_log.exists())

        # Fail one docs_static check -> exact exit code propagated, all steps flushed, temp cleaned.
        fail_env = env.copy()
        fail_env["HOOK_FAIL_STEP"] = "cli_docs"
        failed = self.run_hook(".githooks/pre-push", fail_env, stdin_text, "origin")
        self.assertEqual(failed.returncode, 3, failed.stdout + failed.stderr)
        for h in headers:
            self.assertIn(h, failed.stdout)
        self.assertIn("synthetic cli docs failure", failed.stderr)
        self.assertIn("FAILED [pre-push]: CLI user-guide documentation coverage", failed.stderr)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_commit_overlaps_deps_checks_with_clippy_and_propagates_all_failures(self):
        self.init_hook_repo()
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "deps_rust_cargo.log"
        custom_tmp = self.tmp_root / "deps_rust_tmp"
        custom_tmp.mkdir()
        target_dir = self.tmp_root / "deps_rust_target"

        # Replace cargo stub so we can inject failures in build/firewall/deny/clippy
        # and verify overlap markers.
        write_executable(
            bin_dir / "cargo",
            "#!/bin/sh\n"
            "printf '%s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\n"
            "if [ \"${1:-}\" = \"build\" ]; then\n"
            "  case \" $* \" in\n"
            "    *' pqvcs-build-firewall '*)\n"
            "      _tdir=\"${CARGO_TARGET_DIR:-target}/debug\"\n"
            "      mkdir -p \"$_tdir\"\n"
            "      cat > \"$_tdir/pqvcs-build-firewall\" <<'FWEOF'\n"
            "#!/bin/sh\n"
            "printf 'firewall %s\\n' \"$*\" >> \"$HOOK_TEST_CARGO_LOG\"\n"
            "if [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"firewall\" ]; then\n"
            "  printf 'simulated firewall violation\\n' >&2\n"
            "  exit 23\n"
            "fi\n"
            "exit 0\n"
            "FWEOF\n"
            "      chmod 755 \"$_tdir/pqvcs-build-firewall\"\n"
            "      cp \"$_tdir/pqvcs-build-firewall\" \"$_tdir/pqvcs-build-firewall.exe\" 2>/dev/null || true\n"
            "      ;;\n"
            "  esac\n"
            "fi\n"
            "if [ \"${1:-}\" = \"deny\" ] && [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"deny\" ]; then\n"
            "  printf 'simulated cargo deny violation\\n' >&2\n"
            "  exit 29\n"
            "fi\n"
            "if [ \"${1:-}\" = \"clippy\" ] && [ \"${HOOK_TEST_FAIL_STEP:-}\" = \"clippy\" ]; then\n"
            "  printf 'simulated clippy violation\\n' >&2\n"
            "  exit 31\n"
            "fi\n"
            "exit 0\n",
        )

        # Stage both a Rust source file and Cargo.toml so both rust=true and deps=true.
        write_text(self.repo / "Cargo.toml", '[workspace]\nmembers = ["crates/demo"]\n')
        write_text(
            self.repo / "crates" / "demo" / "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n',
        )
        write_text(self.repo / "crates" / "demo" / "src" / "lib.rs", "pub fn demo() -> u32 { 1 }\n")
        git(self.repo, "add", "Cargo.toml", "crates/demo/Cargo.toml", "crates/demo/src/lib.rs")

        def run_case(fail_step=""):
            if cargo_log.exists():
                cargo_log.unlink()
            env = self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                CARGO_TARGET_DIR=target_dir,
                TMPDIR=custom_tmp,
                RUNNER_TEMP=custom_tmp,
            )
            env["HOOK_TEST_FAIL_STEP"] = fail_step
            return self.run_hook(".githooks/pre-commit", env)

        # 1. Passing run: deterministic flush order, shared metadata, temp cleaned up.
        ok = run_case()
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        idx_build = ok.stdout.index("==> [pre-commit] cargo build (pqvcs-build-firewall)")
        idx_meta = ok.stdout.index("==> [pre-commit] cargo metadata (shared dependency graph)")
        idx_clippy = ok.stdout.index("==> [pre-commit] cargo clippy")
        idx_fw = ok.stdout.index("==> [pre-commit] locked dependency qualification and build firewall")
        idx_deny = ok.stdout.index("==> [pre-commit] cargo deny check")
        self.assertLess(idx_build, idx_meta)
        self.assertLess(idx_meta, idx_clippy)
        self.assertLess(idx_clippy, idx_fw)
        self.assertLess(idx_fw, idx_deny)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 2. Firewall violation fails with exact exit code and deterministic flush.
        fw_fail = run_case("firewall")
        self.assertEqual(fw_fail.returncode, 23, fw_fail.stdout + fw_fail.stderr)
        self.assertIn("simulated firewall violation", fw_fail.stderr)
        self.assertIn("FAILED [pre-commit]: locked dependency qualification and build firewall", fw_fail.stderr)
        self.assertIn("==> [pre-commit] cargo deny check", fw_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 3. cargo deny violation fails with exact exit code and deterministic flush.
        deny_fail = run_case("deny")
        self.assertEqual(deny_fail.returncode, 29, deny_fail.stdout + deny_fail.stderr)
        self.assertIn("simulated cargo deny violation", deny_fail.stderr)
        self.assertIn("FAILED [pre-commit]: cargo deny check", deny_fail.stderr)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

        # 4. Clippy violation fails with exact exit code and still flushes background deps checks.
        clippy_fail = run_case("clippy")
        self.assertEqual(clippy_fail.returncode, 31, clippy_fail.stdout + clippy_fail.stderr)
        self.assertIn("simulated clippy violation", clippy_fail.stderr)
        self.assertIn("FAILED [pre-commit]: cargo clippy", clippy_fail.stderr)
        self.assertIn("==> [pre-commit] locked dependency qualification and build firewall", clippy_fail.stdout)
        self.assertIn("==> [pre-commit] cargo deny check", clippy_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-commit-*")), [])

    def test_pre_push_ci_only_and_gitattributes_skip_worker_and_scope_mixed_crate(self):
        self.init_hook_repo()
        write_text(self.repo / "crates" / "pqvcs-bench" / "Cargo.toml", '[package]\nname = "pqvcs-bench"\nversion = "0.1.0"\n')
        write_text(self.repo / "crates" / "pqvcs-bench" / "src" / "lib.rs", "pub fn bench() {}\n")
        write_executable(self.repo / "scripts" / "check.sh", '#!/bin/sh\nprintf \'sh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        git(self.repo, "add", "crates", "scripts/check.sh")
        git(self.repo, "commit", "-m", "add pqvcs-bench stub and check.sh")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.tmp_root / "ci_only_push_bin"
        bin_dir.mkdir()
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        check_log = self.tmp_root / "ci_only_push_check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CHECK_LOG=check_log)

        prev_sha = base_sha
        for rel_path, content in (
            (".config/linux-shard-weights.json", "{}\n"),
            ("scripts/prune-target-cache.py", "# prune\n"),
            ("actions/setup-ci-tools/action.yml", f"name: setup\nruns:\n  using: composite\n  steps:\n    - uses: actions/checkout@{PINNED_SHA}\n"),
            (".gitattributes", "* text=auto eol=lf\n"),
        ):
            with self.subTest(standalone_pre_push=rel_path):
                if check_log.exists():
                    check_log.unlink()
                write_text(self.repo / rel_path, content)
                git(self.repo, "add", rel_path)
                git(self.repo, "commit", "-m", f"touch {rel_path}")
                head_sha = git(self.repo, "rev-parse", "HEAD")
                res = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {head_sha} refs/heads/main {prev_sha}\n", "origin")
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertFalse(check_log.exists(), f"{rel_path} should skip worker in pre-push")
                prev_sha = head_sha

        # Mixed leaf crate + CI-only config + .gitattributes scopes worker to --package pqvcs-bench.
        write_text(self.repo / "crates" / "pqvcs-bench" / "src" / "lib.rs", "pub fn bench() -> u32 { 2 }\n")
        write_text(self.repo / ".config" / "linux-shard-weights.json", '{"s":2}\n')
        write_text(self.repo / ".gitattributes", "* text=auto eol=lf\n*.bin binary\n")
        git(self.repo, "add", "crates/pqvcs-bench/src/lib.rs", ".config/linux-shard-weights.json", ".gitattributes")
        git(self.repo, "commit", "-m", "mixed bench and ci-only config")
        mixed_sha = git(self.repo, "rev-parse", "HEAD")
        res_mixed = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {mixed_sha} refs/heads/main {prev_sha}\n", "origin")
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        mixed_out = check_log.read_text(encoding="utf-8")
        self.assertIn("--package pqvcs-bench", mixed_out)
        self.assertNotIn("--workspace", mixed_out)

    def test_pre_push_early_hygiene_failure_gates_heavy_jobs_and_exits_fast(self):
        self.init_hook_repo(cargo_env_fails=True, real_action_pins=True, real_m8_lab=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "pre_push_gate_cargo.log"
        custom_tmp = self.tmp_root / "pre_push_gate_tmp"
        custom_tmp.mkdir()
        automation_log = self.tmp_root / "pre_push_automation_started.log"
        descendants_file = self.tmp_root / "pre_push_descendants.pids"

        write_text(
            self.repo / "scripts" / "privacy-guard.py",
            "import sys\nprint('privacy-push-hygiene-violation', file=sys.stderr)\nsys.exit(12)\n",
        )
        write_text(self.repo / "scripts" / "automation" / "run_tests.py", SLOW_CHILD_AUTOMATION_STUB)
        git(self.repo, "add", "scripts/privacy-guard.py", "scripts/automation/run_tests.py")
        git(self.repo, "commit", "-m", "stub hygiene failure and slow automation")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "docs" / "gate_check.md", "# Gate check\n")
        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-gate\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        write_text(
            self.repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        git(
            self.repo,
            "add",
            "docs/gate_check.md",
            ".github/workflows/sample.yml",
            "scripts/automation/test_sample.py",
            "scripts/m8_lab/test_sample.py",
        )
        git(self.repo, "commit", "-m", "trigger docs_static + action_pins + automation + m8_lab")
        head_sha = git(self.repo, "rev-parse", "HEAD")
        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_AUTOMATION_LOG=automation_log,
            HOOK_TEST_DESCENDANTS_FILE=descendants_file,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )
        started = time.monotonic()
        result = self.run_hook(".githooks/pre-push", env, stdin_text, "origin")
        elapsed = time.monotonic() - started

        self.assertEqual(result.returncode, 12, result.stdout + result.stderr)
        self.assertIn("FAILED [pre-push]: privacy and hygiene guard", result.stderr)
        self.assertFalse(automation_log.exists(), "heavy automation stub should not start before hygiene passes")
        self.assertFalse(descendants_file.exists(), "no slow child should be spawned on early hygiene failure")
        self.assertLess(elapsed, 5.0, f"early hygiene failure took too long: {elapsed:.2f}s")
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        self.assertFalse(cargo_log.exists())

    def test_pre_push_sigint_terminates_background_process_trees(self):
        if os.name == "nt":
            self.skipTest("POSIX SIGINT process-tree test")
        self.init_hook_repo(cargo_env_fails=True, real_action_pins=True, real_m8_lab=True)
        bin_dir = self.make_cargo_stubs()
        cargo_log = self.tmp_root / "pre_push_sigint_cargo.log"
        custom_tmp = self.tmp_root / "pre_push_sigint_tmp"
        custom_tmp.mkdir()
        descendants_file = self.tmp_root / "pre_push_sigint_descendants.pids"
        ready_file = self.tmp_root / "pre_push_sigint_ready"

        write_text(self.repo / "scripts" / "automation" / "run_tests.py", SLOW_CHILD_AUTOMATION_STUB)
        git(self.repo, "add", "scripts/automation/run_tests.py")
        git(self.repo, "commit", "-m", "stub slow automation for pre-push sigint")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(
            self.repo / ".github" / "workflows" / "sample.yml",
            f"name: sample-sigint\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
        )
        write_text(
            self.repo / "scripts" / "automation" / "test_sample.py",
            "import unittest\n\n\nclass SampleTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        write_text(
            self.repo / "scripts" / "m8_lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        git(
            self.repo,
            "add",
            ".github/workflows/sample.yml",
            "scripts/automation/test_sample.py",
            "scripts/m8_lab/test_sample.py",
        )
        git(self.repo, "commit", "-m", "trigger parallel pre-push python batch")
        head_sha = git(self.repo, "rev-parse", "HEAD")
        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_DESCENDANTS_FILE=descendants_file,
            HOOK_TEST_READY_FILE=ready_file,
            TMPDIR=custom_tmp,
            RUNNER_TEMP=custom_tmp,
        )
        recorded_pids = []
        proc = subprocess.Popen(
            _sigint_hook_command(self.sh, ".githooks/pre-push", "origin"),
            cwd=self.repo,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            assert proc.stdin is not None
            proc.stdin.write(stdin_text)
            proc.stdin.close()
            proc.stdin = None
            self.assertTrue(_wait_for_path(ready_file, timeout=5.0), "background automation stub did not become ready")
            recorded_pids = [
                int(line) for line in descendants_file.read_text(encoding="utf-8").splitlines() if line.strip()
            ]
            self.assertEqual(len(recorded_pids), 2)
            self.assertTrue(any(_is_pid_alive(pid) for pid in recorded_pids))

            sent_at = time.monotonic()
            proc.send_signal(signal.SIGINT)
            stdout, stderr = proc.communicate(timeout=5.0)
            elapsed = time.monotonic() - sent_at

            self.assertNotEqual(proc.returncode, 0, stdout + stderr)
            self.assertLess(elapsed, 5.0, f"SIGINT teardown hung: {elapsed:.2f}s")
            survivors = _wait_for_pids_dead(recorded_pids, timeout=2.0)
            self.assertEqual(survivors, [], f"surviving descendants after SIGINT: {survivors}")
            self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)
            _force_kill_pids(recorded_pids)

    def test_pre_push_overlaps_visual_suites_with_worker_and_propagates_failures(self):
        self.init_hook_repo(real_m8_lab=True)
        write_text(self.repo / "Cargo.toml", '[workspace]\nmembers = ["crates/pqvcs-cli"]\n[workspace.package]\nedition = "2021"\n')
        write_text(self.repo / "crates" / "pqvcs-cli" / "Cargo.toml", '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n')
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() {}\n")
        write_text(self.repo / "sidecars" / "ord-tui" / "Cargo.toml", '[package]\nname = "ord-tui"\nversion = "0.1.0"\nedition = "2024"\n[workspace]\n')
        write_text(self.repo / "sidecars" / "ord-tui" / "src" / "main.rs", "fn main() {}\n")
        write_text(self.repo / "editors" / "vscode" / "package.json", '{"name": "ordinality-vscode", "scripts": {"test": "node --test"}}\n')
        write_text(self.repo / "editors" / "vscode" / "node_modules" / ".keep", "")
        worker_stub = '#!/usr/bin/env bash\nprintf "started\\n" > "$HOOK_TEST_WORKER_MARKER"\nprintf "worker-ran:%s\\n" "$*"\nexit "${HOOK_TEST_WORKER_RC:-0}"\n'
        write_executable(self.repo / "scripts" / "check.sh", worker_stub)
        git(self.repo, "add", "Cargo.toml", "crates/pqvcs-cli", "sidecars/ord-tui", "editors/vscode/package.json", "scripts/check.sh")
        git(self.repo, "commit", "-m", "setup visual overlap packages")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 7; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        git(self.repo, "commit", "-m", "edit pqvcs-cli main")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", worker_stub)
        wait_snippet = (
            'if [ "${HOOK_TEST_REQUIRE_OVERLAP:-0}" = "1" ]; then _t=0; '
            'while [ ! -f "$HOOK_TEST_WORKER_MARKER" ] && [ "$_t" -lt 250 ]; do sleep 0.02; _t=$((_t + 1)); done; '
            '[ -f "$HOOK_TEST_WORKER_MARKER" ] || { printf \'worker did not overlap\\n\' >&2; exit 91; }; fi\n'
        )
        write_executable(
            bin_dir / "cargo",
            '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$HOOK_TEST_CARGO_LOG"\n'
            'if [ "${1:-}" = "nextest" ]; then\n' + wait_snippet
            + '  [ "${HOOK_TEST_FAIL_TUI:-0}" = "1" ] && { printf \'tui-fail\\n\' >&2; exit 1; }\nfi\nexit 0\n',
        )
        write_executable(
            bin_dir / "npm",
            '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$HOOK_TEST_NPM_LOG"\n' + wait_snippet
            + '[ "${HOOK_TEST_FAIL_VSCODE:-0}" = "1" ] && { printf \'vscode-fail\\n\' >&2; exit 1; }\nexit 0\n',
        )

        custom_tmp = self.tmp_root / "visual_overlap_tmp"
        custom_tmp.mkdir()
        cargo_log, npm_log, worker_marker = self.tmp_root / "vo_cargo.log", self.tmp_root / "vo_npm.log", self.tmp_root / "vo_worker.marker"
        stdin_text = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        def run_case(**extra):
            for p in (cargo_log, npm_log, worker_marker):
                p.unlink(missing_ok=True)
            env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_WORKER_MARKER=worker_marker, TMPDIR=custom_tmp, RUNNER_TEMP=custom_tmp)
            env.update(extra)
            return self.run_hook(".githooks/pre-push", env, stdin_text, "origin")

        ok = run_case(HOOK_TEST_REQUIRE_OVERLAP="1")
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertEqual(cargo_log.read_text(encoding="utf-8").splitlines().count("build --locked -p pqvcs-cli --bin ord"), 1)
        self.assertEqual(npm_log.read_text(encoding="utf-8").splitlines(), ["test"])
        self.assertLess(ok.stdout.index("==> [pre-push] build ord CLI binary"), ok.stdout.index("worker-ran:"))
        self.assertLess(ok.stdout.index("worker-ran:"), ok.stdout.index("==> [pre-push] ord-tui sidecar checks"))
        self.assertLess(ok.stdout.index("==> [pre-push] ord-tui sidecar checks"), ok.stdout.index("==> [pre-push] VS Code extension checks"))
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        tui_fail = run_case(HOOK_TEST_FAIL_TUI="1")
        self.assertNotEqual(tui_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: ord-tui cargo nextest run", tui_fail.stderr)
        self.assertIn("==> [pre-push] VS Code extension checks", tui_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])

        worker_fail = run_case(HOOK_TEST_WORKER_RC="7")
        self.assertEqual(worker_fail.returncode, 7, worker_fail.stdout + worker_fail.stderr)
        self.assertIn("==> [pre-push] ord-tui sidecar checks", worker_fail.stdout)
        self.assertIn("==> [pre-push] VS Code extension checks", worker_fail.stdout)
        self.assertEqual(list(custom_tmp.glob("ord-pre-push-*")), [])
