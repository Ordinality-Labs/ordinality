import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import ci_scope_test_support

try:
    from scripts.automation.harness_helpers import extract_workflow_job_body
except ModuleNotFoundError:
    from harness_helpers import extract_workflow_job_body

BASH = ci_scope_test_support.BASH
CHECK_WORKFLOW = ci_scope_test_support.CHECK_WORKFLOW
ROOT = ci_scope_test_support.ROOT
expected_check_outputs = ci_scope_test_support.expected_check_outputs
git = ci_scope_test_support.git

CHECK_SH = ROOT / "scripts" / "check.sh"


def _scope_harness_cls():
    class _ScopeHarness(ci_scope_test_support.CiScopeTestBase):
        def runTest(self) -> None:
            pass

    return _ScopeHarness


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopePushAndDoctestTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._harness_cls = _scope_harness_cls()
        cls._harness_cls.setUpClass()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._harness_cls.tearDownClass()

    def setUp(self) -> None:
        self.harness = self._harness_cls()
        self.harness.setUp()
        self.addCleanup(self.harness.doCleanups)

    def test_linear_push_via_compare_api_scopes_and_fail_closed_push_cases(self) -> None:
        repo, base = self.harness.init_workspace_repo()
        sim_test = repo / "crates" / "pqvcs-server-sim" / "tests" / "pr545.rs"
        sim_test.parent.mkdir(parents=True, exist_ok=True)
        sim_test.write_text("// isolated test\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-sim/tests/pr545.rs")
        git(repo, "commit", "-m", "isolated sim test")
        head = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.harness.install_gh_json_stub()

        # Linear push to main resolved via GitHub compare API (< 300 files, status=ahead) scopes secondary lanes.
        remote_base = "1" * 40
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 900,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": remote_base,
                                }
                            ]
                        }
                    },
                    f"repos/danielrwhitaker/ordinality/compare/{remote_base}...{head}": {
                        "json": {
                            "status": "ahead",
                            "files": [{"filename": "crates/pqvcs-sign/src/lib.rs"}],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        api_push_out = self.harness.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": remote_base,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "902",
            },
            mode="check",
        )
        self.assertEqual(
            api_push_out,
            expected_check_outputs(
                True,
                False,
                sign_action=True,
                fault=False,
                no_default=True,
                e5=False,
                doctest=False,
            ),
        )

        # 300-file compare ceiling fails closed to all secondary lanes and doctests.
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 900,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": remote_base,
                                }
                            ]
                        }
                    },
                    f"repos/danielrwhitaker/ordinality/compare/{remote_base}...{head}": {
                        "json": {
                            "status": "ahead",
                            "files": [
                                {"filename": f"crates/pqvcs-bench/src/f{i}.rs"}
                                for i in range(300)
                            ],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        ceiling_out = self.harness.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": remote_base,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "903",
            },
            mode="check",
        )
        self.assertEqual(
            ceiling_out,
            expected_check_outputs(
                True,
                True,
                cache_pruning=True,
                fault=True,
                no_default=True,
                e5=True,
                doctest=True,
            ),
        )

        # Non-ancestor push (diverged history) fails closed to all secondary lanes.
        git(repo, "checkout", "-B", "diverged", base)
        other_file = repo / "crates" / "pqvcs-bench" / "src" / "lib.rs"
        other_file.write_text("// diverged\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-bench/src/lib.rs")
        git(repo, "commit", "-m", "diverged commit")
        diverged_head = git(repo, "rev-parse", "HEAD")

        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 900,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": head,
                                }
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        non_ancestor_out = self.harness.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": head,
                "HEAD_SHA": diverged_head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "904",
            },
            mode="check",
        )
        self.assertEqual(
            non_ancestor_out,
            expected_check_outputs(
                True,
                True,
                cache_pruning=True,
                fault=True,
                no_default=True,
                e5=True,
                doctest=True,
            ),
        )

        # Verified empty commit push (matching tree hashes) emits all-false lane flags.
        git(repo, "checkout", "-B", "empty-push", head)
        git(repo, "commit", "--allow-empty", "-m", "empty commit")
        empty_head = git(repo, "rev-parse", "HEAD")
        empty_push_out = self.harness.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": head,
                "HEAD_SHA": empty_head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "905",
            },
            mode="check",
        )
        self.assertEqual(
            empty_push_out,
            expected_check_outputs(
                False,
                False,
                cache_pruning=False,
                fault=False,
                no_default=False,
                e5=False,
                doctest=False,
            ),
        )

    def test_check_sh_and_workflow_decouple_doctests_from_e5(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        linux_static = extract_workflow_job_body(workflow_text, "linux_static")
        self.assertIn(
            "if: needs.scope.outputs.linux_rust == 'true' && needs.scope.outputs.doctest == 'true'",
            linux_static,
        )
        self.assertIn("run: scripts/check.sh --ci-doctests", linux_static)

        windows_static = extract_workflow_job_body(workflow_text, "windows_static")
        self.assertIn(
            "if: needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.doctest == 'true'",
            windows_static,
        )
        self.assertIn(
            'run: ./scripts/check.ps1 -CiDoctests -ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
            windows_static,
        )

        check_sh_text = CHECK_SH.read_text(encoding="utf-8")
        e5_branch_match = re.search(
            r'if \[\[ "\$ci_lane" == "E5" \]\]; then\n(.*?)\n    else',
            check_sh_text,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(e5_branch_match, "missing E5 branch in scripts/check.sh")
        assert e5_branch_match is not None
        self.assertIn("pqvcs-e5-test-adapter", e5_branch_match.group(1))
        self.assertIn("run_binary_conformance_suites", e5_branch_match.group(1))
        self.assertNotIn("run_doctests", e5_branch_match.group(1))
        self.assertIn(
            'if [[ -n "$ci_doctests" ]]; then\n    step "cargo test --doc" run_doctests',
            check_sh_text,
        )

        # Exercise scripts/check.sh --ci-doctests with a stubbed cargo binary.
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            log_file = Path(td) / "cargo.jsonl"
            cargo_stub = bin_dir / "cargo"
            cargo_stub.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['STUB_CARGO_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps(args) + '\\n')\n"
                "if args and args[0] == 'metadata':\n"
                "    print(json.dumps({'packages': [\n"
                "        {'name': 'pqvcs-server-concealment', 'targets': [{'doctest': True}]},\n"
                "        {'name': 'pqvcs-bench', 'targets': [{'doctest': False}]},\n"
                "    ]}))\n",
                encoding="utf-8",
            )
            cargo_stub.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_CARGO_LOG"] = str(log_file)
            proc = subprocess.run(
                [BASH, str(CHECK_SH), "--ci-doctests"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            invocations = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertTrue(
                any(
                    inv[:3] == ["test", "--locked", "--doc"]
                    and "pqvcs-server-concealment" in inv
                    for inv in invocations
                ),
                invocations,
            )
            self.assertFalse(
                any("pqvcs-e5-test-adapter" in inv for inv in invocations),
                invocations,
            )

    def test_gates_validate_doctest_flag_and_allow_scoped_main_push(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def extract_gate(job_name: str, step_name: str) -> str:
            job_match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(job_match)
            assert job_match is not None
            step_match = re.search(
                rf"^      - name: {re.escape(step_name)}\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
                job_match.group(1),
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(step_match)
            assert step_match is not None
            return "\n".join(
                line[10:] if line.startswith(" " * 10) else line
                for line in step_match.group(1).splitlines()
            )

        linux_gate = extract_gate("linux", "Require Linux checks to pass")
        windows_gate = extract_gate("windows", "Require Windows checks to pass")

        with tempfile.TemporaryDirectory() as td:
            # Scoped main push passes check (linux) gate with secondary skipped.
            gh_out = Path(td) / "linux_push.out"
            gh_out.write_text("", encoding="utf-8")
            env = os.environ.copy()
            env.update(
                {
                    "EVENT_NAME": "push",
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_DOCS_STATIC": "false",
                    "SCOPE_PROTOTYPE_BROWSER": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_VERIFY_PROOF_ACTION": "false",
                    "SCOPE_SENTRY_SIDECAR": "false",
                    "SCOPE_PULUMI": "false",
                    "SCOPE_SITE": "false",
                    "SCOPE_APPLIANCE_CONTAINER": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "SCOPE_DOCTEST": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_DOCS_STATIC_RESULT": "skipped",
                    "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
                    "LINUX_PULUMI_RESULT": "skipped",
                    "LINUX_SITE_RESULT": "skipped",
                    "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_REFUSALS_RESULT": "success",
                    "LINUX_E5_RESULT": "skipped",
                    "LINUX_CLI_SMOKE_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                    "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
                    "GITHUB_OUTPUT": str(gh_out),
                }
            )
            proc = subprocess.run(
                [BASH, "-e", "-c", linux_gate],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(gh_out.read_text(encoding="utf-8").strip(), "verify=false")

            # Missing SCOPE_DOCTEST fails closed in check (linux) gate.
            env["SCOPE_DOCTEST"] = ""
            proc_bad = subprocess.run(
                [BASH, "-e", "-c", linux_gate],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 1, proc_bad.stdout + proc_bad.stderr)

            # Scoped main push passes check (windows) gate with secondary skipped.
            win_env = os.environ.copy()
            win_env.update(
                {
                    "EVENT_NAME": "push",
                    "FULL_CI": "false",
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_SENTRY_SIDECAR": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "SCOPE_DOCTEST": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_E5_RESULT": "skipped",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
                    "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                    "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped",
                    "SCOPE_ORD_TUI": "false",
                    "WINDOWS_ORD_TUI_RESULT": "skipped",
                    "SCOPE_VSCODE_EXTENSION": "false",
                    "WINDOWS_VSCODE_EXTENSION_RESULT": "skipped",
                }
            )
            win_proc = subprocess.run(
                [BASH, "-e", "-c", windows_gate],
                env=win_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(win_proc.returncode, 0, win_proc.stdout + win_proc.stderr)

            # Missing SCOPE_DOCTEST fails closed in check (windows) gate.
            win_env["SCOPE_DOCTEST"] = ""
            win_proc_bad = subprocess.run(
                [BASH, "-e", "-c", windows_gate],
                env=win_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(win_proc_bad.returncode, 1, win_proc_bad.stdout + win_proc_bad.stderr)

    def test_coalesced_main_push_logs_resolved_base_and_commit_count_in_step_summary(self) -> None:
        repo, green_base = self.harness.init_workspace_repo()
        # Simulate 3 commits coalesced into a single serialized main push run:
        # commit 1 modifies Rust, commits 2 and 3 modify docs only.
        sign_lib = repo / "crates" / "pqvcs-sign" / "src" / "lib.rs"
        sign_lib.parent.mkdir(parents=True, exist_ok=True)
        sign_lib.write_text("// coalesced change 1\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-sign/src/lib.rs")
        git(repo, "commit", "-m", "coalesced commit 1 (rust)")

        (repo / "README.md").write_text("coalesced change 2\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "coalesced commit 2 (docs)")
        push_before = git(repo, "rev-parse", "HEAD")

        (repo / "README.md").write_text("coalesced change 3\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "coalesced commit 3 (docs)")
        head = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.harness.install_gh_json_stub()
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 910,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": green_base,
                                }
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        summary_file = self.harness.tmp_root / "step_summary_local.md"
        out = self.harness.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": push_before,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "911",
                "GITHUB_STEP_SUMMARY": str(summary_file),
            },
            mode="check",
        )
        # Diffing from green_base..head picks up commit 1's Rust change even though push_before..head is docs-only.
        self.assertEqual(out["rust"], "true")
        summary_text = summary_file.read_text(encoding="utf-8")
        self.assertIn(f"Resolved base SHA: `{green_base}`", summary_text)
        self.assertIn(f"Head SHA: `{head}`", summary_text)
        self.assertIn("Commits in diff: `3`", summary_text)

        # Compare-API fallback when resolved_base is absent locally still records resolved_base with unknown count.
        remote_base = "2" * 40
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 912,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": remote_base,
                                }
                            ]
                        }
                    },
                    f"repos/danielrwhitaker/ordinality/compare/{remote_base}...{head}": {
                        "json": {
                            "status": "ahead",
                            "files": [{"filename": "README.md"}],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        summary_remote = self.harness.tmp_root / "step_summary_remote.md"
        remote_out = self.harness.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": push_before,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "913",
                "GITHUB_STEP_SUMMARY": str(summary_remote),
            },
            mode="check",
        )
        self.assertEqual(remote_out["rust"], "false")
        remote_summary_text = summary_remote.read_text(encoding="utf-8")
        self.assertIn(f"Resolved base SHA: `{remote_base}`", remote_summary_text)
        self.assertIn("Commits in diff: `unknown`", remote_summary_text)


if __name__ == "__main__":
    unittest.main()
