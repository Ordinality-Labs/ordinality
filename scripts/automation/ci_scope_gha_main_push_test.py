"""Main-push cancelled-run skipping and decoupled fault-lane tests."""

import json
import os

from scripts.automation.ci_scope_test_support import expected_check_outputs, git


class CiScopeGhaMainPushMixin:
    def test_main_push_skips_cancelled_runs_and_anchors_to_prior_failure(self) -> None:
        repo, _green_sha = self.init_workspace_repo()
        (repo / "infra" / "pulumi").mkdir(parents=True)
        (repo / "infra" / "pulumi" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
        git(repo, "add", "infra/pulumi/index.ts")
        git(repo, "commit", "-m", "prior pulumi change")
        failed_sha = git(repo, "rev-parse", "HEAD")

        cli_dir = repo / "crates" / "pqvcs-cli" / "src"
        cli_dir.mkdir(parents=True, exist_ok=True)
        (cli_dir / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-cli/src/main.rs")
        git(repo, "commit", "-m", "cli change on cancelled run")
        cancelled_sha = git(repo, "rev-parse", "HEAD")

        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "note.md").write_text("docs follow-up\n", encoding="utf-8")
        git(repo, "add", "docs/note.md")
        git(repo, "commit", "-m", "docs push")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/810/jobs"
        # No green run in the last 100 runs: two cancelled runs followed by a failed run.
        config_path.write_text(
            json.dumps(
                {
                    runs_key: {
                        "json": {
                            "workflow_runs": [
                                {"id": 813, "event": "push", "conclusion": "cancelled", "head_sha": head_sha},
                                {"id": 812, "event": "push", "conclusion": "cancelled", "head_sha": cancelled_sha},
                                {"id": 811, "event": "push", "conclusion": "cancelled", "head_sha": cancelled_sha},
                                {"id": 810, "event": "push", "conclusion": "failure", "head_sha": failed_sha},
                            ]
                        }
                    },
                    jobs_key: {
                        "json": {
                            "total_count": 3,
                            "jobs": [
                                {"name": "check (scope)", "status": "completed", "conclusion": "success"},
                                {"name": "check (linux pulumi)", "status": "completed", "conclusion": "failure"},
                                {"name": "check (linux)", "status": "completed", "conclusion": "failure"},
                            ],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(
            repo,
            self._main_push_env(bin_dir, config_path, cancelled_sha, head_sha, "813", log_path),
            mode="check",
            include_metadata=True,
        )
        # Diff failed_sha..head_sha includes crates/pqvcs-cli/src/main.rs and docs/note.md, plus forced pulumi.
        for enabled in ("rust", "linux_rust", "windows_rust", "macos_rust", "docs_static", "pulumi", "verify_proof_action"):
            self.assertEqual(out[enabled], "true", enabled)
        for skipped in ("prototype_browser", "sentry_sidecar", "appliance_container", "sign_action", "cache_pruning", "e5"):
            self.assertEqual(out[skipped], "false", skipped)
        logged = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(logged), 2)

    def test_main_push_skips_cancelled_runs_and_anchors_to_prior_success(self) -> None:
        repo, green_sha = self.init_workspace_repo()
        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "a.md").write_text("a\n", encoding="utf-8")
        git(repo, "add", "docs/a.md")
        git(repo, "commit", "-m", "cancelled docs")
        cancelled_sha = git(repo, "rev-parse", "HEAD")

        (repo / "docs" / "b.md").write_text("b\n", encoding="utf-8")
        git(repo, "add", "docs/b.md")
        git(repo, "commit", "-m", "latest docs")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        for mode, workflow_file in (("check", "check.yml"), ("codeql", "codeql.yml")):
            with self.subTest(mode=mode):
                runs_key = f"repos/danielrwhitaker/ordinality/actions/workflows/{workflow_file}/runs"
                config_path.write_text(
                    json.dumps(
                        {
                            runs_key: {
                                "json": {
                                    "workflow_runs": [
                                        {"id": 821, "event": "push", "conclusion": "cancelled", "head_sha": cancelled_sha},
                                        {"id": 820, "event": "push", "conclusion": "success", "head_sha": green_sha},
                                    ]
                                }
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                log_path.write_text("", encoding="utf-8")
                env = self._main_push_env(bin_dir, config_path, cancelled_sha, head_sha, "822", log_path)
                env["WORKFLOW_FILE"] = workflow_file
                out = self.run_gha_mode(repo, env, mode=mode, include_metadata=True)
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["windows_rust"], "false")
                self.assertEqual(out["macos_rust"], "false")
                if mode == "check":
                    self.assertEqual(out["docs_static"], "true")
                    self.assertEqual(out["pulumi"], "false")
                    self.assertEqual(out["linux_fault"], "false")
                    self.assertEqual(out["windows_fault"], "false")
                    self.assertEqual(out["macos_fault"], "false")
                else:
                    self.assertNotIn("linux_fault", out)
                    self.assertNotIn("fault", out)
                logged = log_path.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(logged), 1)

    def test_main_push_non_rust_after_windows_and_macos_fault_failures_decouples_primary_flags(
        self,
    ) -> None:
        repo, _green_sha = self.init_workspace_repo()
        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "prev.md").write_text("prev\n", encoding="utf-8")
        git(repo, "add", "docs/prev.md")
        git(repo, "commit", "-m", "prev push")
        failed_sha = git(repo, "rev-parse", "HEAD")

        # Edit a non-Rust file that is in ci_scope_graph.FAIL_CLOSED_PATTERNS (scripts/ci-scope.sh)
        # to prove ci-scope-graph.py is NOT invoked when gha_rust is false.
        (repo / "scripts").mkdir(parents=True, exist_ok=True)
        (repo / "scripts" / "ci-scope.sh").write_text("# non-rust automation edit\n", encoding="utf-8")
        (repo / "docs" / "note.md").write_text("docs edit\n", encoding="utf-8")
        git(repo, "add", "scripts/ci-scope.sh", "docs/note.md")
        git(repo, "commit", "-m", "non-rust docs and scope edit")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/830/jobs"
        config_path.write_text(
            json.dumps(
                {
                    runs_key: {
                        "json": {
                            "workflow_runs": [
                                {"id": 831, "event": "push", "conclusion": "cancelled", "head_sha": failed_sha},
                                {"id": 830, "event": "push", "conclusion": "failure", "head_sha": failed_sha},
                            ]
                        }
                    },
                    jobs_key: {
                        "json": {
                            "total_count": 5,
                            "jobs": [
                                {"name": "check (scope)", "status": "completed", "conclusion": "success"},
                                {"name": "check (windows FaultTests shard 2/2)", "status": "completed", "conclusion": "failure"},
                                {"name": "check (windows)", "status": "completed", "conclusion": "failure"},
                                {"name": "check (macos FaultInjection)", "status": "completed", "conclusion": "failure"},
                                {"name": "check (macos apple silicon)", "status": "completed", "conclusion": "failure"},
                            ],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(
            repo,
            self._main_push_env(bin_dir, config_path, failed_sha, head_sha, "832", log_path),
            mode="check",
            include_metadata=True,
        )
        expected = {
            "rust": "false",
            "linux_rust": "false",
            "windows_rust": "false",
            "macos_rust": "false",
            "fault": "true",
            "no_default": "false",
            "e5": "false",
            "doctest": "false",
            "linux_fault": "false",
            "linux_no_default": "false",
            "windows_fault": "true",
            "windows_no_default": "false",
            "macos_fault": "true",
            "macos_no_default": "false",
            "linux_secondary_lanes": "[]",
            "windows_secondary_lanes": '["FaultTests"]',
            "macos_secondary_lanes": '["FaultInjection"]',
            "docs_static": "true",
            "automation": "true",
            "pulumi": "false",
            "prototype_browser": "false",
            "sentry_sidecar": "false",
            "appliance_container": "false",
            "sign_action": "false",
            "verify_proof_action": "false",
        }
        for key, value in expected.items():
            self.assertEqual(out[key], value, key)
        logged = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(logged), 2)

    def test_main_push_all_cancelled_runs_fails_closed(self) -> None:
        repo, base_sha = self.init_repo()
        (repo / "README.md").write_text("docs\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        config_path.write_text(
            json.dumps(
                {
                    runs_key: {
                        "json": {
                            "workflow_runs": [
                                {"id": 841, "event": "push", "conclusion": "cancelled", "head_sha": base_sha},
                                {"id": 840, "event": "push", "conclusion": "cancelled", "head_sha": base_sha},
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        out = self.run_gha_mode(
            repo,
            self._main_push_env(bin_dir, config_path, base_sha, head_sha, "842"),
            mode="check",
        )
        self.assertEqual(out, expected_check_outputs(True, True, cache_pruning=True))
