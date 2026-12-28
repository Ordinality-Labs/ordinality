"""Cancelled-run history tests for resolve_main_push_base in test_ci_scope_gha_events."""

import json

from scripts.automation.ci_scope_test_support import expected_check_outputs, git


class CiScopeGhaEventsCancelledMixin:
    def test_main_push_skips_cancelled_runs_before_selecting_latest_failure(self) -> None:
        repo, green_sha = self.init_workspace_repo()
        (repo / "infra" / "pulumi").mkdir(parents=True)
        (repo / "infra" / "pulumi" / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
        git(repo, "add", "infra/pulumi/index.ts")
        git(repo, "commit", "-m", "prior pulumi change")
        failed_sha = git(repo, "rev-parse", "HEAD")

        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "cancelled.md").write_text("cancelled docs push\n", encoding="utf-8")
        git(repo, "add", "docs/cancelled.md")
        git(repo, "commit", "-m", "cancelled docs push")
        cancelled_sha = git(repo, "rev-parse", "HEAD")

        (repo / "docs" / "note.md").write_text("narrow docs push\n", encoding="utf-8")
        git(repo, "add", "docs/note.md")
        git(repo, "commit", "-m", "docs push")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/951/jobs"
        base_env = self._main_push_env(bin_dir, config_path, cancelled_sha, head_sha, "955")

        failed_jobs_payload = {
            "total_count": 4,
            "jobs": [
                {"name": "check (scope)", "status": "completed", "conclusion": "success"},
                {"name": "check (linux static)", "status": "completed", "conclusion": "failure"},
                {"name": "check (linux)", "status": "completed", "conclusion": "failure"},
                {"name": "check (linux pulumi)", "status": "completed", "conclusion": "success"},
            ],
        }

        # Case 1: Cancelled runs followed by inspectable failure and an older green run.
        # Skipping cancelled runs lets resolve_main_push_base inspect run 951 and avoid
        # re-running pulumi (which passed on failed_sha) or windows/macos.
        # Case 2: Cancelled runs followed by inspectable failure with NO green run in history.
        # Must still recover incremental scoping instead of failing closed.
        for label, workflow_runs in (
            (
                "cancelled_then_failure_with_green",
                [
                    {"id": 954, "event": "push", "conclusion": "cancelled", "head_sha": cancelled_sha},
                    {"id": 953, "event": "push", "conclusion": "cancelled", "head_sha": cancelled_sha},
                    {"id": 951, "event": "push", "conclusion": "failure", "head_sha": failed_sha},
                    {"id": 950, "event": "push", "conclusion": "success", "head_sha": green_sha},
                ],
            ),
            (
                "cancelled_then_failure_without_green",
                [
                    {"id": 954, "event": "push", "conclusion": "cancelled", "head_sha": cancelled_sha},
                    {"id": 951, "event": "push", "conclusion": "failure", "head_sha": failed_sha},
                ],
            ),
        ):
            with self.subTest(history=label):
                config_path.write_text(
                    json.dumps({
                        runs_key: {"json": {"workflow_runs": workflow_runs}},
                        jobs_key: {"json": failed_jobs_payload},
                    }),
                    encoding="utf-8",
                )
                out = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
                for enabled in ("rust", "linux_rust", "static_scripts", "doctest", "docs_static"):
                    self.assertEqual(out[enabled], "true", f"{label}:{enabled}")
                for skipped in (
                    "windows_rust",
                    "macos_rust",
                    "pulumi",
                    "prototype_browser",
                    "sentry_sidecar",
                    "sign_action",
                    "verify_proof_action",
                    "fault",
                    "no_default",
                    "e5",
                ):
                    self.assertEqual(out[skipped], "false", f"{label}:{skipped}")

    def test_main_push_cancelled_rust_commit_included_in_diff_from_prior_failure(self) -> None:
        repo, _green_sha = self.init_workspace_repo()
        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "v1.md").write_text("v1\n", encoding="utf-8")
        git(repo, "add", "docs/v1.md")
        git(repo, "commit", "-m", "docs v1")
        failed_sha = git(repo, "rev-parse", "HEAD")

        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True, exist_ok=True)
        (rust_dir / "lib.rs").write_text("pub fn cancelled_change() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change whose run was cancelled")
        cancelled_rust_sha = git(repo, "rev-parse", "HEAD")

        (repo / "docs" / "v2.md").write_text("v2\n", encoding="utf-8")
        git(repo, "add", "docs/v2.md")
        git(repo, "commit", "-m", "docs v2")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/961/jobs"
        base_env = self._main_push_env(bin_dir, config_path, cancelled_rust_sha, head_sha, "963")

        # Prior failed run only failed linux pulumi; diff from failed_sha..head_sha includes
        # cancelled_rust_sha so all Rust lanes must still run.
        config_path.write_text(
            json.dumps({
                runs_key: {
                    "json": {
                        "workflow_runs": [
                            {"id": 962, "event": "push", "conclusion": "cancelled", "head_sha": cancelled_rust_sha},
                            {"id": 961, "event": "push", "conclusion": "failure", "head_sha": failed_sha},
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
            }),
            encoding="utf-8",
        )
        out = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
        for enabled in ("rust", "linux_rust", "windows_rust", "macos_rust", "pulumi", "docs_static"):
            self.assertEqual(out[enabled], "true", enabled)

    def test_main_push_only_cancelled_runs_fails_closed(self) -> None:
        repo, base_sha = self.init_repo()
        (repo / "README.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        base_env = self._main_push_env(bin_dir, config_path, base_sha, head_sha, "973")
        config_path.write_text(
            json.dumps({
                runs_key: {
                    "json": {
                        "workflow_runs": [
                            {"id": 972, "event": "push", "conclusion": "cancelled", "head_sha": base_sha},
                            {"id": 971, "event": "push", "conclusion": "cancelled", "head_sha": base_sha},
                        ]
                    }
                }
            }),
            encoding="utf-8",
        )
        out = self.run_gha_mode(repo, base_env, mode="check")
        self.assertEqual(out, expected_check_outputs(True, True, cache_pruning=True))
