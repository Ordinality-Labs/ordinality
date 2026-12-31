"""Main-push cancelled-run skipping and decoupled fault-lane tests."""

import json
import os

from ci_scope_test_support import expected_check_outputs, git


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

    def test_main_push_inspect_failed_run_jobs_paginates_past_100_entries(self) -> None:
        repo, failed_sha, head_sha = self.get_workspace_docs_template_repo()

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_p1_key = "repos/danielrwhitaker/ordinality/actions/runs/850/jobs?per_page=100&page=1"
        jobs_p2_key = "repos/danielrwhitaker/ordinality/actions/runs/850/jobs?per_page=100&page=2"
        page1_jobs = [
            {"name": f"check (linux shard {i})", "status": "completed", "conclusion": "success"}
            for i in range(100)
        ]
        page2_jobs = [
            {"name": "check (windows build)", "status": "completed", "conclusion": "success"},
            {"name": "check (windows FaultTests build)", "status": "completed", "conclusion": "success"},
            {"name": "check (windows FaultTests shard 2/2)", "status": "completed", "conclusion": "failure"},
            {"name": "check (windows)", "status": "completed", "conclusion": "failure"},
            {"name": "prune target caches", "status": "completed", "conclusion": "success"},
        ]
        config_path.write_text(
            json.dumps(
                {
                    runs_key: {
                        "json": {
                            "workflow_runs": [
                                {"id": 850, "event": "push", "conclusion": "failure", "head_sha": failed_sha},
                            ]
                        }
                    },
                    jobs_p1_key: {"json": {"total_count": 105, "jobs": page1_jobs}},
                    jobs_p2_key: {"json": {"total_count": 105, "jobs": page2_jobs}},
                }
            ),
            encoding="utf-8",
        )
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(
            repo,
            self._main_push_env(bin_dir, config_path, failed_sha, head_sha, "851", log_path),
            mode="check",
            include_metadata=True,
        )
        for enabled in ("fault", "windows_fault", "docs_static"):
            self.assertEqual(out[enabled], "true", enabled)
        for skipped in (
            "rust",
            "linux_rust",
            "windows_rust",
            "macos_rust",
            "linux_fault",
            "macos_fault",
            "no_default",
            "windows_no_default",
            "e5",
            "doctest",
            "pulumi",
        ):
            self.assertEqual(out[skipped], "false", skipped)
        self.assertEqual(out["windows_secondary_lanes"], '["FaultTests"]')
        self.assertEqual(out["linux_secondary_lanes"], "[]")
        self.assertEqual(out["macos_secondary_lanes"], "[]")
        logged = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(logged), 3)
        self.assertIn("page=1", logged[1])
        self.assertIn("page=2", logged[2])

    def test_main_push_single_os_leaf_failure_forces_only_that_os_lane(self) -> None:
        repo, failed_sha, head_sha = self.get_workspace_docs_template_repo()

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/860/jobs"
        base_env = self._main_push_env(bin_dir, config_path, failed_sha, head_sha, "861")
        runs_json = {
            "workflow_runs": [
                {"id": 860, "event": "push", "conclusion": "failure", "head_sha": failed_sha},
            ]
        }
        all_os_flags = (
            "rust", "linux_rust", "windows_rust", "macos_rust",
            "linux_fault", "linux_no_default",
            "windows_fault", "windows_no_default",
            "macos_fault", "macos_no_default",
            "e5", "doctest", "docs_static",
        )
        cases = (
            ("windows_static", ["check (windows static)", "check (windows)"], {"rust", "windows_rust", "doctest", "docs_static"}),
            ("windows_e5", ["check (windows E5)", "check (windows)"], {"rust", "windows_rust", "e5", "docs_static"}),
            ("linux_e5", ["check (linux E5)", "check (linux)"], {"rust", "linux_rust", "e5", "docs_static"}),
            ("linux_fault", ["check (linux FaultInjection)", "check (linux)"], {"linux_fault", "docs_static"}),
            ("macos_shard", ["check (macos shard 2)", "check (macos apple silicon)"], {"rust", "macos_rust", "docs_static"}),
        )
        for label, failed_jobs, expected_true in cases:
            with self.subTest(case=label):
                jobs = [{"name": "check (scope)", "status": "completed", "conclusion": "success"}] + [
                    {"name": name, "status": "completed", "conclusion": "failure"} for name in failed_jobs
                ]
                config_path.write_text(
                    json.dumps({runs_key: {"json": runs_json}, jobs_key: {"json": {"total_count": len(jobs), "jobs": jobs}}}),
                    encoding="utf-8",
                )
                out = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
                for key in all_os_flags:
                    self.assertEqual(out[key], "true" if key in expected_true else "false", f"{label}:{key}")

    def test_main_push_verified_zero_file_merge_green_and_failed_overrides(self) -> None:
        repo, green_sha = self.init_workspace_repo()
        git(repo, "checkout", "-b", "noop-pr", green_sha)
        (repo / "tmp_noop.txt").write_text("temp\n", encoding="utf-8")
        git(repo, "add", "tmp_noop.txt")
        git(repo, "commit", "-m", "add temp file")
        git(repo, "rm", "tmp_noop.txt")
        git(repo, "commit", "-m", "revert temp file")
        git(repo, "checkout", "main")
        git(repo, "merge", "--no-ff", "-m", "Merge no-op PR", "noop-pr")
        head_sha = git(repo, "rev-parse", "HEAD")
        self.assertNotEqual(green_sha, head_sha)
        self.assertEqual(git(repo, "rev-parse", f"{green_sha}^{{tree}}"), git(repo, "rev-parse", f"{head_sha}^{{tree}}"))

        bin_dir, config_path, _ = self.install_gh_json_stub()
        for mode, wf in (("check", "check.yml"), ("codeql", "codeql.yml")):
            with self.subTest(case="green", mode=mode):
                runs_key = f"repos/danielrwhitaker/ordinality/actions/workflows/{wf}/runs"
                config_path.write_text(
                    json.dumps({runs_key: {"json": {"workflow_runs": [{"id": 870, "event": "push", "conclusion": "success", "head_sha": green_sha}]}}}),
                    encoding="utf-8",
                )
                env = self._main_push_env(bin_dir, config_path, green_sha, head_sha, "871")
                env["WORKFLOW_FILE"] = wf
                out = self.run_gha_mode(repo, env, mode=mode, include_metadata=True)
                self.assertEqual(out["tier"], "docs")
                self.assertEqual(out["affected_crates"], "")
                for flag in (
                    "rust", "linux_rust", "windows_rust", "macos_rust", "actions", "automation",
                    "docs_static", "static_scripts", "conformance_static", "pulumi", "site",
                    "sign_action", "verify_proof_action", "sentry_sidecar", "ord_tui",
                    "vscode_extension", "appliance_container", "cache_pruning",
                ):
                    self.assertEqual(out[flag], "false", f"{mode}:{flag}")
                if mode == "check":
                    for sec in ("fault", "no_default", "e5", "doctest", "linux_fault", "windows_fault", "macos_fault"):
                        self.assertEqual(out[sec], "false", sec)
                    self.assertEqual(out["linux_secondary_lanes"], "[]")
                    self.assertEqual(out["windows_secondary_lanes"], "[]")
                    self.assertEqual(out["macos_secondary_lanes"], "[]")

        # Prior failed main run: verified zero-file merge still re-runs ONLY the forced lanes.
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/872/jobs"
        fail_cases = (
            ("pulumi", ["check (linux pulumi)", "check (linux)"], {"pulumi"}),
            ("windows_e5", ["check (windows E5)", "check (windows)"], {"rust", "windows_rust", "e5"}),
            ("linux_fault", ["check (linux FaultInjection)", "check (linux)"], {"fault", "linux_fault"}),
        )
        checked_flags = (
            "rust", "linux_rust", "windows_rust", "macos_rust", "pulumi", "docs_static",
            "fault", "no_default", "e5", "doctest", "linux_fault", "windows_fault", "macos_fault",
            "sign_action", "verify_proof_action", "ord_tui", "vscode_extension", "appliance_container",
        )
        for label, failed_jobs, expected_true in fail_cases:
            with self.subTest(case=f"failed_{label}"):
                jobs = [{"name": "check (scope)", "status": "completed", "conclusion": "success"}] + [
                    {"name": name, "status": "completed", "conclusion": "failure"} for name in failed_jobs
                ]
                config_path.write_text(
                    json.dumps({
                        runs_key: {"json": {"workflow_runs": [{"id": 872, "event": "push", "conclusion": "failure", "head_sha": green_sha}]}},
                        jobs_key: {"json": {"total_count": len(jobs), "jobs": jobs}},
                    }),
                    encoding="utf-8",
                )
                out = self.run_gha_mode(
                    repo,
                    self._main_push_env(bin_dir, config_path, green_sha, head_sha, "873"),
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["tier"], "docs")
                for key in checked_flags:
                    self.assertEqual(out[key], "true" if key in expected_true else "false", f"{label}:{key}")

    def test_empty_diff_git_errors_and_mismatched_trees_fail_closed(self) -> None:
        import shutil
        from ci_scope_test_support import write_executable

        repo, base_sha = self.init_repo()
        (repo / "README.md").write_text("changed\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs change")
        head_sha = git(repo, "rev-parse", "HEAD")
        real_git = shutil.which("git")
        assert real_git is not None

        for label, diff_body in (
            ("git_diff_nonzero", "exit 1"),
            ("git_diff_empty_mismatched_tree", "exit 0"),
        ):
            with self.subTest(case=label):
                fake_bin = self.tmp_root / f"fake_git_{label}"
                fake_bin.mkdir()
                write_executable(
                    fake_bin / "git",
                    f'#!/bin/sh\nif [ "${{1:-}}" = "diff" ]; then {diff_body}; fi\nexec "{real_git}" "$@"\n',
                )
                out = self.run_gha_mode(
                    repo,
                    {
                        "PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", ""),
                        "EVENT_NAME": "push",
                        "EVENT_FORCED": "false",
                        "BASE_SHA": base_sha,
                        "HEAD_SHA": head_sha,
                    },
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["tier"], "high-risk-core")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["actions"], "true")
                self.assertEqual(out["pulumi"], "true")

    def test_main_push_bounded_run_lookup_uses_per_page_10_and_expands_to_100_when_needed(self) -> None:
        repo, green_sha = self.init_workspace_repo()
        (repo / "docs").mkdir(parents=True, exist_ok=True)
        (repo / "docs" / "note.md").write_text("docs update\n", encoding="utf-8")
        git(repo, "add", "docs/note.md")
        git(repo, "commit", "-m", "docs change")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        p10_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs?branch=main&status=completed&per_page=10"
        p100_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs?branch=main&status=completed&per_page=100"
        env = self._main_push_env(bin_dir, config_path, green_sha, head_sha, "900", log_path)

        # 1. Recent completed run on the first page -> single per_page=10 call, no per_page=100 call.
        config_path.write_text(
            json.dumps({p10_key: {"json": {"workflow_runs": [{"id": 899, "event": "push", "conclusion": "success", "head_sha": green_sha}]}}}),
            encoding="utf-8",
        )
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(repo, env, mode="check", include_metadata=True)
        self.assertEqual(out["docs_static"], "true")
        self.assertEqual(out["rust"], "false")
        logged = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(logged, [p10_key])

        # 2. First 10 runs are all cancelled or pull_request -> falls back to per_page=100.
        unusable_runs = [
            {"id": 890 + i, "event": "pull_request" if i % 2 == 0 else "push", "conclusion": "success" if i % 2 == 0 else "cancelled", "head_sha": head_sha}
            for i in range(10)
        ]
        config_path.write_text(
            json.dumps({
                p10_key: {"json": {"workflow_runs": unusable_runs}},
                p100_key: {"json": {"workflow_runs": unusable_runs + [{"id": 880, "event": "push", "conclusion": "success", "head_sha": green_sha}]}},
            }),
            encoding="utf-8",
        )
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(repo, env, mode="check", include_metadata=True)
        self.assertEqual(out["docs_static"], "true")
        self.assertEqual(out["rust"], "false")
        logged = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(logged, [p10_key, p100_key])

        # 3. Latest run on page 1 is a failure whose jobs API fails and no green run is on page 1 ->
        #    expands to per_page=100 to find green_sha without re-inspecting the same failed run ID.
        failed_run = {"id": 895, "event": "push", "conclusion": "failure", "head_sha": head_sha}
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/895/jobs"
        config_path.write_text(
            json.dumps({
                p10_key: {"json": {"workflow_runs": [failed_run]}},
                p100_key: {"json": {"workflow_runs": [failed_run, {"id": 880, "event": "push", "conclusion": "success", "head_sha": green_sha}]}},
                jobs_key: {"exit_code": 1},
            }),
            encoding="utf-8",
        )
        log_path.write_text("", encoding="utf-8")
        out = self.run_gha_mode(repo, env, mode="check", include_metadata=True)
        self.assertEqual(out["docs_static"], "true")
        self.assertEqual(out["rust"], "false")
        logged = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(logged), 3)
        self.assertEqual(logged[0], p10_key)
        self.assertTrue(logged[1].startswith(jobs_key))
        self.assertEqual(logged[2], p100_key)
