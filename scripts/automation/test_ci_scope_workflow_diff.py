import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from ci_scope_test_support import (
    CHECK_WORKFLOW,
    CiScopeTestBase,
    ROOT,
    _SHARED_FIXTURES,
    git,
    parse_kv,
    write_executable,
)
from ci_scope_workflow_diff_gate_test import CiScopeWorkflowDiffGateMixin
from scripts import ci_scope_graph as graph_mod
from scripts import ci_scope_graph_cache as graph_cache_mod
from scripts import ci_scope_helper as helper_mod
from scripts import ci_scope_workflow_diff as wf_diff
from scripts.automation import path_maps, run_tests


class CiScopeWorkflowDiffContractTest(CiScopeWorkflowDiffGateMixin, CiScopeTestBase):
    def test_check_workflow_job_scope_map_covers_every_job_in_check_yml(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        parsed_jobs = wf_diff.extract_workflow_job_ids(workflow_text)
        regex_jobs = tuple(
            re.findall(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", workflow_text.split("\njobs:\n", 1)[1], flags=re.MULTILINE)
        )
        self.assertEqual(parsed_jobs, regex_jobs)
        self.assertEqual(len(parsed_jobs), 47)

        mapped_jobs = set(wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP)
        actual_jobs = set(parsed_jobs)
        self.assertEqual(
            sorted(actual_jobs - mapped_jobs),
            [],
            "check.yml contains top-level jobs missing from CHECK_WORKFLOW_JOB_SCOPE_MAP",
        )
        self.assertEqual(
            sorted(mapped_jobs - actual_jobs),
            [],
            "CHECK_WORKFLOW_JOB_SCOPE_MAP contains stale jobs not present in check.yml",
        )

        for fail_closed_job in ("scope", "linux", "windows", "macos"):
            self.assertIsNone(
                wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP[fail_closed_job],
                f"{fail_closed_job} must fail closed",
            )

        for job_id, flags in wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP.items():
            if flags is None:
                continue
            self.assertGreater(len(flags), 0, f"{job_id} must map to at least one scope flag")
            for flag in flags:
                self.assertIn(flag, wf_diff.VALID_SCOPE_FLAGS, f"unknown flag {flag!r} for {job_id}")

    def test_yaml_parser_handles_block_scalars_and_rejects_malformed_inputs(self) -> None:
        sample = (
            "name: check\n"
            "on:\n"
            "  push:\n"
            "jobs:\n"
            "  linux_pulumi:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: |\n"
            "          echo hello\n"
            "  linux_appliance_container:\n"
            "    runs-on: ubuntu-latest\n"
        )
        spans = wf_diff.parse_workflow_job_spans(sample)
        self.assertEqual([(s.job_id, s.start_line, s.end_line) for s in spans], [
            ("linux_pulumi", 5, 9),
            ("linux_appliance_container", 10, 11),
        ])

        for label, bad_yaml in (
            ("no_jobs", "name: check\non:\n  push:\n"),
            ("inline_jobs", "name: check\njobs: {}\n"),
            ("duplicate_jobs_key", "jobs:\n  linux_pulumi:\n    runs-on: ubuntu-latest\njobs:\n  a:\n"),
            ("duplicate_job_id", "jobs:\n  linux_pulumi:\n    a: 1\n  linux_pulumi:\n    b: 2\n"),
            ("tab_indent", "jobs:\n\tlinux_pulumi:\n    a: 1\n"),
            ("one_space_indent", "jobs:\n linux_pulumi:\n    a: 1\n"),
        ):
            with self.subTest(bad_yaml=label):
                with self.assertRaises(wf_diff.WorkflowParseError):
                    wf_diff.parse_workflow_job_spans(bad_yaml)

    def test_classify_workflow_diff_texts_handles_deletions_renames_and_unmapped_jobs(self) -> None:
        base = (
            "name: check\n"
            "jobs:\n"
            "  linux_pulumi:\n"
            "    runs-on: ubuntu-latest\n"
            "  linux_appliance_container:\n"
            "    runs-on: ubuntu-latest\n"
        )
        # Pure deletion of linux_pulumi still maps to linux_pulumi.
        deleted_head = (
            "name: check\n"
            "jobs:\n"
            "  linux_appliance_container:\n"
            "    runs-on: ubuntu-latest\n"
        )
        deleted_diff = "--- a/.github/workflows/check.yml\n+++ b/.github/workflows/check.yml\n@@ -3,2 +2,0 @@\n"
        res_del = wf_diff.classify_workflow_diff_texts(base, deleted_head, deleted_diff)
        self.assertFalse(res_del.fail_closed)
        self.assertEqual(res_del.touched_jobs, ("linux_pulumi",))
        self.assertEqual(res_del.flags, frozenset({"actions", "action_pins", "automation", "pulumi"}))

        # Renaming a job to an unmapped job ID fails closed.
        renamed_head = base.replace("  linux_pulumi:\n", "  linux_unmapped_new:\n")
        renamed_diff = "--- a/.github/workflows/check.yml\n+++ b/.github/workflows/check.yml\n@@ -3 +3 @@\n"
        res_ren = wf_diff.classify_workflow_diff_texts(base, renamed_head, renamed_diff)
        self.assertTrue(res_ren.fail_closed)
        self.assertIn("Unmapped job ID", res_ren.reason)

        # Top-level key appended after jobs: fails closed when edited.
        trailing_head = base + "env:\n  FOO: bar\n"
        trailing_diff = "--- a/.github/workflows/check.yml\n+++ b/.github/workflows/check.yml\n@@ -6,0 +7,2 @@\n"
        res_trail = wf_diff.classify_workflow_diff_texts(base, trailing_head, trailing_diff)
        self.assertTrue(res_trail.fail_closed)

    def _init_check_workflow_workspace_repo(self) -> tuple[Path, str, str]:
        return self.init_check_workflow_workspace_repo()

    def _inject_comment_in_job(self, workflow_text: str, job_id: str, comment: str = "    # diff-test") -> str:
        needle = f"\n  {job_id}:\n"
        self.assertIn(needle, workflow_text, f"missing job {job_id} in check.yml")
        return workflow_text.replace(needle, f"{needle}{comment}\n", 1)

    def test_single_lane_pulumi_and_appliance_edits_scope_narrowly(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        shas = self._check_workflow_pr_shas
        advanced_main = shas["advanced_main"]
        pulumi_head = shas["pr_pulumi"]

        # Verify direct analyzer CLI emits action_pins=true alongside actions/automation/pulumi.
        cli_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "ci_scope_workflow_diff.py"),
                "--repo-root",
                str(repo),
                "--base-sha",
                advanced_main,
                "--head-sha",
                pulumi_head,
                "--event-name",
                "pull_request",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(
            parse_kv(cli_proc.stdout),
            {
                "fail_closed": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "true",
                "pulumi": "true",
            },
        )

        expected_check_modules = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))
        discovered_count = len(run_tests.discover_test_modules())
        self.assertGreater(len(expected_check_modules.split(",")), 0)
        self.assertLess(len(expected_check_modules.split(",")), discovered_count)

        for event_name, b_sha in (("pull_request", advanced_main), ("push", base_sha)):
            with self.subTest(job="linux_pulumi", event_name=event_name):
                out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": event_name, "BASE_SHA": b_sha, "HEAD_SHA": pulumi_head},
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["pulumi"], "true")
                self.assertEqual(out["actions"], "true")
                self.assertEqual(out["automation"], "true")
                self.assertEqual(out["automation_modules"], expected_check_modules)
                self.assertEqual(out["tier"], "automation")
                for false_key in (
                    "rust",
                    "linux_rust",
                    "windows_rust",
                    "macos_rust",
                    "macos_specific",
                    "appliance_container",
                    "prototype_browser",
                    "sentry_sidecar",
                    "ord_tui",
                    "vscode_extension",
                    "sign_action",
                    "verify_proof_action",
                    "action_cold",
                    "fault",
                    "no_default",
                    "e5",
                    "doctest",
                ):
                    self.assertEqual(out[false_key], "false", f"{false_key} should be false")

        app_res = wf_diff.classify_git_workflow_diff(repo, base_sha, shas["pr_appliance"], "pull_request")
        self.assertFalse(app_res.fail_closed)
        self.assertEqual(
            app_res.flags,
            frozenset({"actions", "action_pins", "automation", "appliance_container"}),
        )

    def test_windows_pr_core_and_secondary_lane_edits_scope_to_target_lanes(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        shas = self._check_workflow_pr_shas

        win_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": shas["pr_win_core"]},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(win_out["windows_rust"], "true")
        self.assertEqual(win_out["rust"], "true")
        self.assertEqual(win_out["actions"], "true")
        self.assertEqual(win_out["automation"], "true")
        for false_key in (
            "linux_rust",
            "macos_rust",
            "macos_specific",
            "appliance_container",
            "prototype_browser",
            "pulumi",
            "sentry_sidecar",
            "ord_tui",
            "vscode_extension",
            "sign_action",
            "verify_proof_action",
            "action_cold",
            "fault",
            "no_default",
            "e5",
            "doctest",
        ):
            self.assertEqual(win_out[false_key], "false", f"{false_key} should be false for windows_pr_core_build")

        # Secondary-only edit: linux_secondary enables linux_fault & linux_no_default without OS rust or Windows/macOS.
        sec_out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": shas["pr_linux_sec"]},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(sec_out["linux_fault"], "true")
        self.assertEqual(sec_out["linux_no_default"], "true")
        self.assertEqual(sec_out["linux_secondary_lanes"], '["NoDefaultBackend","FaultInjection"]')
        self.assertEqual(sec_out["windows_fault"], "false")
        self.assertEqual(sec_out["macos_fault"], "false")
        self.assertEqual(sec_out["linux_rust"], "false")
        self.assertEqual(sec_out["windows_rust"], "false")
        self.assertEqual(sec_out["macos_rust"], "false")

        # macos_build enables macos_specific; macos_clippy/macos_pr_core_build enable macos_rust only.
        for mac_job, sha_key, expect_specific in (
            ("macos_build", "pr_macos_build", True),
            ("macos_clippy", "pr_macos_clippy", False),
            ("macos_pr_core_build", "pr_macos_pr_core_build", False),
        ):
            with self.subTest(mac_job=mac_job):
                mac_res = wf_diff.classify_git_workflow_diff(repo, base_sha, shas[sha_key], "pull_request")
                self.assertFalse(mac_res.fail_closed)
                self.assertIn("macos_rust", mac_res.flags)
                self.assertEqual("macos_specific" in mac_res.flags, expect_specific)
                self.assertNotIn("linux_rust", mac_res.flags)
                self.assertNotIn("windows_rust", mac_res.flags)

    def test_header_gate_and_unmapped_job_edits_fail_closed(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        shas = self._check_workflow_pr_shas
        fail_closed_cases = (
            ("on_header", "fc_on_header"),
            ("concurrency_header", "fc_concurrency_header"),
            ("scope_job", "fc_scope_job"),
            ("scope_steps", "fc_scope_steps"),
            ("unmapped_job", "fc_unmapped_job"),
        )
        for label, sha_key in fail_closed_cases:
            with self.subTest(fail_closed_case=label):
                res = wf_diff.classify_git_workflow_diff(repo, base_sha, shas[sha_key], "pull_request")
                self.assertTrue(res.fail_closed, f"{label}: expected fail_closed=True")

        # Verify shell fail-closed fallback contract end-to-end on a representative case.
        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": shas["fc_on_header"]},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["tier"], "high-risk-core")
        self.assertEqual(out["automation_modules"], "all", "on_header: expected automation_modules=all")
        for expected_true in (
            "rust",
            "linux_rust",
            "windows_rust",
            "macos_rust",
            "rust_workspace",
            "prototype_browser",
            "actions",
            "automation",
            "action_cold",
            "sentry_sidecar",
            "ord_tui",
            "vscode_extension",
            "pulumi",
            "appliance_container",
            "fault",
            "no_default",
            "e5",
            "doctest",
        ):
            self.assertEqual(out[expected_true], "true", f"on_header: expected {expected_true}=true")

    def test_combined_workflow_and_crate_edit_merges_flags_without_fail_closed_graph(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        head_sha = self._check_workflow_pr_shas["pr_pulumi_plus_bench"]
        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": head_sha},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["pulumi"], "true")
        self.assertEqual(out["actions"], "true")
        self.assertEqual(out["automation"], "true")
        self.assertEqual(out["rust"], "true")
        self.assertEqual(out["linux_rust"], "true")
        self.assertEqual(out["windows_rust"], "true")
        self.assertEqual(out["macos_rust"], "true")
        self.assertEqual(out["affected_crates"], "pqvcs-bench")
        self.assertEqual(out["tier"], "crate-local")
        # Graph stays scoped (pqvcs-bench is not in fault/no_default/e5/doctest roots).
        for false_key in (
            "fault",
            "no_default",
            "e5",
            "doctest",
            "appliance_container",
            "prototype_browser",
            "sentry_sidecar",
            "ord_tui",
            "vscode_extension",
            "action_cold",
        ):
            self.assertEqual(out[false_key], "false", f"{false_key} should remain false")

    def test_ci_scope_graph_respects_check_workflow_scoped_flag(self) -> None:
        graph = self._ci_scope_graph
        paths = [".github/workflows/check.yml", "crates/pqvcs-bench/src/lib.rs"]
        self.assertEqual(
            graph.classify_secondary_lanes_for_graph(self._workspace_graph, paths),
            {"fault": True, "no_default": True, "e5": True, "doctest": True},
        )
        self.assertEqual(
            graph.classify_secondary_lanes_for_graph(
                self._workspace_graph, paths, check_workflow_scoped=True
            ),
            {"fault": False, "no_default": False, "e5": False, "doctest": False},
        )
        self.assertTrue(graph.compute_worker_plan(ROOT, paths).fail_closed)
        scoped_plan = graph.compute_worker_plan(ROOT, paths, check_workflow_scoped=True)
        self.assertFalse(scoped_plan.fail_closed)
        self.assertEqual(scoped_plan.crates, ("pqvcs-bench",))

    def test_classify_stdin_without_git_diff_still_fails_closed(self) -> None:
        out = self.run_classify_stdin(
            ".github/workflows/check.yml\n",
            mode="check",
            include_metadata=True,
            use_subprocess=True,
        )
        self.assertEqual(out["check_workflow_scoped"], "false")
        self.assertEqual(out["tier"], "high-risk-core")
        for expected_true in (
            "rust",
            "linux_rust",
            "windows_rust",
            "macos_rust",
            "rust_workspace",
            "local_rust",
            "local_rust_workspace",
            "prototype_browser",
            "deps",
            "actions",
            "action_pins",
            "automation",
            "action_cold",
            "sentry_sidecar",
            "ord_tui",
            "vscode_extension",
            "pulumi",
            "appliance_container",
        ):
            self.assertEqual(out[expected_true], "true", f"classify-stdin must keep {expected_true}=true")

    def test_check_mode_spawns_at_most_one_python_helper_and_matches_persistent_output(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        head_sha = self._check_workflow_pr_shas["pr_pulumi_plus_bench"]
        shim_dir = self.tmp_root / "py_count_shim"
        shim_dir.mkdir()
        log_file = shim_dir / "spawns.log"
        write_executable(
            shim_dir / "python3",
            f'#!/bin/sh\necho "$@" >> "{log_file}"\nexec "{sys.executable}" "$@"\n',
        )
        env_base = {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": head_sha}
        persistent_out = self.run_gha_mode(
            repo, env_base, mode="check", include_metadata=True, use_persistent_helper=True
        )
        local_env = dict(env_base, PATH=f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}")
        local_out = self.run_gha_mode(
            repo, local_env, mode="check", include_metadata=True, use_persistent_helper=False
        )
        self.assertEqual(local_out, persistent_out)
        spawns = log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(spawns), 1, f"expected at most 1 Python spawn, got {spawns!r}")
        self.assertIn("--serve-json", spawns[0])

    def test_unified_helper_malformed_json_fails_closed(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        head_sha = self._check_workflow_pr_shas["pr_pulumi_plus_bench"]
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        srv.settimeout(0.05)
        stop = threading.Event()

        def _serve_bad() -> None:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    if stop.is_set():
                        break
                    try:
                        conn.recv(4096)
                        conn.sendall(b"not-valid-json\n")
                    except OSError:
                        pass

        t = threading.Thread(target=_serve_bad, daemon=True)
        t.start()
        try:
            out = self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": base_sha,
                    "HEAD_SHA": head_sha,
                    "CI_SCOPE_HELPER_ADDR": f"127.0.0.1:{port}",
                },
                mode="check",
                include_metadata=True,
            )
        finally:
            stop.set()
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    pass
            except OSError:
                pass
            srv.close()
            t0 = time.monotonic()
            t.join(timeout=2)
            self.assertLess(time.monotonic() - t0, 0.5, "helper server thread did not unblock promptly")
        self.assertEqual(out["tier"], "high-risk-core")
        self.assertEqual(out["automation_modules"], "all")
        for expected_true in (
            "rust", "rust_workspace", "fault", "no_default", "e5", "doctest",
            "sign_action", "verify_proof_action", "action_cold", "appliance_container",
        ):
            self.assertEqual(out[expected_true], "true", f"malformed helper must fail closed: {expected_true}")

    def test_combined_workflow_and_script_edit_targets_union_of_automation_modules(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        head_sha = self._check_workflow_pr_shas["pr_pulumi_plus_ci_scope"]
        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": head_sha},
            mode="check",
            include_metadata=True,
        )
        discovered = run_tests.discover_test_modules()
        expected_union = run_tests.format_selected_modules(
            run_tests.select_modules_for_paths([".github/workflows/check.yml", "scripts/ci-scope.sh"], discovered),
            discovered,
        )
        self.assertEqual(out["pulumi"], "true")
        self.assertEqual(out["actions"], "true")
        self.assertEqual(out["automation"], "true")
        self.assertEqual(out["automation_modules"], expected_union)
        self.assertNotEqual(out["automation_modules"], "all")
        selected_set = set(out["automation_modules"].split(","))
        self.assertTrue(set(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]).issubset(selected_set))
        self.assertTrue(set(path_maps.EXACT_PATH_MODULES["scripts/ci-scope.sh"]).issubset(selected_set))

    def test_linux_automation_job_edit_falls_back_to_all_automation_modules(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        head_sha = self._check_workflow_pr_shas["pr_linux_automation"]
        cli_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "ci_scope_workflow_diff.py"),
                "--repo-root",
                str(repo),
                "--base-sha",
                base_sha,
                "--head-sha",
                head_sha,
                "--event-name",
                "pull_request",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(
            parse_kv(cli_proc.stdout),
            {
                "fail_closed": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "true",
                "automation_all": "true",
                "m8_lab": "true",
            },
        )

        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": head_sha},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["actions"], "true")
        self.assertEqual(out["automation"], "true")
        self.assertEqual(out["m8_lab"], "true")
        self.assertEqual(out["automation_modules"], "all")
        for false_key in ("rust", "linux_rust", "windows_rust", "macos_rust", "pulumi", "appliance_container"):
            self.assertEqual(out[false_key], "false", f"{false_key} should stay false for linux_automation edit")

    def test_prior_linux_automation_failure_forces_all_modules_on_scoped_workflow_edit(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        head_sha = self._check_workflow_pr_shas["pr_pulumi"]
        expected_check_modules = ",".join(sorted(path_maps.EXACT_PATH_MODULES[".github/workflows/check.yml"]))

        bin_dir, config_path, _ = self.install_gh_json_stub()
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        jobs_key = "repos/danielrwhitaker/ordinality/actions/runs/961/jobs"
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_API_CONFIG": str(config_path),
            "EVENT_NAME": "push",
            "EVENT_FORCED": "false",
            "BASE_SHA": base_sha,
            "HEAD_SHA": head_sha,
            "GH_REPO": "danielrwhitaker/ordinality",
            "WORKFLOW_FILE": "check.yml",
            "REF_NAME": "main",
            "CURRENT_RUN_ID": "962",
        }
        config_path.write_text(
            json.dumps({runs_key: {"json": {"workflow_runs": [
                {"id": 960, "event": "push", "conclusion": "success", "head_sha": base_sha},
            ]}}}),
            encoding="utf-8",
        )
        scoped = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
        self.assertEqual(scoped["pulumi"], "true")
        self.assertEqual(scoped["automation"], "true")
        self.assertEqual(scoped["automation_modules"], expected_check_modules)

        config_path.write_text(
            json.dumps({
                runs_key: {"json": {"workflow_runs": [
                    {"id": 961, "event": "push", "conclusion": "failure", "head_sha": base_sha},
                ]}},
                jobs_key: {"json": {"total_count": 2, "jobs": [
                    {"name": "check (linux automation)", "status": "completed", "conclusion": "failure"},
                    {"name": "check (linux)", "status": "completed", "conclusion": "failure"},
                ]}},
            }),
            encoding="utf-8",
        )
        forced = self.run_gha_mode(repo, base_env, mode="check", include_metadata=True)
        self.assertEqual(forced["pulumi"], "true")
        self.assertEqual(forced["automation"], "true")
        self.assertEqual(forced["m8_lab"], "true")
        self.assertEqual(forced["automation_modules"], "all")

    def test_staged_workflow_diff_respects_git_index_file_and_fails_closed_safely(self) -> None:
        import os
        import shutil
        from ci_scope_test_support import BASH, SCRIPT

        # Initial commit without HEAD fails closed.
        empty_repo = self.tmp_root / "initial_no_head"
        empty_repo.mkdir()
        git(empty_repo, "init")
        wf_empty = empty_repo / ".github" / "workflows" / "check.yml"
        wf_empty.parent.mkdir(parents=True, exist_ok=True)
        wf_empty.write_text(CHECK_WORKFLOW.read_text(encoding="utf-8"), encoding="utf-8")
        git(empty_repo, "add", ".github/workflows/check.yml")
        no_head_res = wf_diff.classify_staged_workflow_diff(empty_repo)
        self.assertTrue(no_head_res.fail_closed)

        repo, _base_sha, workflow_text = self._init_check_workflow_workspace_repo()
        wf_path = repo / ".github" / "workflows" / "check.yml"

        # Stage linux_pulumi edit, then overwrite worktree with unstaged fail-closed header edit.
        wf_path.write_text(self._inject_comment_in_job(workflow_text, "linux_pulumi"), encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        wf_path.write_text(workflow_text.replace("  push:\n", "  push: # unstaged\n", 1), encoding="utf-8")

        cli_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "ci_scope_workflow_diff.py"),
                "--repo-root",
                str(repo),
                "--staged",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(
            parse_kv(cli_proc.stdout),
            {
                "fail_closed": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "true",
                "pulumi": "true",
            },
        )

        # Verify GIT_INDEX_FILE preservation for partial index commits.
        alt_index = self.tmp_root / "alt.index"
        shutil.copy2(repo / ".git" / "index", alt_index)
        alt_env = dict(os.environ, GIT_INDEX_FILE=str(alt_index))
        wf_path.write_text(self._inject_comment_in_job(workflow_text, "macos_build"), encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml", env=alt_env)
        # Put malformed YAML in default index.
        wf_path.write_text("jobs:\n\tlinux_pulumi:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")

        alt_proc = subprocess.run(
            [BASH, SCRIPT.as_posix(), "--classify-stdin", "--staged"],
            cwd=repo,
            env=alt_env,
            input=".github/workflows/check.yml\n",
            capture_output=True,
            text=True,
            check=True,
        )
        alt_out = parse_kv(alt_proc.stdout)
        self.assertEqual(alt_out["check_workflow_scoped"], "true")
        self.assertEqual(alt_out["macos_rust"], "true")
        self.assertEqual(alt_out["macos_specific"], "true")
        self.assertEqual(alt_out["linux_rust"], "false")
        self.assertEqual(alt_out["windows_rust"], "false")
        self.assertEqual(alt_out["local_rust"], "true")
        self.assertEqual(alt_out["local_rust_workspace"], "true")
        self.assertEqual(alt_out["rust_compile"], "true")
        self.assertEqual(alt_out["deps"], "false")
        self.assertEqual(alt_out["pulumi"], "false")

        # Default index with malformed YAML fails closed.
        bad_proc = subprocess.run(
            [BASH, SCRIPT.as_posix(), "--classify-stdin", "--staged"],
            cwd=repo,
            input=".github/workflows/check.yml\n",
            capture_output=True,
            text=True,
            check=True,
        )
        bad_out = parse_kv(bad_proc.stdout)
        self.assertEqual(bad_out["check_workflow_scoped"], "false")
        self.assertEqual(bad_out["deps"], "true")
        self.assertEqual(bad_out["local_rust"], "true")

    def test_diff_mode_two_dot_and_three_dot_and_classify_stdin_range_flags(self) -> None:
        from ci_scope_test_support import BASH, SCRIPT

        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        shas = self._check_workflow_pr_shas
        # main_adv edits linux_appliance_container while branch_head edits linux_pulumi + pqvcs-bench.
        main_adv = shas["pr_appliance"]
        branch_head = shas["pr_pulumi_plus_bench"]

        # three-dot (merge-base..head) sees only linux_pulumi (not main's linux_appliance_container).
        three_dot_proc = subprocess.run(
            [
                BASH,
                SCRIPT.as_posix(),
                "--classify-stdin",
                "--base-sha",
                main_adv,
                "--head-sha",
                branch_head,
                "--diff-mode",
                "three-dot",
            ],
            cwd=repo,
            input=".github/workflows/check.yml\ncrates/pqvcs-bench/src/lib.rs\n",
            capture_output=True,
            text=True,
            check=True,
        )
        three_out = parse_kv(three_dot_proc.stdout)
        self.assertEqual(three_out["check_workflow_scoped"], "true")
        self.assertEqual(three_out["pulumi"], "true")
        self.assertEqual(three_out["appliance_container"], "false")
        self.assertEqual(three_out["affected_crates"], "pqvcs-bench")
        self.assertEqual(three_out["local_rust"], "true")
        self.assertEqual(three_out["local_rust_workspace"], "false")
        self.assertEqual(three_out["rust_workspace"], "false")
        self.assertEqual(three_out["deps"], "false")
        self.assertEqual(three_out["sentry_sidecar"], "false")
        self.assertEqual(three_out["ord_tui"], "false")
        self.assertEqual(three_out["vscode_extension"], "false")

        # two-dot (main_adv..branch_head) diffs main_adv directly against branch_head,
        # so it sees both linux_appliance_container and linux_pulumi.
        two_dot_proc = subprocess.run(
            [
                BASH,
                SCRIPT.as_posix(),
                "--classify-stdin",
                "--base-sha",
                main_adv,
                "--head-sha",
                branch_head,
                "--diff-mode",
                "two-dot",
            ],
            cwd=repo,
            input=".github/workflows/check.yml\n",
            capture_output=True,
            text=True,
            check=True,
        )
        two_out = parse_kv(two_dot_proc.stdout)
        self.assertEqual(two_out["check_workflow_scoped"], "true")
        self.assertEqual(two_out["pulumi"], "true")
        self.assertEqual(two_out["appliance_container"], "true")
        self.assertEqual(two_out["local_rust"], "false")
        self.assertEqual(two_out["local_rust_workspace"], "false")
        self.assertEqual(two_out["rust_compile"], "false")
        self.assertEqual(two_out["deps"], "false")

        # Invalid CLI flag combinations exit 2.
        for bad_args in (
            ["--staged"],
            ["--classify-stdin", "--staged", "--base-sha", base_sha],
            ["--classify-stdin", "--base-sha", base_sha],
            ["--classify-stdin", "--base-sha", base_sha, "--head-sha", branch_head, "--diff-mode", "bad"],
        ):
            with self.subTest(bad_args=bad_args):
                bad = subprocess.run(
                    [BASH, SCRIPT.as_posix(), *bad_args],
                    cwd=repo,
                    input=".github/workflows/check.yml\n",
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(bad.returncode, 2)

    def test_helper_load_graph_cached_hashes_manifests_once_per_cache_load(self) -> None:
        repo = self._check_workflow_template_repo
        cache_path = _SHARED_FIXTURES.get_graph_cache_path()
        dispatcher = helper_mod.HelperDispatcher()
        orig_fn = graph_cache_mod.compute_workspace_manifest_fingerprint
        calls = 0

        def _counting_fp(repo_root: Path, member_dirs: object) -> str:
            nonlocal calls
            calls += 1
            return orig_fn(repo_root, member_dirs)

        with (
            mock.patch.object(graph_cache_mod, "compute_workspace_manifest_fingerprint", side_effect=_counting_fp),
            mock.patch.object(graph_mod, "compute_workspace_manifest_fingerprint", side_effect=_counting_fp),
        ):
            first = dispatcher._load_graph_cached(repo, graph_cache_file=str(cache_path))
            self.assertEqual(calls, 1, "cache-backed _load_graph_cached must hash manifests at most once")
            second = dispatcher._load_graph_cached(repo, graph_cache_file=str(cache_path))
            self.assertIs(second, first)
            self.assertEqual(calls, 2, "warm in-memory revalidation should hash manifests once")

    def test_classify_git_workflow_diff_spawns_at_most_two_git_processes_and_fails_closed(self) -> None:
        repo = self._check_workflow_template_repo
        base_sha = self._check_workflow_base_sha
        shas = self._check_workflow_pr_shas
        orig_run = subprocess.run

        for label, kwargs, max_spawns in (
            ("pull_request", {"base_sha": shas["advanced_main"], "head_sha": shas["pr_pulumi"], "event_name": "pull_request"}, 2),
            ("push", {"base_sha": base_sha, "head_sha": shas["pr_pulumi"], "event_name": "push"}, 2),
            ("two_dot", {"base_sha": base_sha, "head_sha": shas["pr_pulumi"], "diff_mode": "two-dot"}, 1),
        ):
            with self.subTest(mode=label):
                git_spawns = 0

                def _counting_run(*args: object, **run_kwargs: object) -> subprocess.CompletedProcess[object]:
                    nonlocal git_spawns
                    cmd = args[0] if args else run_kwargs.get("args")
                    if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "git":
                        git_spawns += 1
                    return orig_run(*args, **run_kwargs)

                with mock.patch.object(wf_diff.subprocess, "run", side_effect=_counting_run):
                    res = wf_diff.classify_git_workflow_diff(repo, **kwargs)
                self.assertFalse(res.fail_closed, res.reason)
                self.assertEqual(res.flags, frozenset({"actions", "action_pins", "automation", "pulumi"}))
                self.assertLessEqual(git_spawns, max_spawns, f"{label} spawned {git_spawns} git processes")

        # Missing blob and tree (non-blob) object paths must fail closed.
        missing_res = wf_diff.classify_git_workflow_diff(
            repo, base_sha, shas["pr_pulumi"], "pull_request", workflow_path=".github/workflows/does-not-exist.yml"
        )
        self.assertTrue(missing_res.fail_closed)
        tree_res = wf_diff.classify_git_workflow_diff(
            repo, base_sha, shas["pr_pulumi"], "pull_request", workflow_path=".github/workflows"
        )
        self.assertTrue(tree_res.fail_closed)


if __name__ == "__main__":
    unittest.main()
