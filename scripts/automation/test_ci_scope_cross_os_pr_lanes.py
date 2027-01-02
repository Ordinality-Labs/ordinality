"""Tests for Cargo-graph gating of cross-OS PR lanes and Linux CLI smoke."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import ci_scope_graph, ci_scope_graph_cache, ci_scope_workflow_diff as wf_diff
from scripts import ci_scope_workflow_subjob as wf_subjob

try:
    from scripts.automation.ci_scope_test_support import BASH, CHECK_WORKFLOW, ROOT, CiScopeTestBase
    from scripts.automation.harness_helpers import git
except ModuleNotFoundError:
    from ci_scope_test_support import BASH, CHECK_WORKFLOW, ROOT, CiScopeTestBase
    from harness_helpers import git

CHECK_PS1 = ROOT / "scripts" / "check.ps1"


def _extract_job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"job {job_name!r} not found in check.yml")
    return match.group(1)


def _extract_gate_script(workflow_text: str, job_name: str) -> str:
    body = _extract_job_body(workflow_text, job_name)
    match = re.search(
        r"        run: \|\n(.*?)(?=\n      - name:|\Z)",
        body,
        flags=re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"gate script not found in job {job_name!r}")
    lines = match.group(1).splitlines()
    return "\n".join(line[10:] if line.startswith("          ") else line for line in lines)


def _extract_yaml_env_packages(workflow_text: str, env_var: str) -> set[str]:
    match = re.search(
        rf"^  {re.escape(env_var)}:\s*>\-\n((?:    .+\n)+)",
        workflow_text,
        flags=re.MULTILINE,
    )
    if match is None:
        raise AssertionError(f"env var {env_var!r} not found in check.yml")
    packages: set[str] = set()
    for line in match.group(1).splitlines():
        tok = line.strip()
        if tok.startswith("-p "):
            packages.add(tok[3:].strip())
        elif tok:
            packages.add(tok)
    return packages


def _extract_ps1_pr_core_packages(ps1_text: str) -> set[str]:
    match = re.search(r"^\s*\$prCorePackages\s*=\s*@\(([^)]+)\)", ps1_text, flags=re.MULTILINE)
    if match is None:
        raise AssertionError("$prCorePackages not found in scripts/check.ps1")
    tokens = re.findall(r'"([^"]+)"', match.group(1))
    return {tok for tok in tokens if tok != "-p"}


class CrossOsPrLaneGraphUnitTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.graph = ci_scope_graph.load_workspace_graph(ROOT)

    def test_root_sets_match_check_ps1_and_check_yml(self) -> None:
        ps1_text = CHECK_PS1.read_text(encoding="utf-8")
        workflow_text = (CHECK_WORKFLOW.parent / "macos-checks.yml").read_text(encoding="utf-8")

        self.assertEqual(ci_scope_graph.WINDOWS_PR_CORE_ROOTS, frozenset(_extract_ps1_pr_core_packages(ps1_text)))
        self.assertEqual(
            ci_scope_graph.WINDOWS_STATIC_ROOTS,
            ci_scope_graph.WINDOWS_PR_CORE_ROOTS | ci_scope_graph.FIREWALL_PROVENANCE_CLIPPY_ROOTS,
        )
        self.assertEqual(
            ci_scope_graph.MACOS_PR_CORE_ROOTS,
            frozenset(_extract_yaml_env_packages(workflow_text, "MACOS_PR_CORE_PACKAGES")),
        )
        self.assertEqual(
            ci_scope_graph.MACOS_CLIPPY_ROOTS,
            frozenset(_extract_yaml_env_packages(workflow_text, "MACOS_TESTED_PACKAGES")) | {"pqvcs-sign"},
        )
        self.assertEqual(ci_scope_graph.CLI_SMOKE_ROOTS, frozenset({"pqvcs-cli"}))

    def test_graph_classification_non_core_hosted_core_and_fail_closed(self) -> None:
        non_core = ci_scope_graph.classify_cross_os_pr_lanes_for_graph(
            self.graph, ["crates/pqvcs-evidence-gate-adapter/src/lib.rs"]
        )
        self.assertEqual(
            non_core,
            {
                "windows_pr_core": False,
                "windows_static": False,
                "macos_pr_core": False,
                "macos_clippy": False,
                "cli_smoke": False,
            },
        )

        hosted = ci_scope_graph.classify_cross_os_pr_lanes_for_graph(
            self.graph, ["crates/pqvcs-hosted-service/src/lib.rs"]
        )
        self.assertEqual(
            hosted,
            {
                "windows_pr_core": False,
                "windows_static": False,
                "macos_pr_core": False,
                "macos_clippy": True,
                "cli_smoke": False,
            },
        )

        firewall = ci_scope_graph.classify_cross_os_pr_lanes_for_graph(
            self.graph, ["crates/pqvcs-build-firewall/src/lib.rs"]
        )
        self.assertEqual(
            firewall,
            {
                "windows_pr_core": False,
                "windows_static": True,
                "macos_pr_core": False,
                "macos_clippy": False,
                "cli_smoke": False,
            },
        )

        cli_dev_only = ci_scope_graph.classify_cross_os_pr_lanes_for_graph(
            self.graph, ["crates/pqvcs-cli-test-support/src/lib.rs"]
        )
        self.assertFalse(cli_dev_only["cli_smoke"])

        for core_path in ("crates/pqvcs-kernel/src/lib.rs", "crates/pqvcs-cli/src/lib.rs"):
            with self.subTest(core_path=core_path):
                res = ci_scope_graph.classify_cross_os_pr_lanes_for_graph(self.graph, [core_path])
                self.assertEqual(
                    res,
                    {
                        "windows_pr_core": True,
                        "windows_static": True,
                        "macos_pr_core": True,
                        "macos_clippy": True,
                        "cli_smoke": True,
                    },
                )

        for fc_paths in ([], ["Cargo.lock"], ["Cargo.toml"], ["unclassified/file.txt"]):
            with self.subTest(fail_closed_paths=fc_paths):
                res = ci_scope_graph.classify_cross_os_pr_lanes_for_graph(self.graph, fc_paths)
                self.assertEqual(
                    res,
                    {
                        "windows_pr_core": True,
                        "windows_static": True,
                        "macos_pr_core": True,
                        "macos_clippy": True,
                        "cli_smoke": True,
                    },
                )

    def test_graph_cache_version_and_round_trip(self) -> None:
        self.assertEqual(ci_scope_graph_cache.GRAPH_CACHE_VERSION, 4)
        payload = ci_scope_graph_cache.serialize_workspace_graph(ROOT, self.graph)
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_path = Path(tmpdir) / "graph-cache.json"
            cache_path.write_text(json.dumps(payload), encoding="utf-8")
            restored = ci_scope_graph_cache.load_workspace_graph_from_cache(ROOT, cache_path)
        self.assertIsNotNone(restored)
        assert restored is not None
        for key in ("windows_pr_core", "windows_static", "macos_pr_core", "macos_clippy", "cli_smoke"):
            self.assertEqual(restored.closures[key], self.graph.closures[key])

    def test_workflow_diff_flag_allowlist_and_job_mappings(self) -> None:
        for flag in ("windows_pr_core", "windows_static", "macos_pr_core", "macos_clippy", "cli_smoke"):
            self.assertIn(flag, wf_diff.VALID_SCOPE_FLAGS)
        self.assertEqual(wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP["linux_cli_smoke"], ("linux_rust", "cli_smoke"))
        self.assertEqual(
            wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP["windows_static"], ("windows_rust", "windows_static", "doctest")
        )
        self.assertEqual(
            wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP["windows_pr_core_build"], ("windows_rust", "windows_pr_core")
        )
        self.assertEqual(
            wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP["windows_pr_core_shard"], ("windows_rust", "windows_pr_core")
        )
        self.assertEqual(wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP["macos_clippy"], ("macos_rust", "macos_clippy"))
        self.assertEqual(
            wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP["macos_pr_core_build"], ("macos_rust", "macos_pr_core")
        )
        self.assertEqual(
            wf_diff.CHECK_WORKFLOW_JOB_SCOPE_MAP["macos_pr_core_shard"], ("macos_rust", "macos_pr_core")
        )
        self.assertEqual(
            wf_subjob.build_scope_output_flag_map(wf_diff.VALID_SCOPE_FLAGS)["cli_smoke"],
            ("linux_rust", "cli_smoke"),
        )


class CrossOsPrLaneScopeAndGateTest(CiScopeTestBase):
    def test_ci_scope_pr_gating_doc_smoke_merge_and_fail_closed_triggers(self) -> None:
        repo, base_sha = self.init_workspace_repo()

        def commit_on_base(branch: str, edits: dict[str, str]) -> str:
            git(repo, "checkout", "-B", branch, base_sha)
            for rel, content in edits.items():
                path = repo / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            git(repo, "add", *edits.keys())
            git(repo, "commit", "-m", f"edit {branch}")
            return git(repo, "rev-parse", "HEAD")

        non_core_sha = commit_on_base(
            "non-core", {"crates/pqvcs-evidence-gate-adapter/src/lib.rs": "// non-core edit\n"}
        )
        hosted_sha = commit_on_base(
            "hosted", {"crates/pqvcs-hosted-service/src/lib.rs": "// hosted edit\n"}
        )
        kernel_sha = commit_on_base("kernel", {"crates/pqvcs-kernel/src/lib.rs": "// kernel edit\n"})
        doc_smoke_sha = commit_on_base(
            "non-core-doc-smoke",
            {
                "crates/pqvcs-evidence-gate-adapter/src/lib.rs": "// non-core edit\n",
                "docs/guides/tutorial.md": "# tutorial edit\n",
            },
        )
        cache_pruning_sha = commit_on_base(
            "cache-pruning",
            {
                "crates/pqvcs-evidence-gate-adapter/src/lib.rs": "// non-core edit\n",
                "scripts/prune-target-cache.py": "# cache pruning edit\n",
            },
        )
        macos_specific_sha = commit_on_base(
            "macos-specific",
            {
                "crates/pqvcs-evidence-gate-adapter/src/lib.rs": "// non-core edit\n",
                ".config/macos-shard-weights.json": "{}\n",
            },
        )
        cargo_lock_sha = commit_on_base("cargo-lock", {"Cargo.lock": "# lock edit\n"})

        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": non_core_sha},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["linux_rust"], "true")
        self.assertEqual(out["windows_rust"], "true")
        self.assertEqual(out["macos_rust"], "true")
        self.assertEqual(out["windows_pr_core"], "false")
        self.assertEqual(out["windows_static"], "false")
        self.assertEqual(out["macos_pr_core"], "false")
        self.assertEqual(out["macos_clippy"], "false")
        self.assertEqual(out["cli_smoke"], "false")

        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": hosted_sha},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["windows_pr_core"], "false")
        self.assertEqual(out["windows_static"], "false")
        self.assertEqual(out["macos_pr_core"], "false")
        self.assertEqual(out["macos_clippy"], "true")
        self.assertEqual(out["cli_smoke"], "false")

        out = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": doc_smoke_sha},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(out["windows_pr_core"], "false")
        self.assertEqual(out["windows_static"], "false")
        self.assertEqual(out["macos_pr_core"], "false")
        self.assertEqual(out["macos_clippy"], "false")
        self.assertEqual(out["cli_smoke"], "true")

        for label, env_extra, head_sha in (
            ("kernel_core", {"EVENT_NAME": "pull_request"}, kernel_sha),
            ("push_event", {"EVENT_NAME": "push"}, non_core_sha),
            ("merge_group", {"EVENT_NAME": "merge_group"}, non_core_sha),
            ("workflow_dispatch", {"EVENT_NAME": "workflow_dispatch"}, non_core_sha),
            ("full_ci_pr", {"EVENT_NAME": "pull_request", "FULL_CI": "true"}, non_core_sha),
            ("cache_pruning_pr", {"EVENT_NAME": "pull_request"}, cache_pruning_sha),
            ("macos_specific_pr", {"EVENT_NAME": "pull_request"}, macos_specific_sha),
            ("cargo_lock_deps", {"EVENT_NAME": "pull_request"}, cargo_lock_sha),
        ):
            with self.subTest(fail_closed_case=label):
                res = self.run_gha_mode(
                    repo,
                    {**env_extra, "BASE_SHA": base_sha, "HEAD_SHA": head_sha},
                    mode="check",
                    include_metadata=True,
                )
                for flag in ("windows_pr_core", "windows_static", "macos_pr_core", "macos_clippy", "cli_smoke"):
                    self.assertEqual(res[flag], "true", f"{label}: expected {flag}=true")

    def test_failed_job_rerun_mapping_forces_lane_flags(self) -> None:
        ci_scope_sh = ROOT / "scripts" / "ci-scope.sh"
        cases = (
            ("check (windows static)", "force_windows_rust=true force_windows_static=true"),
            ("check (windows pr core build)", "force_windows_rust=true force_windows_pr_core=true"),
            ("check (windows pr core shard 1/6)", "force_windows_rust=true force_windows_pr_core=true"),
            ("check (macos pr core build)", "force_macos_rust=true force_macos_pr_core=true"),
            ("check (macos pr core shard 1/2)", "force_macos_rust=true force_macos_pr_core=true"),
            ("check (macos clippy)", "force_macos_rust=true force_macos_clippy=true"),
            ("check (linux cli smoke)", "force_cli_smoke=true"),
        )
        for job_name, expected in cases:
            with self.subTest(job_name=job_name):
                script = (
                    f'mode="check"\n'
                    f'eval "$(sed -n "/^reset_forced_scope_flags()/,/^}}/p" "{ci_scope_sh}")"\n'
                    f'eval "$(sed -n "/^map_failed_job_to_flags()/,/^}}/p" "{ci_scope_sh}")"\n'
                    f'reset_forced_scope_flags\n'
                    f'map_failed_job_to_flags "{job_name}"\n'
                    f'echo "force_windows_rust=$force_windows_rust force_windows_pr_core=$force_windows_pr_core '
                    f'force_windows_static=$force_windows_static '
                    f'force_macos_rust=$force_macos_rust force_macos_pr_core=$force_macos_pr_core '
                    f'force_macos_clippy=$force_macos_clippy force_cli_smoke=$force_cli_smoke"\n'
                )
                proc = subprocess.run([BASH, "-euo", "pipefail", "-c", script], capture_output=True, text=True, check=True)
                for token in expected.split():
                    self.assertIn(token, proc.stdout)

    def test_gate_scripts_accept_scoped_skips_and_fail_closed(self) -> None:
        linux_gate = (ROOT / "scripts" / "ci-gate-linux.sh").read_text(encoding="utf-8")
        base_linux_env = {
            "EVENT_NAME": "pull_request",
            "FULL_CI": "false",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_ACTIONS": "false",
            "SCOPE_ACTION_COLD": "false",
            "SCOPE_AUTOMATION": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "SCOPE_CONFORMANCE_STATIC": "false",
            "SCOPE_DOCS_STATIC": "false",
            "SCOPE_M8_LAB": "false",
            "SCOPE_PULUMI": "false",
            "SCOPE_SITE": "false",
            "SCOPE_APPLIANCE_CONTAINER": "false",
            "SCOPE_LINUX_RUST": "true",
            "SCOPE_LINUX_RUST_STATIC": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_LINUX_FAULT": "false",
            "SCOPE_LINUX_NO_DEFAULT": "false",
            "SCOPE_CLI_SMOKE": "false",
            "SCOPE_E5": "false",
            "SCOPE_BINARY_REPLAY": "false",
            "SCOPE_DOCTEST": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_VERIFY_PROOF_ACTION": "false",
            "SCOPE_PROTOTYPE_BROWSER": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_ORD_TUI": "false",
            "SCOPE_ORD_MCP": "false",
            "SCOPE_VSCODE_EXTENSION": "false",
            "SCOPE_NEOVIM_PLUGIN": "false",
            "LINUX_SECONDARY_LANES": "[]",
            "LINUX_AUTOMATION_RESULT": "success",
            "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
            "LINUX_DOCS_STATIC_RESULT": "skipped",
            "LINUX_PULUMI_RESULT": "skipped",
            "LINUX_SITE_RESULT": "skipped",
            "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "success",
            "LINUX_CLI_SMOKE_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "success",
            "LINUX_SHARD_RESULT": "success",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_E5_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_SIGN_ACTION_COLD_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_COLD_RESULT": "skipped",
            "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
            "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
            "LINUX_ORD_TUI_RESULT": "skipped",
            "LINUX_ORD_MCP_RESULT": "skipped",
            "LINUX_VSCODE_EXTENSION_RESULT": "skipped",
            "LINUX_NEOVIM_PLUGIN_RESULT": "skipped",
            "PRUNE_TARGET_CACHES_DRY_RUN_RESULT": "skipped",
            "GITHUB_OUTPUT": os.devnull,
        }
        for name, overrides, expected_rc in (
            ("linux_pr_cli_smoke_skipped_pass", {}, 0),
            ("linux_pr_cli_smoke_required_skipped_fail", {"SCOPE_CLI_SMOKE": "true"}, 1),
            ("linux_pr_cli_smoke_empty_fail", {"SCOPE_CLI_SMOKE": ""}, 1),
            ("linux_push_cli_smoke_skipped_fail", {"EVENT_NAME": "push"}, 1),
            ("linux_full_ci_cli_smoke_skipped_fail", {"FULL_CI": "true"}, 1),
        ):
            with self.subTest(gate=name):
                res = subprocess.run(
                    [BASH, "-euo", "pipefail", "-c", linux_gate],
                    env={**os.environ, **base_linux_env, **overrides},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, expected_rc, res.stdout + res.stderr)

        windows_gate = (ROOT / "scripts" / "ci-gate-windows.sh").read_text(encoding="utf-8")
        base_windows_env = {
            "EVENT_NAME": "pull_request",
            "FULL_CI": "false",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_TIER": "pr",
            "SCOPE_CACHE_PRUNING": "false",
            "SCOPE_DOCTEST": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_WINDOWS_RUST": "true",
            "SCOPE_WINDOWS_PR_CORE": "false",
            "SCOPE_WINDOWS_STATIC": "false",
            "SCOPE_WINDOWS_FAULT": "false",
            "SCOPE_WINDOWS_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "SCOPE_BINARY_REPLAY": "false",
            "SCOPE_ORD_TUI": "false",
            "SCOPE_VSCODE_EXTENSION": "false",
            "WINDOWS_SECONDARY_LANES": "[]",
            "WINDOWS_BUILD_RESULT": "skipped",
            "WINDOWS_STATIC_RESULT": "skipped",
            "WINDOWS_SHARD_RESULT": "skipped",
            "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
            "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
            "WINDOWS_E5_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped",
            "WINDOWS_ORD_TUI_RESULT": "skipped",
            "WINDOWS_VSCODE_EXTENSION_RESULT": "skipped",
        }
        for name, overrides, expected_rc in (
            ("windows_pr_core_and_static_skipped_pass", {}, 0),
            ("windows_pr_core_required_skipped_fail", {"SCOPE_WINDOWS_PR_CORE": "true"}, 1),
            ("windows_static_required_skipped_fail", {"SCOPE_WINDOWS_STATIC": "true"}, 1),
            ("windows_pr_core_empty_fail", {"SCOPE_WINDOWS_PR_CORE": ""}, 1),
            ("windows_static_empty_fail", {"SCOPE_WINDOWS_STATIC": ""}, 1),
            ("windows_static_failed_when_unrequired_fail", {"WINDOWS_STATIC_RESULT": "failure"}, 1),
            ("windows_pr_core_build_failed_when_unrequired_fail", {"WINDOWS_PR_CORE_BUILD_RESULT": "failure"}, 1),
            ("windows_push_skipped_fail", {"EVENT_NAME": "push"}, 1),
            ("windows_full_ci_skipped_fail", {"FULL_CI": "true"}, 1),
        ):
            with self.subTest(gate=name):
                res = subprocess.run(
                    [BASH, "-euo", "pipefail", "-c", windows_gate],
                    env={**os.environ, **base_windows_env, **overrides},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, expected_rc, res.stdout + res.stderr)

        macos_gate = (ROOT / "scripts" / "ci-gate-macos.sh").read_text(encoding="utf-8")
        base_macos_env = {
            "EVENT_NAME": "pull_request",
            "FULL_CI": "false",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_MACOS_RUST": "true",
            "SCOPE_MACOS_PR_CORE": "false",
            "SCOPE_MACOS_CLIPPY": "false",
            "SCOPE_MACOS_FAULT": "false",
            "SCOPE_MACOS_NO_DEFAULT": "false",
            "SCOPE_MACOS_SPECIFIC": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "SCOPE_ORD_TUI": "false",
            "SCOPE_VSCODE_EXTENSION": "false",
            "MACOS_SECONDARY_LANES": "[]",
            "MACOS_BUILD_RESULT": "skipped",
            "MACOS_CLIPPY_RESULT": "skipped",
            "MACOS_PR_CORE_BUILD_RESULT": "skipped",
            "MACOS_PR_CORE_SHARD_RESULT": "skipped",
            "MACOS_SHARD_RESULT": "skipped",
            "MACOS_SECONDARY_RESULT": "skipped",
            "MACOS_ORD_TUI_RESULT": "skipped",
            "MACOS_VSCODE_EXTENSION_RESULT": "skipped",
        }
        for name, overrides, expected_rc in (
            ("macos_pr_all_scoped_skipped_pass", {}, 0),
            ("macos_pr_clippy_required_skipped_fail", {"SCOPE_MACOS_CLIPPY": "true"}, 1),
            ("macos_pr_core_required_skipped_fail", {"SCOPE_MACOS_PR_CORE": "true"}, 1),
            ("macos_pr_core_empty_fail", {"SCOPE_MACOS_PR_CORE": ""}, 1),
            ("macos_pr_clippy_empty_fail", {"SCOPE_MACOS_CLIPPY": ""}, 1),
            ("macos_specific_clippy_skipped_fail", {"SCOPE_MACOS_SPECIFIC": "true"}, 1),
            ("macos_push_clippy_skipped_fail", {"EVENT_NAME": "push"}, 1),
        ):
            with self.subTest(gate=name):
                res = subprocess.run(
                    [BASH, "-euo", "pipefail", "-c", macos_gate],
                    env={**os.environ, **base_macos_env, **overrides},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, expected_rc, res.stdout + res.stderr)

    def test_scoped_pr_core_plans_dynamic_shards_and_ensure_cli(self) -> None:
        win_leaf = ci_scope_graph.compute_windows_pr_core_plan(ROOT, ["crates/pqvcs-sign/src/lib.rs"])
        self.assertFalse(win_leaf.fail_closed)
        self.assertEqual(win_leaf.packages, ("pqvcs-sign",))
        self.assertEqual(win_leaf.shard_count, 1)
        self.assertEqual(win_leaf.shard_matrix, "[1]")

        win_leaf_with_cli = ci_scope_graph.compute_windows_pr_core_plan(
            ROOT, ["crates/pqvcs-sign/src/lib.rs"], ensure_cli=True
        )
        self.assertFalse(win_leaf_with_cli.fail_closed)
        self.assertIn("pqvcs-sign", win_leaf_with_cli.packages)
        self.assertIn("pqvcs-cli", win_leaf_with_cli.packages)

        mac_leaf = ci_scope_graph.compute_macos_pr_core_plan(ROOT, ["crates/pqvcs-sign/src/lib.rs"])
        self.assertFalse(mac_leaf.fail_closed)
        self.assertEqual(mac_leaf.packages, ("pqvcs-sign",))
        self.assertEqual(mac_leaf.shard_count, 1)
        self.assertEqual(mac_leaf.shard_matrix, "[1]")

        mac_cli = ci_scope_graph.compute_macos_pr_core_plan(ROOT, ["crates/pqvcs-cli/src/lib.rs"])
        self.assertFalse(mac_cli.fail_closed)
        self.assertEqual(mac_cli.packages, ("pqvcs-cli",))
        self.assertGreaterEqual(mac_cli.shard_count, 1)
        self.assertLessEqual(mac_cli.shard_count, 2)

        win_kernel = ci_scope_graph.compute_windows_pr_core_plan(ROOT, ["crates/pqvcs-kernel/src/lib.rs"])
        self.assertFalse(win_kernel.fail_closed)
        self.assertTrue(set(win_kernel.packages).issubset(ci_scope_graph.WINDOWS_PR_CORE_ROOTS))
        self.assertIn("pqvcs-kernel", win_kernel.packages)
        self.assertIn("pqvcs-cli", win_kernel.packages)
        self.assertGreaterEqual(win_kernel.shard_count, 2)
        self.assertLessEqual(win_kernel.shard_count, 6)

        for fail_closed_paths in (["Cargo.toml"], ["unknown/top-level/file.txt"], []):
            w_fc = ci_scope_graph.compute_windows_pr_core_plan(ROOT, fail_closed_paths)
            m_fc = ci_scope_graph.compute_macos_pr_core_plan(ROOT, fail_closed_paths)
            self.assertTrue(w_fc.fail_closed)
            self.assertEqual((w_fc.shard_count, w_fc.shard_matrix), (6, "[1,2,3,4,5,6]"))
            self.assertTrue(m_fc.fail_closed)
            self.assertEqual((m_fc.shard_count, m_fc.shard_matrix), (2, "[1,2]"))

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(".config/*-shard-weights.json", workflow_text)
        for out_name in (
            "windows_pr_core_packages", "windows_pr_core_shard_matrix", "windows_pr_core_shard_count",
            "macos_pr_core_packages", "macos_pr_core_shard_matrix", "macos_pr_core_shard_count",
        ):
            self.assertIn(f"{out_name}: ${{{{ steps.scope.outputs.{out_name} }}}}", workflow_text)

    def test_ci_scope_sh_emits_scoped_pr_core_outputs_and_fails_closed(self) -> None:
        repo, base_sha = self.init_workspace_repo()
        (repo / ".config").mkdir(parents=True, exist_ok=True)
        for wf in ("windows-shard-weights.json", "macos-shard-weights.json"):
            (repo / ".config" / wf).write_text((ROOT / ".config" / wf).read_text(encoding="utf-8"), encoding="utf-8")

        def commit_on_base(branch: str, edits: dict[str, str]) -> str:
            git(repo, "checkout", "-B", branch, base_sha)
            for rel, content in edits.items():
                path = repo / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            git(repo, "add", *edits.keys())
            git(repo, "commit", "-m", f"edit {branch}")
            return git(repo, "rev-parse", "HEAD")

        sign_sha = commit_on_base("sign-only", {"crates/pqvcs-sign/src/lib.rs": "// scoped sign edit\n"})
        scoped = self.run_gha_mode(
            repo, {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": sign_sha}, mode="check", include_metadata=True
        )
        self.assertEqual(scoped["windows_pr_core"], "true")
        self.assertEqual(scoped["windows_pr_core_packages"], "pqvcs-sign")
        self.assertEqual(scoped["windows_pr_core_shard_count"], "1")
        self.assertEqual(scoped["windows_pr_core_shard_matrix"], "[1]")
        self.assertEqual(scoped["macos_pr_core"], "true")
        self.assertEqual(scoped["macos_pr_core_packages"], "pqvcs-sign")
        self.assertEqual(scoped["macos_pr_core_shard_count"], "1")
        self.assertEqual(scoped["macos_pr_core_shard_matrix"], "[1]")

        # Visual tool edit + leaf crate edit must retain pqvcs-cli in PR-core plans.
        sign_tui_sha = commit_on_base(
            "sign-tui", {"crates/pqvcs-sign/src/lib.rs": "// scoped sign edit\n", "sidecars/ord-tui/src/main.rs": "// tui edit\n"}
        )
        with_tui = self.run_gha_mode(
            repo, {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": sign_tui_sha}, mode="check", include_metadata=True
        )
        self.assertEqual(with_tui["ord_tui"], "true")
        self.assertIn("pqvcs-cli", with_tui["windows_pr_core_packages"].split(","))
        self.assertIn("pqvcs-cli", with_tui["macos_pr_core_packages"].split(","))

        # full-ci and push must fail closed to all + max shards.
        for label, extra in (
            ("full_ci", {"EVENT_NAME": "pull_request", "FULL_CI": "true"}),
            ("push", {"EVENT_NAME": "push"}),
        ):
            with self.subTest(fail_closed=label):
                fc = self.run_gha_mode(
                    repo, {**extra, "BASE_SHA": base_sha, "HEAD_SHA": sign_sha}, mode="check", include_metadata=True
                )
                self.assertEqual(fc["windows_pr_core_packages"], "all")
                self.assertEqual(fc["windows_pr_core_shard_count"], "6")
                self.assertEqual(fc["windows_pr_core_shard_matrix"], "[1,2,3,4,5,6]")
                self.assertEqual(fc["macos_pr_core_packages"], "all")
                self.assertEqual(fc["macos_pr_core_shard_count"], "2")
                self.assertEqual(fc["macos_pr_core_shard_matrix"], "[1,2]")

        # Same-repo mergify merge-queue PRs stay graph-scoped rather than forcing all.
        mq = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "HEAD_REF": "mergify/merge-queue/main/pr-1",
                "HEAD_REPO": "org/repo",
                "GH_REPO": "org/repo",
                "BASE_SHA": base_sha,
                "HEAD_SHA": sign_sha,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(mq["windows_pr_core_packages"], "pqvcs-sign")
        self.assertEqual(mq["windows_pr_core_shard_count"], "1")
        self.assertEqual(mq["windows_pr_core_shard_matrix"], "[1]")
        self.assertEqual(mq["macos_pr_core_packages"], "pqvcs-sign")
        self.assertEqual(mq["macos_pr_core_shard_count"], "1")
        self.assertEqual(mq["macos_pr_core_shard_matrix"], "[1]")

    def test_partition_upload_manifest_and_ignore_macos_shard_overhead(self) -> None:
        from scripts import partition_nextest_archive as pna

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "out"
            upload_manifest = tmp_path / "upload-manifest.json"
            slices = [
                pna.ArchiveSliceSpec("shards", "1", "macos-pr-core-archive-shard-1.tar.zst", ("pkg::t",), ("pkg",)),
                pna.ArchiveSliceSpec("shards", "2", "macos-pr-core-archive-shard-2.tar.zst", ("pkg::t2",), ("pkg",)),
            ]
            entries = pna.write_upload_manifest(
                upload_manifest_path=upload_manifest,
                archive_prefix="macos-pr-core-archive",
                output_dir=out_dir,
                slices=slices,
                helper_name="macos-pr-core-helpers",
                helper_paths=[str(tmp_path / "list.json"), str(tmp_path / "cargo-nextest")],
                extra_artifacts=[("macos-ord-binary", "target/debug/ord")],
            )
            loaded = json.loads(upload_manifest.read_text(encoding="utf-8"))
            self.assertEqual(loaded, entries)
            self.assertEqual([e["name"] for e in loaded], [
                "macos-pr-core-helpers", "macos-pr-core-archive-shard-1", "macos-pr-core-archive-shard-2", "macos-ord-binary",
            ])
            self.assertEqual(loaded[1]["compressionLevel"], 0)
            self.assertEqual(loaded[1]["retentionDays"], 1)
            self.assertEqual(loaded[3]["compressionLevel"], 0)
            self.assertEqual(loaded[3]["retentionDays"], 1)
            self.assertEqual(pna.parse_upload_extra_artifacts(["a=b/c"]), [("a", "b/c")])
            with self.assertRaises(pna.PartitionArchiveError):
                pna.parse_upload_extra_artifacts(["missing_equals"])

            list_json = tmp_path / "list.json"
            list_json.write_text(json.dumps({
                "rust-suites": {
                    "pkg::a": {"package-name": "pkg", "binary-name": "a", "binary-id": "pkg::a", "status": "listed",
                               "testcases": {
                                   "t1": {"ignored": False, "filter-match": {"status": "matches"}},
                                   "t2": {"ignored": False, "filter-match": {"status": "matches"}},
                               }},
                }
            }), encoding="utf-8")
            weights_json = tmp_path / "weights.json"
            weights_json.write_text(json.dumps({
                "schema_version": 1, "default_weight_secs": 1.0, "shard_overhead_secs": {"1": 9999.0},
                "test_weights_secs": {"pkg::a::t1": 1.0}, "module_weights_secs": {}, "binary_weights_secs": {},
            }), encoding="utf-8")
            with_oh = pna.build_macos_weighted_slices(
                test_list_json=list_json, weights_file=weights_json, shard_count=2, runner_concurrency=3,
                base_config=ROOT / ".config" / "nextest.toml", archive_prefix="p", extra_shard_bins={},
                ignore_manifest_shard_overhead=False,
            )
            no_oh = pna.build_macos_weighted_slices(
                test_list_json=list_json, weights_file=weights_json, shard_count=2, runner_concurrency=3,
                base_config=ROOT / ".config" / "nextest.toml", archive_prefix="p", extra_shard_bins={},
                ignore_manifest_shard_overhead=True,
            )
            self.assertEqual(with_oh[0].binary_ids, ())
            self.assertEqual(no_oh[0].binary_ids, ("pkg::a",))
            self.assertEqual(no_oh[1].binary_ids, ("pkg::a",))


if __name__ == "__main__":
    unittest.main()
