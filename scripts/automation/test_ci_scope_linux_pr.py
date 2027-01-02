"""Unit, integration, CLI, and workflow contract tests for scoped Linux PR builds and shards."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from scripts import ci_scope_graph
from scripts.ci_scope_graph_cache import (
    compute_linux_shard_count,
    format_shard_matrix,
    load_linux_shard_package_weights,
)

try:
    from scripts.automation.ci_scope_test_support import CiScopeTestBase
    from scripts.automation.harness_helpers import git
except ModuleNotFoundError:
    from ci_scope_test_support import CiScopeTestBase
    from harness_helpers import git

ROOT = Path(__file__).resolve().parents[2]
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
WEIGHTS_PATH = ROOT / ".config" / "linux-shard-weights.json"


def _extract_job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)", workflow_text, flags=re.MULTILINE | re.DOTALL)
    assert match is not None, f"missing job {job_name}"
    return match.group(1)


class LinuxPrScopeGraphTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.graph = ci_scope_graph.load_workspace_graph(ROOT)

    def test_localized_crate_closures_and_e5_fail_closed(self) -> None:
        bench_plan = ci_scope_graph.compute_linux_test_plan(ROOT, ["crates/pqvcs-bench/src/lib.rs"], graph=self.graph)
        self.assertFalse(bench_plan.fail_closed)
        self.assertEqual(bench_plan.packages, ("pqvcs-bench",))
        self.assertEqual(bench_plan.shard_count, 1)
        self.assertEqual(bench_plan.shard_matrix, "[1]")

        cli_plan = ci_scope_graph.compute_linux_test_plan(ROOT, ["crates/pqvcs-cli/src/lib.rs"], graph=self.graph)
        self.assertFalse(cli_plan.fail_closed)
        self.assertEqual(cli_plan.packages, ("pqvcs-cli", "pqvcs-cli-assets"))
        self.assertIn("pqvcs-cli", cli_plan.packages)
        expected_cli_shards = compute_linux_shard_count(cli_plan.packages, weights_path=WEIGHTS_PATH)
        self.assertGreaterEqual(expected_cli_shards, 1)
        self.assertLessEqual(expected_cli_shards, 4)
        self.assertEqual(cli_plan.shard_count, expected_cli_shards)
        self.assertEqual(cli_plan.shard_matrix, format_shard_matrix(expected_cli_shards))

        for rel_path, expected_pkg in (
            ("crates/pqvcs-evidence-gate-adapter/src/lib.rs", "pqvcs-evidence-gate-adapter"),
            ("crates/pqvcs-hosted-service/src/lib.rs", "pqvcs-hosted-service"),
            ("crates/pqvcs-server-sim/src/lib.rs", "pqvcs-server-sim"),
        ):
            with self.subTest(path=rel_path):
                plan = ci_scope_graph.compute_linux_test_plan(ROOT, [rel_path], graph=self.graph)
                self.assertFalse(plan.fail_closed)
                self.assertIn(expected_pkg, plan.packages)
                self.assertGreaterEqual(plan.shard_count, 1)
                self.assertLessEqual(plan.shard_count, 4)

        e5_plan = ci_scope_graph.compute_linux_test_plan(ROOT, ["crates/pqvcs-server-admission/src/lib.rs"], graph=self.graph)
        self.assertFalse(e5_plan.fail_closed)
        self.assertIn("pqvcs-server-admission", e5_plan.packages)
        expected_e5_shards = compute_linux_shard_count(e5_plan.packages, weights_path=WEIGHTS_PATH)
        self.assertLess(expected_e5_shards, 4)
        self.assertEqual(e5_plan.shard_count, expected_e5_shards)
        self.assertEqual(e5_plan.shard_matrix, format_shard_matrix(expected_e5_shards))

    def test_runtime_fixture_seeds_consumer_reverse_closure(self) -> None:
        plan = ci_scope_graph.compute_linux_test_plan(ROOT, ["docs/m9/schemas/sample.json"], graph=self.graph)
        self.assertFalse(plan.fail_closed)
        self.assertEqual(plan.packages, ("pqvcs-cli", "pqvcs-cli-assets"))

    def test_fail_closed_paths_return_workspace_four_shards(self) -> None:
        cases = (
            ("empty", []),
            ("cargo_toml", ["Cargo.toml"]),
            ("cargo_lock", ["Cargo.lock"]),
            ("check_sh", ["scripts/check.sh"]),
            ("nextest_toml", [".config/nextest.toml"]),
            ("unclassified", ["unclassified/top_level.txt"]),
            ("unknown_crate", ["crates/no-such-crate/src/lib.rs"]),
            ("non_rust_only", ["README.md"]),
        )
        for label, paths in cases:
            with self.subTest(case=label):
                plan = ci_scope_graph.compute_linux_test_plan(ROOT, paths, graph=self.graph)
                self.assertTrue(plan.fail_closed)
                self.assertEqual(plan.packages, ())
                self.assertEqual(plan.shard_count, 4)
                self.assertEqual(plan.shard_matrix, "[1,2,3,4]")

    def test_shard_count_scales_by_package_count_and_weight(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            weights_file = Path(td) / "weights.json"
            weights_file.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "test_weights_secs": {
                            "crate-a::unit::t1": 4.5,
                            "crate-a::unit::t2": 4.8,
                            "crate-b::unit::t1": 12.0,
                            "crate-b::unit::t2": 8.0,
                            "crate-c::integration::t1": 35.0,
                            "crate-c::integration::t2": 20.0,
                            "crate-d::integration::t1": 65.0,
                            "crate-a::unit::ignored_bool": True,
                            "crate-a::unit::ignored_zero": 0.0,
                            "crate-a::unit::ignored_neg": -10.0,
                            "crate-a::unit::ignored_str": "99.0",
                        },
                        "module_weights_secs": {
                            # Present in test_weights_secs: must NOT double-count into crate-a.
                            "crate-a::unit": 50.0,
                            # Absent from test_weights_secs: falls back to summing module_weights_secs.
                            "crate-fallback::mod_a": 10.0,
                            "crate-fallback::mod_b": 8.0,
                            "crate-fallback::ignored_bool": True,
                            "crate-fallback::ignored_neg": -5.0,
                        },
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_linux_shard_package_weights(weights_file)
            self.assertAlmostEqual(loaded["crate-a"], 9.3)
            self.assertAlmostEqual(loaded["crate-b"], 20.0)
            self.assertAlmostEqual(loaded["crate-c"], 55.0)
            self.assertAlmostEqual(loaded["crate-d"], 65.0)
            self.assertAlmostEqual(loaded["crate-fallback"], 18.0)

            self.assertEqual(compute_linux_shard_count(("crate-a",), weights_path=weights_file), 1)
            self.assertEqual(compute_linux_shard_count(("crate-a", "crate-b"), weights_path=weights_file), 2)
            self.assertEqual(compute_linux_shard_count(("crate-a", "crate-b", "crate-c"), weights_path=weights_file), 3)
            self.assertEqual(
                compute_linux_shard_count(("crate-a", "crate-b", "crate-c", "crate-d"), weights_path=weights_file), 4
            )
            # Per-package fallback to module_weights_secs when absent from test_weights_secs.
            self.assertEqual(compute_linux_shard_count(("crate-fallback",), weights_path=weights_file), 2)
            # Package-count scaling also expands even when weights are absent.
            self.assertEqual(compute_linux_shard_count([f"pkg-{i}" for i in range(9)], weights_path=weights_file), 2)
            self.assertEqual(compute_linux_shard_count([f"pkg-{i}" for i in range(21)], weights_path=weights_file), 3)
            self.assertEqual(compute_linux_shard_count([f"pkg-{i}" for i in range(41)], weights_path=weights_file), 4)
            # Empty package list fails closed to 4 shards.
            self.assertEqual(compute_linux_shard_count((), weights_path=weights_file), 4)

            # Missing, empty, and malformed weight files return {} and fall back to package-count scaling.
            missing_file = Path(td) / "missing.json"
            empty_file = Path(td) / "empty.json"
            empty_file.write_text("{}", encoding="utf-8")
            malformed_file = Path(td) / "malformed.json"
            malformed_file.write_text("{not-json", encoding="utf-8")
            for bad_path in (None, missing_file, empty_file, malformed_file):
                self.assertEqual(load_linux_shard_package_weights(bad_path), {})
                self.assertEqual(compute_linux_shard_count(("crate-a",), weights_path=bad_path), 1)
                self.assertEqual(compute_linux_shard_count([f"pkg-{i}" for i in range(9)], weights_path=bad_path), 2)

    def test_real_manifest_shard_tiers_scale_heavy_closures(self) -> None:
        self.assertEqual(compute_linux_shard_count(("pqvcs-bench",), weights_path=WEIGHTS_PATH), 1)
        self.assertEqual(compute_linux_shard_count(("pqvcs-cli",), weights_path=WEIGHTS_PATH), 3)
        self.assertEqual(compute_linux_shard_count(("pqvcs-cli", "pqvcs-cli-git"), weights_path=WEIGHTS_PATH), 4)

        hosted_plan = ci_scope_graph.compute_linux_test_plan(
            ROOT, ["crates/pqvcs-hosted-service/src/lib.rs"], graph=self.graph
        )
        self.assertEqual(hosted_plan.shard_count, 2)

        server_sim_plan = ci_scope_graph.compute_linux_test_plan(
            ROOT, ["crates/pqvcs-server-sim/src/lib.rs"], graph=self.graph
        )
        self.assertEqual(server_sim_plan.shard_count, 2)

        cli_plan = ci_scope_graph.compute_linux_test_plan(
            ROOT, ["crates/pqvcs-cli/src/lib.rs"], graph=self.graph
        )
        self.assertEqual(cli_plan.shard_count, 3)

        cli_wc_plan = ci_scope_graph.compute_linux_test_plan(
            ROOT, ["crates/pqvcs-cli-wc/src/lib.rs"], graph=self.graph
        )
        self.assertEqual(cli_wc_plan.shard_count, 4)

        kernel_plan = ci_scope_graph.compute_linux_test_plan(
            ROOT, ["crates/pqvcs-kernel/src/lib.rs"], graph=self.graph
        )
        self.assertEqual(kernel_plan.shard_count, 4)

    def test_cli_subprocess_emits_linux_test_plan_fields(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
            input="crates/pqvcs-bench/src/lib.rs\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parsed = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
        self.assertEqual(parsed["linux_test_packages"], "pqvcs-bench")
        self.assertEqual(parsed["linux_shard_matrix"], "[1]")
        self.assertEqual(parsed["linux_shard_count"], "1")


class CiScopeLinuxPrIntegrationTest(CiScopeTestBase):
    def test_ci_scope_scopes_localized_pr_and_forces_workspace_on_protected_flows(self) -> None:
        repo, base = self.init_workspace_repo()
        git(repo, "checkout", "-B", "pr-bench", base)
        bench_file = repo / "crates" / "pqvcs-bench" / "src" / "lib.rs"
        bench_file.parent.mkdir(parents=True, exist_ok=True)
        bench_file.write_text("// bench edit\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-bench/src/lib.rs")
        git(repo, "commit", "-m", "edit pqvcs-bench")
        head_bench = git(repo, "rev-parse", "HEAD")

        pr_out = self.run_gha_mode(
            repo, {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_bench}, mode="check", include_metadata=True
        )
        self.assertEqual(pr_out["linux_test_packages"], "pqvcs-bench")
        self.assertEqual(pr_out["linux_shard_matrix"], "[1]")
        self.assertEqual(pr_out["linux_shard_count"], "1")

        protected_envs = (
            ("main_push", {"EVENT_NAME": "push", "REF_NAME": "main", "BASE_SHA": base, "HEAD_SHA": head_bench}),
            ("merge_group", {"EVENT_NAME": "merge_group", "BASE_SHA": base, "HEAD_SHA": head_bench}),
            ("workflow_dispatch", {"EVENT_NAME": "workflow_dispatch", "BASE_SHA": base, "HEAD_SHA": head_bench}),
            (
                "mergify_queue",
                {
                    "EVENT_NAME": "pull_request",
                    "HEAD_REF": "mergify/merge-queue/main/pr-42",
                    "HEAD_REPO": "Ordinality-Labs/ordinality",
                    "GH_REPO": "Ordinality-Labs/ordinality",
                    "BASE_SHA": base,
                    "HEAD_SHA": head_bench,
                },
            ),
            ("full_ci", {"EVENT_NAME": "pull_request", "FULL_CI": "true", "BASE_SHA": base, "HEAD_SHA": head_bench}),
        )
        for label, env_vars in protected_envs:
            with self.subTest(protected=label):
                out = self.run_gha_mode(repo, env_vars, mode="check", include_metadata=True)
                self.assertEqual(out["linux_test_packages"], "workspace")
                self.assertEqual(out["linux_shard_matrix"], "[1,2,3,4]")
                self.assertEqual(out["linux_shard_count"], "4")

        # Fork PRs spoofing mergify/merge-queue/* must stay scoped and never expand to workspace.
        for label, env_vars in (
            (
                "fork_mergify_spoof",
                {
                    "EVENT_NAME": "pull_request",
                    "HEAD_REF": "mergify/merge-queue/probe",
                    "HEAD_REPO": "external-fork/ordinality",
                    "GH_REPO": "Ordinality-Labs/ordinality",
                    "BASE_SHA": base,
                    "HEAD_SHA": head_bench,
                },
            ),
            (
                "missing_head_repo_mergify_spoof",
                {
                    "EVENT_NAME": "pull_request",
                    "HEAD_REF": "mergify/merge-queue/probe",
                    "GH_REPO": "Ordinality-Labs/ordinality",
                    "BASE_SHA": base,
                    "HEAD_SHA": head_bench,
                },
            ),
        ):
            with self.subTest(untrusted=label):
                out = self.run_gha_mode(repo, env_vars, mode="check", include_metadata=True)
                self.assertEqual(out["linux_test_packages"], "pqvcs-bench")
                self.assertEqual(out["linux_shard_matrix"], "[1]")
                self.assertEqual(out["linux_shard_count"], "1")

        # Mixed visual-tool + unrelated crate PR stays scoped while linux_build selectively builds ord.
        git(repo, "checkout", "-B", "pr-bench-tui", head_bench)
        tui_file = repo / "sidecars" / "ord-tui" / "src" / "main.rs"
        tui_file.parent.mkdir(parents=True, exist_ok=True)
        tui_file.write_text("// tui edit\n", encoding="utf-8")
        git(repo, "add", "sidecars/ord-tui/src/main.rs")
        git(repo, "commit", "-m", "edit ord-tui alongside bench")
        head_mixed = git(repo, "rev-parse", "HEAD")
        mixed_out = self.run_gha_mode(
            repo, {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_mixed}, mode="check", include_metadata=True
        )
        self.assertEqual(mixed_out["ord_tui"], "true")
        self.assertEqual(mixed_out["linux_test_packages"], "pqvcs-bench")
        self.assertEqual(mixed_out["linux_shard_matrix"], "[1]")
        self.assertEqual(mixed_out["linux_shard_count"], "1")

        # E5-triggering crate stays scoped in linux_test_packages while still activating e5=true.
        git(repo, "checkout", "-B", "pr-e5-crate", base)
        e5_target = repo / "crates" / "pqvcs-server-admission" / "src" / "lib.rs"
        e5_target.parent.mkdir(parents=True, exist_ok=True)
        e5_target.write_text("// admission\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-admission/src/lib.rs")
        git(repo, "commit", "-m", "edit pqvcs-server-admission")
        head_e5 = git(repo, "rev-parse", "HEAD")
        e5_out = self.run_gha_mode(
            repo, {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_e5}, mode="check", include_metadata=True
        )
        self.assertEqual(e5_out["e5"], "true")
        self.assertNotEqual(e5_out["linux_test_packages"], "workspace")
        self.assertIn("pqvcs-server-admission", e5_out["linux_test_packages"].split(","))
        self.assertLess(int(e5_out["linux_shard_count"]), 4)

        # Fail-closed file edits (cache_pruning, scripts/check.sh).
        fail_closed_edits = (
            ("cache_pruning", "scripts/prune-target-cache.py", "# prune\n"),
            ("check_sh", "scripts/check.sh", "# check\n"),
        )
        for label, rel_path, content in fail_closed_edits:
            with self.subTest(edit=label):
                git(repo, "checkout", "-B", f"pr-{label}", base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", f"edit {rel_path}")
                head_sha = git(repo, "rev-parse", "HEAD")
                out = self.run_gha_mode(
                    repo, {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_sha}, mode="check", include_metadata=True
                )
                self.assertEqual(out["linux_test_packages"], "workspace")
                self.assertEqual(out["linux_shard_matrix"], "[1,2,3,4]")
                self.assertEqual(out["linux_shard_count"], "4")

    def test_ci_scope_keeps_scoped_linux_pr_when_pqvcs_cli_is_in_closure(self) -> None:
        repo, base = self.init_workspace_repo()
        graph = ci_scope_graph.load_workspace_graph(ROOT)
        downstream_flags = (
            "verify_proof_action",
            "verify_provenance_action",
            "ord_tui",
            "ord_mcp",
            "vscode_extension",
        )
        cases = (
            ("pqvcs-cli", "crates/pqvcs-cli/src/lib.rs", 2),
            ("pqvcs-cli-core", "crates/pqvcs-cli-core/src/lib.rs", 15),
            ("pqvcs-platform-signers", "crates/pqvcs-platform-signers/src/lib.rs", 18),
            ("pqvcs-kernel", "crates/pqvcs-kernel/src/lib.rs", 30),
        )
        last_head = base
        for label, rel_path, expected_pkg_count in cases:
            with self.subTest(crate=label):
                git(repo, "checkout", "-B", f"pr-{label}", base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"// edit {label}\n", encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", f"edit {label}")
                head_sha = git(repo, "rev-parse", "HEAD")
                last_head = head_sha

                expected_plan = ci_scope_graph.compute_linux_test_plan(repo, [rel_path], graph=graph)
                self.assertFalse(expected_plan.fail_closed)
                self.assertEqual(len(expected_plan.packages), expected_pkg_count)
                self.assertIn("pqvcs-cli", expected_plan.packages)
                self.assertLess(expected_plan.shard_count, 4)

                pr_out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": head_sha},
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(pr_out["linux_test_packages"], ",".join(expected_plan.packages))
                self.assertNotEqual(pr_out["linux_test_packages"], "workspace")
                self.assertIn("pqvcs-cli", pr_out["linux_test_packages"].split(","))
                self.assertEqual(len(pr_out["linux_test_packages"].split(",")), expected_pkg_count)
                self.assertEqual(pr_out["linux_shard_count"], str(expected_plan.shard_count))
                self.assertEqual(pr_out["linux_shard_matrix"], expected_plan.shard_matrix)
                for flag in downstream_flags:
                    self.assertEqual(pr_out[flag], "true", f"{label}: expected {flag}=true")

        for label, env_vars in (
            ("main_push", {"EVENT_NAME": "push", "REF_NAME": "main", "BASE_SHA": base, "HEAD_SHA": last_head}),
            (
                "mergify_queue",
                {
                    "EVENT_NAME": "pull_request",
                    "HEAD_REF": "mergify/merge-queue/main/pr-99",
                    "HEAD_REPO": "Ordinality-Labs/ordinality",
                    "GH_REPO": "Ordinality-Labs/ordinality",
                    "BASE_SHA": base,
                    "HEAD_SHA": last_head,
                },
            ),
            ("full_ci", {"EVENT_NAME": "pull_request", "FULL_CI": "true", "BASE_SHA": base, "HEAD_SHA": last_head}),
        ):
            with self.subTest(protected=label):
                out = self.run_gha_mode(repo, env_vars, mode="check", include_metadata=True)
                self.assertEqual(out["linux_test_packages"], "workspace")
                self.assertEqual(out["linux_shard_matrix"], "[1,2,3,4]")
                self.assertEqual(out["linux_shard_count"], "4")


@unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
class CheckShLinuxPrCliTest(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.repo = self.tmp / "repo"
        self.bin_dir = self.tmp / "bin"
        self.target_dir = self.tmp / "target"
        self.log_file = self.tmp / "invocations.log"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / ".config").mkdir(parents=True)
        self.bin_dir.mkdir(parents=True)
        (self.target_dir / "debug").mkdir(parents=True)
        shutil.copy2(CHECK_SH, self.repo / "scripts" / "check.sh")
        shutil.copy2(CHECK_SH.parent / "cargo-tee-active-units.sh", self.repo / "scripts" / "cargo-tee-active-units.sh")
        shutil.copytree(CHECK_SH.parent / "check_sh", self.repo / "scripts" / "check_sh")
        shutil.copy2(WEIGHTS_PATH, self.repo / ".config" / "linux-shard-weights.json")
        (self.repo / "scripts" / "cargo-env.sh").write_text("restore_sparse_registry_config() { :; }\n", encoding="utf-8")
        (self.repo / ".config" / "nextest-archive-bins.txt").write_text("ord\n", encoding="utf-8")

        # Stub cargo, cargo-nextest, and pqvcs-feature-qualification-adapter.
        cargo_stub = textwrap.dedent(
            """\
            #!/bin/sh
            set -eu
            printf 'cargo|%s\\n' "$*" >> "$ORD_STUB_LOG"
            case "$*" in
              *"nextest archive"*)
                prev=""
                for a in "$@"; do
                  if [ "$prev" = "--archive-file" ]; then
                    mkdir -p "$(dirname "$a")"
                    tar -cf "$a" -T /dev/null
                    break
                  fi
                  prev="$a"
                done
                ;;
              *"nextest list"*)
                printf '{"rust-suites":{}}\\n'
                ;;
            esac
            exit 0
            """
        )
        for name in ("cargo", "cargo-nextest"):
            stub_path = self.bin_dir / name
            stub_path.write_text(cargo_stub, encoding="utf-8")
            stub_path.chmod(0o755)

        adapter_stub = textwrap.dedent(
            """\
            #!/bin/sh
            set -eu
            printf 'adapter|%s\\n' "$*" >> "$ORD_STUB_LOG"
            exit 0
            """
        )
        adapter_path = self.target_dir / "debug" / "pqvcs-feature-qualification-adapter"
        adapter_path.write_text(adapter_stub, encoding="utf-8")
        adapter_path.chmod(0o755)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run_check(self, args: list[str], extra_env: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        if self.log_file.exists():
            self.log_file.unlink()
        env = os.environ.copy()
        env["PATH"] = f"{self.bin_dir}:{env.get('PATH', '')}"
        env["CARGO_TARGET_DIR"] = str(self.target_dir)
        env["ORD_STUB_LOG"] = str(self.log_file)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.run(
            ["bash", str(self.repo / "scripts" / "check.sh"), *args],
            cwd=self.repo,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        lines = self.log_file.read_text(encoding="utf-8").splitlines() if self.log_file.exists() else []
        return proc, lines

    def test_ci_build_scoped_packages_uses_dash_p_and_excludes_adapters(self) -> None:
        archive = self.tmp / "out" / "tests.tar.zst"
        test_list = self.tmp / "out" / "list.json"
        proc, lines = self._run_check(
            [
                "--ci-build",
                "--archive-file",
                str(archive),
                "--test-list-json",
                str(test_list),
                "--scope-e5",
                "false",
                "--packages",
                "pqvcs-bench,pqvcs-e5-test-adapter,pqvcs-feature-qualification-adapter",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        archive_calls = [line for line in lines if "nextest archive" in line]
        list_calls = [line for line in lines if "nextest list" in line]
        self.assertEqual(len(archive_calls), 1, lines)
        self.assertEqual(len(list_calls), 1, lines)
        for call in archive_calls + list_calls:
            self.assertIn("-p pqvcs-bench", call)
            self.assertNotIn("--workspace", call)
            self.assertNotIn("--exclude", call)
            self.assertNotIn("pqvcs-e5-test-adapter", call)
            self.assertNotIn("pqvcs-feature-qualification-adapter", call)
        self.assertFalse(any("-p pqvcs-cli --bin ord" in line for line in lines), lines)

    def test_ci_build_builds_ord_when_pqvcs_cli_in_scope_and_missing(self) -> None:
        archive = self.tmp / "out" / "cli.tar.zst"
        ord_path = self.target_dir / "debug" / "ord"
        if ord_path.exists():
            ord_path.unlink()

        proc, lines = self._run_check(
            [
                "--ci-build",
                "--archive-file",
                str(archive),
                "--scope-e5",
                "false",
                "--packages",
                "pqvcs-cli,pqvcs-cli-assets,pqvcs-cli-test-support",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(any("build --locked -p pqvcs-cli --bin ord" in line for line in lines), lines)

        active_units = self.tmp / "out" / "active-units.jsonl"
        proc_units, lines_units = self._run_check(
            [
                "--ci-build",
                "--archive-file",
                str(archive),
                "--scope-e5",
                "false",
                "--packages",
                "pqvcs-cli,pqvcs-cli-assets,pqvcs-cli-test-support",
            ],
            extra_env={"CARGO_ACTIVE_UNITS_FILE": str(active_units)},
        )
        self.assertEqual(proc_units.returncode, 0, proc_units.stdout + proc_units.stderr)
        self.assertTrue(
            any("build --locked --message-format=json-render-diagnostics -p pqvcs-cli --bin ord" in line for line in lines_units),
            lines_units,
        )
        self.assertTrue(active_units.exists())

        ord_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        ord_path.chmod(0o755)
        proc_present, lines_present = self._run_check(
            [
                "--ci-build",
                "--archive-file",
                str(archive),
                "--scope-e5",
                "false",
                "--packages",
                "pqvcs-cli,pqvcs-cli-assets,pqvcs-cli-test-support",
            ]
        )
        self.assertEqual(proc_present.returncode, 0, proc_present.stdout + proc_present.stderr)
        self.assertFalse(any("-p pqvcs-cli --bin ord" in line for line in lines_present), lines_present)

    def test_ci_build_adds_allowlisted_binary_provider_packages_to_archive_only(self) -> None:
        # Install the real allowlist helper and minimal synthetic crates so helpers.sh resolves
        # pqvcs-test-git-shim as the provider for binaries referenced by pqvcs-cli.
        shutil.copy2(ROOT / "scripts" / "check-archive-bin-allowlist.py", self.repo / "scripts" / "check-archive-bin-allowlist.py")
        shutil.copy2(ROOT / "scripts" / "check_archive_bin_allowlist.py", self.repo / "scripts" / "check_archive_bin_allowlist.py")
        (self.repo / ".config" / "nextest-archive-bins.txt").write_text("ord\nfake_git\n", encoding="utf-8")

        cli_dir = self.repo / "crates" / "pqvcs-cli"
        (cli_dir / "src").mkdir(parents=True)
        (cli_dir / "tests").mkdir(parents=True)
        (cli_dir / "Cargo.toml").write_text(
            '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\n\n[[bin]]\nname = "ord"\npath = "src/main.rs"\n',
            encoding="utf-8",
        )
        (cli_dir / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (cli_dir / "tests" / "it.rs").write_text(
            'const _ORD: &str = env!("CARGO_BIN_EXE_ord");\nconst _SHIM: &str = test_git_shim("fake_git");\n',
            encoding="utf-8",
        )

        shim_dir = self.repo / "crates" / "pqvcs-test-git-shim"
        (shim_dir / "src").mkdir(parents=True)
        (shim_dir / "tests").mkdir(parents=True)
        (shim_dir / "Cargo.toml").write_text(
            '[package]\nname = "pqvcs-test-git-shim"\nversion = "0.1.0"\n\n[[bin]]\nname = "fake_git"\npath = "src/main.rs"\n',
            encoding="utf-8",
        )
        (shim_dir / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (shim_dir / "tests" / "bins.rs").write_text("#[test] fn smoke() {}\n", encoding="utf-8")

        archive = self.tmp / "out" / "cli-with-providers.tar.zst"
        test_list = self.tmp / "out" / "cli-with-providers-list.json"
        proc, lines = self._run_check(
            [
                "--ci-build",
                "--archive-file",
                str(archive),
                "--test-list-json",
                str(test_list),
                "--scope-e5",
                "false",
                "--packages",
                "pqvcs-cli",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        archive_calls = [line for line in lines if "nextest archive" in line]
        list_calls = [line for line in lines if "nextest list" in line]
        self.assertEqual(len(archive_calls), 1, lines)
        self.assertEqual(len(list_calls), 1, lines)
        self.assertIn("-p pqvcs-cli -p pqvcs-test-git-shim", archive_calls[0])
        self.assertIn("-p pqvcs-cli", list_calls[0])
        self.assertNotIn("pqvcs-test-git-shim", list_calls[0])

    def test_ci_build_workspace_packages_keeps_workspace_and_excludes(self) -> None:
        archive = self.tmp / "out" / "ws.tar.zst"
        test_list = self.tmp / "out" / "ws-list.json"
        proc, lines = self._run_check(
            ["--ci-build", "--archive-file", str(archive), "--test-list-json", str(test_list), "--packages", "workspace"]
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        archive_calls = [line for line in lines if "nextest archive" in line]
        self.assertEqual(len(archive_calls), 1, lines)
        self.assertIn("--workspace --exclude pqvcs-e5-test-adapter --exclude pqvcs-feature-qualification-adapter", archive_calls[0])

    def test_ci_shard_skips_production_refusals_when_scoped_and_runs_on_workspace(self) -> None:
        evidence_dir = self.tmp / "ev"
        proc_scoped, lines_scoped = self._run_check(
            ["--ci-shard", "1", "--ci-shard-count", "2", "--packages", "pqvcs-bench", "--evidence-dir", str(evidence_dir)]
        )
        self.assertEqual(proc_scoped.returncode, 0, proc_scoped.stdout + proc_scoped.stderr)
        self.assertTrue(any("--lane DefaultWorkspace" in line and "--partition weighted:1/2" in line for line in lines_scoped), lines_scoped)
        self.assertFalse(any("--lane ProductionRefusals" in line for line in lines_scoped), lines_scoped)
        self.assertIn("ProductionRefusals) (skipped; outside scoped package closure)", proc_scoped.stdout)

        proc_ws, lines_ws = self._run_check(
            ["--ci-shard", "1", "--ci-shard-count", "4", "--packages", "workspace", "--evidence-dir", str(evidence_dir)]
        )
        self.assertEqual(proc_ws.returncode, 0, proc_ws.stdout + proc_ws.stderr)
        self.assertTrue(any("--lane DefaultWorkspace" in line and "--partition weighted:1/4" in line for line in lines_ws), lines_ws)
        self.assertTrue(any("--lane ProductionRefusals" in line for line in lines_ws), lines_ws)

    def test_ci_build_scope_e5_adds_e5_packages_and_ord_while_keeping_test_list_scoped(self) -> None:
        bins_meta = self.tmp / "out" / "bins-meta.json"
        cargo_meta = self.tmp / "out" / "cargo-meta.json"
        test_list = self.tmp / "out" / "e5-list.json"
        ord_path = self.target_dir / "debug" / "ord"
        if ord_path.exists():
            ord_path.unlink()

        proc, lines = self._run_check(
            [
                "--ci-build",
                "--binaries-metadata-json",
                str(bins_meta),
                "--cargo-metadata-json",
                str(cargo_meta),
                "--test-list-json",
                str(test_list),
                "--scope-e5",
                "true",
                "--packages",
                "pqvcs-server-admission",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        bins_calls = [line for line in lines if "--list-type binaries-only" in line]
        list_calls = [line for line in lines if "nextest list" in line and "--list-type binaries-only" not in line]
        self.assertEqual(len(bins_calls), 1, lines)
        self.assertEqual(len(list_calls), 1, lines)
        self.assertEqual(bins_calls[0].count("-p pqvcs-server-admission"), 1, bins_calls[0])
        self.assertIn("-p pqvcs-server-qualification", bins_calls[0])
        self.assertIn("-p pqvcs-server-governance", bins_calls[0])
        self.assertIn("-p pqvcs-server-admission", list_calls[0])
        self.assertNotIn("pqvcs-server-qualification", list_calls[0])
        self.assertTrue(any("build --locked -p pqvcs-cli --bin ord" in line for line in lines), lines)
        self.assertTrue(any("pqvcs-e5-test-adapter" in line for line in lines), lines)

    def test_ci_build_ord_flag_selectively_builds_ord_and_rejects_non_ci_build(self) -> None:
        archive = self.tmp / "out" / "ord-opt.tar.zst"
        ord_path = self.target_dir / "debug" / "ord"
        if ord_path.exists():
            ord_path.unlink()

        proc_true, lines_true = self._run_check(
            [
                "--ci-build",
                "--archive-file",
                str(archive),
                "--scope-e5",
                "false",
                "--build-ord",
                "true",
                "--packages",
                "pqvcs-bench",
            ]
        )
        self.assertEqual(proc_true.returncode, 0, proc_true.stdout + proc_true.stderr)
        self.assertTrue(any("build --locked -p pqvcs-cli --bin ord" in line for line in lines_true), lines_true)

        proc_false, lines_false = self._run_check(
            [
                "--ci-build",
                "--archive-file",
                str(archive),
                "--scope-e5",
                "false",
                "--build-ord",
                "false",
                "--packages",
                "pqvcs-bench",
            ]
        )
        self.assertEqual(proc_false.returncode, 0, proc_false.stdout + proc_false.stderr)
        self.assertFalse(any("-p pqvcs-cli --bin ord" in line for line in lines_false), lines_false)

        proc_bad, _ = self._run_check(["--build-ord", "true", "--compile-only"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertIn("--build-ord requires --ci-build.", proc_bad.stderr)

    def test_packages_rejected_without_ci_build_or_ci_shard(self) -> None:
        proc, _ = self._run_check(["--packages", "pqvcs-bench", "--compile-only"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--packages requires --ci-build or --ci-shard", proc.stderr)


class CheckWorkflowLinuxPrContractTest(unittest.TestCase):
    def test_check_workflow_wires_scoped_linux_build_shards_cli_smoke_and_aggregator(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_body = _extract_job_body(workflow_text, "scope")
        for output_name in ("linux_test_packages", "linux_shard_matrix", "linux_shard_count"):
            self.assertIn(f"{output_name}: ${{{{ steps.scope.outputs.{output_name} }}}}", scope_body)

        linux_build = _extract_job_body(workflow_text, "linux_build")
        self.assertIn("LINUX_TEST_PACKAGES:", linux_build)
        self.assertIn("BUILD_ORD:", linux_build)
        self.assertNotIn("needs.scope.outputs.e5 != 'true'", linux_build)
        self.assertNotIn("needs.scope.outputs.binary_replay != 'true'", linux_build)
        self.assertEqual(
            linux_build.count(
                "!(startsWith(github.event.pull_request.head.ref, 'mergify/merge-queue/') && github.event.pull_request.head.repo.full_name == github.repository)"
            ),
            2,
            "linux_build LINUX_TEST_PACKAGES must gate mergify/merge-queue/* on same-repository origin in both archive and partition steps",
        )
        self.assertIn('--build-ord "${BUILD_ORD}"', linux_build)
        self.assertIn('--packages "${LINUX_TEST_PACKAGES}"', linux_build)
        self.assertIn('--binaries-metadata-json "${RUNNER_TEMP}/linux-binaries-metadata.json"', linux_build)
        self.assertIn(
            '"enabled": ${{ needs.scope.outputs.linux_test_packages == \'workspace\' || contains(format(\',{0},\', needs.scope.outputs.linux_test_packages), \',pqvcs-cli,\') || needs.scope.outputs.e5 == \'true\' || needs.scope.outputs.binary_replay == \'true\' || needs.scope.outputs.verify_proof_action == \'true\' || needs.scope.outputs.verify_provenance_action == \'true\' || needs.scope.outputs.ord_tui == \'true\' || needs.scope.outputs.ord_mcp == \'true\' || needs.scope.outputs.vscode_extension == \'true\' || needs.scope.outputs.neovim_plugin == \'true\' }}',
            linux_build,
        )
        self.assertIn("- name: Save target cache", linux_build)
        self.assertIn("github.event_name == 'push' && github.ref == 'refs/heads/main'", linux_build.split("- name: Save target cache", 1)[1].splitlines()[1])

        linux_shard = _extract_job_body(workflow_text, "linux_shard")
        self.assertIn("shard: ${{ fromJSON(needs.scope.outputs.linux_shard_matrix || '[1,2,3,4]') }}", linux_shard)
        self.assertIn("LINUX_SHARD_COUNT: ${{ needs.scope.outputs.linux_shard_count || '4' }}", linux_shard)
        self.assertIn("LINUX_TEST_PACKAGES: ${{ needs.scope.outputs.linux_test_packages || 'workspace' }}", linux_shard)
        self.assertIn('--ci-shard-count "${LINUX_SHARD_COUNT}"', linux_shard)
        self.assertIn('--packages "${LINUX_TEST_PACKAGES}"', linux_shard)

        linux_agg = _extract_job_body(workflow_text, "linux")
        self.assertIn("SCOPE_LINUX_TEST_PACKAGES: ${{ needs.scope.outputs.linux_test_packages }}", linux_agg)
        self.assertIn(
            'if [[ "$SCOPE_LINUX_TEST_PACKAGES" == "workspace" && "$SCOPE_LINUX_FAULT" == "true" && "$SCOPE_LINUX_NO_DEFAULT" == "true" ]]; then',
            linux_agg,
        )


if __name__ == "__main__":
    unittest.main()
