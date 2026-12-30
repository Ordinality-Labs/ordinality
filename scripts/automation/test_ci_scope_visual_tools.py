#!/usr/bin/env python3
"""Regression tests for ord_tui and vscode_extension CI scope & check.yml wiring."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import ci_scope_graph

ROOT = Path(__file__).resolve().parents[2]
CI_SCOPE = ROOT / "scripts" / "ci-scope.sh"
CI_SCOPE_GRAPH = ROOT / "scripts" / "ci-scope-graph.py"
CHECK_YML = ROOT / ".github" / "workflows" / "check.yml"


def classify_paths(paths: list[str]) -> dict[str, str]:
    proc = subprocess.run(
        ["bash", str(CI_SCOPE), "--classify-stdin"],
        input="\n".join(paths) + "\n",
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def classify_graph_cli(paths: list[str]) -> dict[str, str]:
    proc = subprocess.run(
        [sys.executable, str(CI_SCOPE_GRAPH), "--repo-root", str(ROOT)],
        input="\n".join(paths) + ("\n" if paths else ""),
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_workspace_fixture(tmp_dir: Path) -> tuple[Path, str]:
    repo = tmp_dir / "repo"
    repo.mkdir()
    _git(repo, "init")
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    with (repo / ".git" / "config").open("a", encoding="utf-8") as cfg:
        cfg.write(
            "\n[user]\n\tname = Scope Test\n\temail = scope-test@example.invalid\n"
            "[commit]\n\tgpgsign = false\n[gc]\n\tauto = 0\n"
        )
    shutil.copy2(ROOT / "Cargo.toml", repo / "Cargo.toml")
    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        dest = repo / manifest.parent.relative_to(ROOT)
        dest.mkdir(parents=True, exist_ok=True)
        shutil.copy2(manifest, dest / "Cargo.toml")
        if (manifest.parent / "src" / "lib.rs").is_file():
            (dest / "src").mkdir(exist_ok=True)
            (dest / "src" / "lib.rs").write_text("", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _commit_paths(repo: Path, base_sha: str, paths: list[str], msg: str) -> str:
    _git(repo, "checkout", "-q", base_sha)
    for rel in paths:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"// {msg}\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _run_gha_pr_scope(repo: Path, base_sha: str, head_sha: str) -> dict[str, str]:
    with tempfile.NamedTemporaryFile(mode="w+", encoding="utf-8", delete=False) as out_file:
        out_path = Path(out_file.name)
    try:
        env = os.environ.copy()
        env.update(
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha,
                "GITHUB_OUTPUT": str(out_path),
            }
        )
        subprocess.run(
            ["bash", str(CI_SCOPE), "--mode", "check"],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        out: dict[str, str] = {}
        for line in out_path.read_text(encoding="utf-8").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
        return out
    finally:
        out_path.unlink(missing_ok=True)


def extract_job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing job {job_name} in check.yml"
    return match.group(1)


class VisualToolsCiScopeTests(unittest.TestCase):
    def test_sidecars_ord_tui_triggers_ord_tui_scope_only(self) -> None:
        flags = classify_paths(["sidecars/ord-tui/src/main.rs"])
        self.assertEqual(flags["ord_tui"], "true")
        self.assertEqual(flags["ord_mcp"], "false")
        self.assertEqual(flags["vscode_extension"], "false")
        self.assertEqual(flags["linux_rust"], "false")

    def test_sidecars_ord_mcp_triggers_ord_mcp_scope_only(self) -> None:
        flags = classify_paths(["sidecars/ord-mcp/src/main.rs"])
        self.assertEqual(flags["ord_mcp"], "true")
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["vscode_extension"], "false")
        self.assertEqual(flags["linux_rust"], "false")

    def test_editors_vscode_triggers_vscode_extension_scope_only(self) -> None:
        flags = classify_paths(["editors/vscode/src/extension.ts"])
        self.assertEqual(flags["vscode_extension"], "true")
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["linux_rust"], "false")

    def test_pqvcs_cli_source_and_manifest_trigger_both_visual_tools(self) -> None:
        for path in (
            "crates/pqvcs-cli/src/main.rs",
            "crates/pqvcs-cli/src/commands/status.rs",
            "crates/pqvcs-cli/Cargo.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".github/workflows/check.yml",
        ):
            with self.subTest(path=path):
                flags = classify_paths([path])
                self.assertEqual(flags["ord_tui"], "true")
                self.assertEqual(flags["ord_mcp"], "true")
                self.assertEqual(flags["vscode_extension"], "true")

    def test_pqvcs_cli_tests_benches_and_examples_exclude_both_visual_tools(self) -> None:
        for path in (
            "crates/pqvcs-cli/tests/integration/cli_status.rs",
            "crates/pqvcs-cli/tests/cli_smoke.rs",
            "crates/pqvcs-cli/benches/bench.rs",
            "crates/pqvcs-cli/examples/demo.rs",
        ):
            with self.subTest(path=path):
                flags = classify_paths([path])
                self.assertEqual(flags["ord_tui"], "false")
                self.assertEqual(flags["ord_mcp"], "false")
                self.assertEqual(flags["vscode_extension"], "false")
                self.assertEqual(flags["linux_rust"], "true")

    def test_mixed_cli_test_and_source_triggers_both_visual_tools(self) -> None:
        flags = classify_paths(
            [
                "crates/pqvcs-cli/tests/integration/cli_status.rs",
                "crates/pqvcs-cli/src/main.rs",
            ]
        )
        self.assertEqual(flags["ord_tui"], "true")
        self.assertEqual(flags["vscode_extension"], "true")

    def test_pqvcs_cli_subcrates_trigger_both_visual_tools_scopes(self) -> None:
        for path in (
            "crates/pqvcs-cli-mutate/src/commands/switch.rs",
            "crates/pqvcs-cli-mutate/src/commands/rebase.rs",
            "crates/pqvcs-cli-inspect/src/commands/status.rs",
        ):
            with self.subTest(path=path):
                flags = classify_paths([path])
                self.assertEqual(flags["ord_tui"], "true")
                self.assertEqual(flags["vscode_extension"], "true")

        for path in (
            "crates/pqvcs-cli-mutate/tests/switch_test.rs",
            "crates/pqvcs-cli-test-support/src/lib.rs",
        ):
            with self.subTest(path=path):
                flags = classify_paths([path])
                self.assertEqual(flags["ord_tui"], "false")
                self.assertEqual(flags["vscode_extension"], "false")

    def test_docs_only_skips_both_visual_tools(self) -> None:
        flags = classify_paths(["README.md", "docs/README.md"])
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["vscode_extension"], "false")

    def test_graph_closure_triggers_visual_tools_for_cli_subcrates_and_transitive_deps(
        self,
    ) -> None:
        graph = ci_scope_graph.load_workspace_graph(ROOT)
        self.assertEqual(
            graph.closures["ord_tui"], graph.closures["verify_proof_action"]
        )
        self.assertEqual(
            graph.closures["vscode_extension"], graph.closures["verify_proof_action"]
        )
        roots, non_root_deps = graph.closures["ord_tui"]
        self.assertEqual(roots, frozenset({"pqvcs-cli"}))
        self.assertGreaterEqual(len(non_root_deps), 21)

        # Representative CLI subcrates that own ordinality.cli.v1 JSON envelopes.
        for path in (
            "crates/pqvcs-cli-runtime/src/json.rs",
            "crates/pqvcs-cli-inspect/src/commands/log/json_output.rs",
            "crates/pqvcs-cli-mutate/src/lib.rs",
            "crates/pqvcs-cli-core/src/error.rs",
            "crates/pqvcs-kernel/src/lib.rs",
            "crates/pqvcs-proof-verifier/src/lib.rs",
        ):
            with self.subTest(cli_graph_path=path):
                cli_out = classify_graph_cli([path])
                self.assertEqual(cli_out["ord_tui"], "true")
                self.assertEqual(cli_out["ord_mcp"], "true")
                self.assertEqual(cli_out["vscode_extension"], "true")

        # Every non-dev transitive workspace dependency of pqvcs-cli triggers all three lanes.
        for dep in sorted(non_root_deps):
            with self.subTest(transitive_dep=dep):
                lanes = ci_scope_graph.classify_visual_tool_lanes_for_graph(
                    graph, [f"crates/{dep}/src/lib.rs"]
                )
                self.assertEqual(
                    lanes, {"ord_tui": True, "ord_mcp": True, "vscode_extension": True}
                )

    def test_graph_closure_excludes_non_lib_test_paths_and_unrelated_crates(
        self,
    ) -> None:
        graph = ci_scope_graph.load_workspace_graph(ROOT)
        for path in (
            "crates/pqvcs-cli/tests/cli_smoke.rs",
            "crates/pqvcs-cli/benches/bench.rs",
            "crates/pqvcs-cli/examples/demo.rs",
            "crates/pqvcs-cli-runtime/tests/foo.rs",
            "crates/pqvcs-cli-inspect/benches/bench.rs",
            "crates/pqvcs-cli-core/examples/demo.rs",
            "crates/pqvcs-kernel/tests/unit.rs",
            "crates/pqvcs-bench/src/lib.rs",
            "crates/pqvcs-cli-test-support/src/lib.rs",
            "docs/m9/schemas/sample.json",
        ):
            with self.subTest(excluded_path=path):
                lanes = ci_scope_graph.classify_visual_tool_lanes_for_graph(
                    graph, [path]
                )
                self.assertEqual(
                    lanes, {"ord_tui": False, "ord_mcp": False, "vscode_extension": False}
                )

        cli_out = classify_graph_cli(["crates/pqvcs-cli-runtime/tests/foo.rs"])
        self.assertEqual(cli_out["ord_tui"], "false")
        self.assertEqual(cli_out["ord_mcp"], "false")
        self.assertEqual(cli_out["vscode_extension"], "false")

        # Unclassified global path and empty input fail closed.
        for fail_closed_paths in ([], ["unclassified/global.txt"]):
            with self.subTest(fail_closed_paths=fail_closed_paths):
                lanes = ci_scope_graph.classify_visual_tool_lanes_for_graph(
                    graph, fail_closed_paths
                )
                self.assertEqual(
                    lanes, {"ord_tui": True, "ord_mcp": True, "vscode_extension": True}
                )

    def test_gha_pr_mode_graph_scoping_and_fail_closed_for_visual_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, base_sha = _init_workspace_fixture(Path(tmp))
            cases = (
                (
                    "cli_runtime_json",
                    ["crates/pqvcs-cli-runtime/src/json.rs"],
                    "true",
                    "true",
                ),
                (
                    "cli_inspect_json",
                    ["crates/pqvcs-cli-inspect/src/commands/log/json_output.rs"],
                    "true",
                    "true",
                ),
                (
                    "transitive_kernel_src",
                    ["crates/pqvcs-kernel/src/lib.rs"],
                    "true",
                    "true",
                ),
                (
                    "cli_runtime_tests_only",
                    ["crates/pqvcs-cli-runtime/tests/foo.rs"],
                    "false",
                    "false",
                ),
                (
                    "unrelated_bench_crate",
                    ["crates/pqvcs-bench/src/lib.rs"],
                    "false",
                    "false",
                ),
                (
                    "ord_tui_plus_unrelated_crate",
                    ["sidecars/ord-tui/src/main.rs", "crates/pqvcs-bench/src/lib.rs"],
                    "true",
                    "false",
                ),
                (
                    "vscode_plus_unrelated_crate",
                    ["editors/vscode/src/extension.ts", "crates/pqvcs-bench/src/lib.rs"],
                    "false",
                    "true",
                ),
            )
            for label, changed_paths, exp_tui, exp_vscode in cases:
                with self.subTest(gha_pr=label):
                    head_sha = _commit_paths(repo, base_sha, changed_paths, label)
                    out = _run_gha_pr_scope(repo, base_sha, head_sha)
                    self.assertEqual(out["ord_tui"], exp_tui)
                    self.assertEqual(out["vscode_extension"], exp_vscode)

            # Fail closed when ci-scope-graph.py errors (malformed Cargo.toml).
            bench_sha = _commit_paths(
                repo, base_sha, ["crates/pqvcs-bench/src/lib.rs"], "bench_for_fc"
            )
            (repo / "Cargo.toml").write_text("[workspace\nbroken\n", encoding="utf-8")
            fc = _run_gha_pr_scope(repo, base_sha, bench_sha)
            self.assertEqual(fc["ord_tui"], "true")
            self.assertEqual(fc["vscode_extension"], "true")

    def test_check_yml_wires_linux_ord_tui_and_linux_vscode_extension(self) -> None:
        text = CHECK_YML.read_text(encoding="utf-8")
        self.assertIn("ord_tui: ${{ steps.scope.outputs.ord_tui }}", text)
        self.assertIn(
            "vscode_extension: ${{ steps.scope.outputs.vscode_extension }}",
            text,
        )
        self.assertIn("linux_ord_tui:", text)
        self.assertIn("linux_vscode_extension:", text)
        self.assertIn("--manifest-path sidecars/ord-tui/Cargo.toml", text)
        self.assertIn("npm run package", text)
        self.assertIn("python3 -m zipfile -t", text)
        self.assertIn("SCOPE_ORD_TUI: ${{ needs.scope.outputs.ord_tui }}", text)
        self.assertIn(
            "SCOPE_VSCODE_EXTENSION: ${{ needs.scope.outputs.vscode_extension }}",
            text,
        )

        linux_build = extract_job_body(text, "linux_build")
        self.assertIn("name: linux-ord-binary", linux_build)
        self.assertIn("path: target/debug/ord", linux_build)
        self.assertIn("scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli", linux_build)
        self.assertIn("lookup-only: true", linux_build)
        self.assertIn("key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_replay_key.outputs.hash }}", linux_build)
        self.assertIn(
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.ord_replay_lookup.outputs.cache-hit != 'true'",
            linux_build,
        )

        for job_name, scope_key in (
            ("linux_ord_tui", "ord_tui"),
            ("linux_vscode_extension", "vscode_extension"),
        ):
            with self.subTest(job=job_name):
                body = extract_job_body(text, job_name)
                self.assertIn("needs: [scope, linux_build]", body)
                self.assertIn("!cancelled()", body)
                self.assertIn(f"needs.scope.outputs.{scope_key} == 'true'", body)
                self.assertIn("needs.linux_build.result == 'success'", body)
                self.assertIn("needs.scope.outputs.linux_rust != 'true'", body)
                self.assertIn("name: linux-ord-binary", body)
                self.assertIn("path: target/debug", body)
                self.assertIn("id: ord_cache_key", body)
                self.assertIn("scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli", body)
                self.assertIn("id: ord_cache", body)
                self.assertNotIn("uses: actions/cache@", body)
                self.assertIn("key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}", body)
                self.assertIn(
                    "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true'",
                    body,
                )
                self.assertIn("path: target/debug/ord", body)
                self.assertIn("uses: ./actions/restore-aws-lc-prefix", body)
                self.assertIn("uses: ./actions/setup-ci-tools", body)
                self.assertLess(
                    body.index("uses: ./actions/setup-ci-tools"),
                    body.index("run: scripts/sccache-probe.sh"),
                )
                self.assertNotIn("- name: Configure mold", body)
                self.assertNotIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold", body)
                self.assertIn("- name: Restore target cache", body)
                self.assertIn("key: rust-target-build-", body)
                self.assertIn("- name: Restore source mtimes from target cache", body)
                self.assertNotIn("- name: Save target cache", body)
                self.assertIn(
                    "if: needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true'",
                    body,
                )

        ord_tui_body = extract_job_body(text, "linux_ord_tui")
        self.assertIn("id: ord_tui_target_cache", ord_tui_body)
        self.assertIn("path: sidecars/ord-tui/target", ord_tui_body)
        self.assertIn(
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.ord_tui_target_cache.outputs.cache-hit != 'true'",
            ord_tui_body,
        )
        self.assertNotIn(
            "cargo check --locked --manifest-path sidecars/ord-tui/Cargo.toml",
            ord_tui_body,
        )
        for cmd in (
            "cargo fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check",
            "cargo clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
            "cargo nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml",
        ):
            self.assertIn(cmd, ord_tui_body)

        vscode_body = extract_job_body(text, "linux_vscode_extension")
        for step_name in (
            "Setup pinned Rust toolchain",
            "Setup CI tools",
            "Configure sccache",
            "Cache Cargo registry and tools",
            "Restore target cache",
            "Restore source mtimes from target cache",
            "Build ord CLI binary",
        ):
            step_match = re.search(
                rf"      - name: {re.escape(step_name)}\n(.*?)(?=      - |\Z)",
                vscode_body,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(step_match, f"missing step {step_name} in linux_vscode_extension")
            assert step_match is not None
            self.assertIn(
                "needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true'",
                step_match.group(1),
            )

        prune_body = extract_job_body(text, "prune_target_caches")
        self.assertIn("linux_ord_tui", prune_body)

    def test_linux_gate_enforces_visual_tool_results_across_scenarios(self) -> None:
        text = CHECK_YML.read_text(encoding="utf-8")
        linux_body = extract_job_body(text, "linux")
        gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match)
        assert gate_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_match.group(1).splitlines()
        )
        base_env = {
            "EVENT_NAME": "pull_request",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_CONFORMANCE_STATIC": "false",
            "SCOPE_DOCS_STATIC": "false",
            "SCOPE_PROTOTYPE_BROWSER": "false",
            "SCOPE_ACTIONS": "false",
            "SCOPE_AUTOMATION": "false",
            "SCOPE_M8_LAB": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_VERIFY_PROOF_ACTION": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_ORD_TUI": "false",
            "SCOPE_VSCODE_EXTENSION": "false",
            "SCOPE_PULUMI": "false",
            "SCOPE_SITE": "false",
            "SCOPE_APPLIANCE_CONTAINER": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "SCOPE_DOCTEST": "false",
            "LINUX_SECONDARY_LANES": "[]",
            "LINUX_AUTOMATION_RESULT": "skipped",
            "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
            "LINUX_DOCS_STATIC_RESULT": "skipped",
            "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
            "LINUX_PULUMI_RESULT": "skipped",
            "LINUX_SITE_RESULT": "skipped",
            "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_E5_RESULT": "skipped",
            "LINUX_CLI_SMOKE_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
            "LINUX_ORD_TUI_RESULT": "skipped",
            "LINUX_VSCODE_EXTENSION_RESULT": "skipped",
        }
        cases = (
            (
                "cli_test_only_skips_visual_tools",
                {
                    "SCOPE_LINUX_RUST": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_CLI_SMOKE_RESULT": "success",
                },
                0,
            ),
            (
                "cli_source_edit_passes_with_visual_tools",
                {
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ORD_TUI": "true",
                    "SCOPE_VSCODE_EXTENSION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_CLI_SMOKE_RESULT": "success",
                    "LINUX_ORD_TUI_RESULT": "success",
                    "LINUX_VSCODE_EXTENSION_RESULT": "success",
                },
                0,
            ),
            (
                "ord_tui_only_passes_with_linux_build_skipped",
                {
                    "SCOPE_ORD_TUI": "true",
                    "LINUX_ORD_TUI_RESULT": "success",
                },
                0,
            ),
            (
                "vscode_only_passes_with_linux_build_skipped",
                {
                    "SCOPE_VSCODE_EXTENSION": "true",
                    "LINUX_VSCODE_EXTENSION_RESULT": "success",
                },
                0,
            ),
            (
                "ord_tui_only_fails_when_skipped",
                {
                    "SCOPE_ORD_TUI": "true",
                    "LINUX_ORD_TUI_RESULT": "skipped",
                },
                1,
            ),
            (
                "vscode_only_fails_when_skipped",
                {
                    "SCOPE_VSCODE_EXTENSION": "true",
                    "LINUX_VSCODE_EXTENSION_RESULT": "skipped",
                },
                1,
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            for label, overrides, expected_rc in cases:
                with self.subTest(gate_case=label):
                    gh_output = Path(tmp) / f"{label}.out"
                    gh_output.write_text("", encoding="utf-8")
                    env = os.environ.copy()
                    env.update(base_env)
                    env.update(overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        ["bash", "-e", "-c", gate_script],
                        env=env,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )

    def test_check_yml_wires_windows_and_macos_visual_tools(self) -> None:
        text = CHECK_YML.read_text(encoding="utf-8")

        for build_job, artifact_name, bin_path in (
            ("windows_build", "windows-ord-binary", "target/debug/ord.exe"),
            ("windows_pr_core_build", "windows-ord-binary", "target/debug/ord.exe"),
            ("macos_build", "macos-ord-binary", "target/debug/ord"),
            ("macos_pr_core_build", "macos-ord-binary", "target/debug/ord"),
        ):
            with self.subTest(builder=build_job):
                builder_body = extract_job_body(text, build_job)
                self.assertIn(f"name: {artifact_name}", builder_body)
                self.assertIn(f"path: {bin_path}", builder_body)
                self.assertIn("retention-days: 1", builder_body)
                self.assertIn("if-no-files-found: error", builder_body)

        for linux_ui_job in ("linux_ord_tui", "linux_vscode_extension"):
            with self.subTest(job=linux_ui_job):
                self.assertIn("ORD_BUILD_COMMIT: ci-build", extract_job_body(text, linux_ui_job))

        for job_name, scope_key, build_job, pr_core_job, artifact_name, cache_prefix in (
            ("windows_ord_tui", "ord_tui", "windows_build", "windows_pr_core_build", "windows-ord-binary", "rust-target-build-"),
            ("windows_vscode_extension", "vscode_extension", "windows_build", "windows_pr_core_build", "windows-ord-binary", "rust-target-build-"),
            ("macos_ord_tui", "ord_tui", "macos_build", "macos_pr_core_build", "macos-ord-binary", "rust-target-macosbuild-"),
            ("macos_vscode_extension", "vscode_extension", "macos_build", "macos_pr_core_build", "macos-ord-binary", "rust-target-macosbuild-"),
        ):
            with self.subTest(job=job_name):
                body = extract_job_body(text, job_name)
                self.assertIn(f"needs: [scope, {build_job}, {pr_core_job}]", body)
                self.assertIn(f"needs.scope.outputs.{scope_key} == 'true'", body)
                self.assertIn(f"(needs.{build_job}.result == 'success' || needs.{build_job}.result == 'skipped')", body)
                self.assertIn(f"(needs.{pr_core_job}.result == 'success' || needs.{pr_core_job}.result == 'skipped')", body)
                self.assertIn(f"if: needs.{build_job}.result == 'success' || needs.{pr_core_job}.result == 'success'", body)
                self.assertIn(f"needs.{build_job}.result != 'success' && needs.{pr_core_job}.result != 'success'", body)
                self.assertIn("ORD_BUILD_COMMIT: ci-build", body)
                self.assertIn(f"name: {artifact_name}", body)
                self.assertIn("id: ord_cache", body)
                self.assertIn("uses: ./actions/restore-aws-lc-prefix", body)
                self.assertIn("uses: ./actions/cargo-registry-cache", body)
                self.assertIn("- name: Restore target cache", body)
                self.assertIn(f"key: {cache_prefix}", body)
                self.assertEqual(len(re.findall(rf"^\s{{12}}{re.escape(cache_prefix)}", body, flags=re.MULTILINE)), 6)
                if cache_prefix == "rust-target-macosbuild-":
                    self.assertNotIn("rust-target-build-", body)
                else:
                    self.assertIn("id: windows_linker", body)
                    self.assertIn("steps.windows_linker.outputs.rustflags_hash", body)
                self.assertNotIn("- name: Save target cache", body)

        windows_gate = extract_job_body(text, "windows")
        self.assertIn("windows_ord_tui", windows_gate)
        self.assertIn("windows_vscode_extension", windows_gate)
        self.assertIn("WINDOWS_ORD_TUI_RESULT", windows_gate)
        self.assertIn("WINDOWS_VSCODE_EXTENSION_RESULT", windows_gate)

        macos_gate = extract_job_body(text, "macos")
        self.assertIn("macos_ord_tui", macos_gate)
        self.assertIn("macos_vscode_extension", macos_gate)
        self.assertIn("MACOS_ORD_TUI_RESULT", macos_gate)
        self.assertIn("MACOS_VSCODE_EXTENSION_RESULT", macos_gate)

        prune_body = extract_job_body(text, "prune_target_caches")
        self.assertIn("windows_ord_tui", prune_body)
        self.assertIn("macos_ord_tui", prune_body)

    def test_release_yml_packages_ord_tui_and_vscode_vsix(self) -> None:
        release_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("ord-tui-${TAG}-${TARGET}.tar.gz", release_text)
        self.assertIn("ord-tui-$($env:TAG)-$($env:TARGET).zip", release_text)
        self.assertIn("build_vscode:", release_text)
        self.assertIn("ordinality-vscode-${TAG}.vsix", release_text)


if __name__ == "__main__":
    unittest.main()
