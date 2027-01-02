#!/usr/bin/env python3
"""Regression tests for ord_tui, ord_mcp, vscode_extension, and neovim_plugin CI scope & check.yml wiring."""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

from scripts import ci_scope_graph

try:
    from scripts.automation.ci_scope_test_support import (
        CHECK_WORKFLOW as CHECK_YML,
        CiScopeTestBase,
        GRAPH_HELPER as CI_SCOPE_GRAPH,
        ROOT,
        git as _git,
        parse_kv,
    )
except ModuleNotFoundError:
    from ci_scope_test_support import (
        CHECK_WORKFLOW as CHECK_YML,
        CiScopeTestBase,
        GRAPH_HELPER as CI_SCOPE_GRAPH,
        ROOT,
        git as _git,
        parse_kv,
    )


def classify_graph_cli(paths: list[str]) -> dict[str, str]:
    proc = subprocess.run(
        [sys.executable, str(CI_SCOPE_GRAPH), "--repo-root", str(ROOT)],
        input="\n".join(paths) + ("\n" if paths else ""),
        capture_output=True,
        text=True,
        check=True,
        cwd=ROOT,
    )
    return parse_kv(proc.stdout)


def _commit_paths(repo: Path, base_sha: str, paths: list[str], msg: str) -> str:
    _git(repo, "checkout", "-q", base_sha)
    for rel in paths:
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"// {msg}\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def extract_job_body(workflow_text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, f"missing job {job_name} in check.yml"
    return match.group(1)


class VisualToolsCiScopeTests(CiScopeTestBase):
    def _classify_paths(self, paths: list[str]) -> dict[str, str]:
        return self.run_classify_stdin("\n".join(paths) + "\n", mode="check", include_metadata=True)

    def test_sidecars_ord_tui_triggers_ord_tui_scope_only(self) -> None:
        flags = self._classify_paths(["sidecars/ord-tui/src/main.rs"])
        self.assertEqual(flags["ord_tui"], "true")
        self.assertEqual(flags["ord_mcp"], "false")
        self.assertEqual(flags["vscode_extension"], "false")
        self.assertEqual(flags["neovim_plugin"], "false")
        self.assertEqual(flags["linux_rust"], "false")

    def test_sidecars_ord_mcp_triggers_ord_mcp_scope_only(self) -> None:
        flags = self._classify_paths(["sidecars/ord-mcp/src/main.rs"])
        self.assertEqual(flags["ord_mcp"], "true")
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["vscode_extension"], "false")
        self.assertEqual(flags["neovim_plugin"], "false")
        self.assertEqual(flags["linux_rust"], "false")

    def test_editors_vscode_triggers_vscode_extension_scope_only(self) -> None:
        flags = self._classify_paths(["editors/vscode/src/extension.ts"])
        self.assertEqual(flags["vscode_extension"], "true")
        self.assertEqual(flags["neovim_plugin"], "false")
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["linux_rust"], "false")

    def test_editors_neovim_triggers_neovim_plugin_scope_only(self) -> None:
        flags = self._classify_paths(["editors/neovim/lua/ordinality/signs.lua"])
        self.assertEqual(flags["neovim_plugin"], "true")
        self.assertEqual(flags["vscode_extension"], "false")
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["ord_mcp"], "false")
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
                flags = self._classify_paths([path])
                self.assertEqual(flags["ord_tui"], "true")
                self.assertEqual(flags["ord_mcp"], "true")
                self.assertEqual(flags["vscode_extension"], "true")
                self.assertEqual(flags["neovim_plugin"], "true")

    def test_pqvcs_cli_tests_benches_and_examples_exclude_both_visual_tools(self) -> None:
        for path in (
            "crates/pqvcs-cli/tests/integration/cli_status.rs",
            "crates/pqvcs-cli/tests/cli_smoke.rs",
            "crates/pqvcs-cli/benches/bench.rs",
            "crates/pqvcs-cli/examples/demo.rs",
        ):
            with self.subTest(path=path):
                flags = self._classify_paths([path])
                self.assertEqual(flags["ord_tui"], "false")
                self.assertEqual(flags["ord_mcp"], "false")
                self.assertEqual(flags["vscode_extension"], "false")
                self.assertEqual(flags["neovim_plugin"], "false")
                self.assertEqual(flags["linux_rust"], "true")

    def test_mixed_cli_test_and_source_triggers_both_visual_tools(self) -> None:
        flags = self._classify_paths(
            [
                "crates/pqvcs-cli/tests/integration/cli_status.rs",
                "crates/pqvcs-cli/src/main.rs",
            ]
        )
        self.assertEqual(flags["ord_tui"], "true")
        self.assertEqual(flags["vscode_extension"], "true")
        self.assertEqual(flags["neovim_plugin"], "true")

    def test_pqvcs_cli_subcrates_trigger_both_visual_tools_scopes(self) -> None:
        for path in (
            "crates/pqvcs-cli-mutate/src/commands/switch.rs",
            "crates/pqvcs-cli-mutate/src/commands/rebase.rs",
            "crates/pqvcs-cli-inspect/src/commands/status.rs",
        ):
            with self.subTest(path=path):
                flags = self._classify_paths([path])
                self.assertEqual(flags["ord_tui"], "true")
                self.assertEqual(flags["vscode_extension"], "true")
                self.assertEqual(flags["neovim_plugin"], "true")

        for path in (
            "crates/pqvcs-cli-mutate/tests/switch_test.rs",
            "crates/pqvcs-cli-test-support/src/lib.rs",
        ):
            with self.subTest(path=path):
                flags = self._classify_paths([path])
                self.assertEqual(flags["ord_tui"], "false")
                self.assertEqual(flags["vscode_extension"], "false")
                self.assertEqual(flags["neovim_plugin"], "false")

    def test_docs_only_skips_both_visual_tools(self) -> None:
        flags = self._classify_paths(["README.md", "docs/README.md"])
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["ord_mcp"], "false")
        self.assertEqual(flags["vscode_extension"], "false")
        self.assertEqual(flags["neovim_plugin"], "false")

        for path, exp_automation in (
            ("sidecars/ord-tui/README.md", "true"),
            ("sidecars/ord-mcp/README.md", "false"),
            ("editors/vscode/README.md", "false"),
        ):
            with self.subTest(package_readme=path):
                pkg_flags = self._classify_paths([path])
                self.assertEqual(pkg_flags["ord_tui"], "false")
                self.assertEqual(pkg_flags["ord_mcp"], "false")
                self.assertEqual(pkg_flags["vscode_extension"], "false")
                self.assertEqual(pkg_flags["docs_static"], "true")
                self.assertEqual(pkg_flags["automation"], exp_automation)

        for paths, active_key in (
            (["sidecars/ord-tui/README.md", "sidecars/ord-tui/src/main.rs"], "ord_tui"),
            (["sidecars/ord-mcp/README.md", "sidecars/ord-mcp/src/main.rs"], "ord_mcp"),
            (["editors/vscode/README.md", "editors/vscode/src/extension.ts"], "vscode_extension"),
        ):
            with self.subTest(mixed_paths=paths):
                mixed_flags = self._classify_paths(paths)
                self.assertEqual(mixed_flags[active_key], "true")
                self.assertEqual(mixed_flags["docs_static"], "true")

    def test_graph_closure_triggers_visual_tools_for_cli_subcrates_and_transitive_deps(
        self,
    ) -> None:
        graph = self._workspace_graph
        self.assertEqual(
            graph.closures["ord_tui"], graph.closures["verify_proof_action"]
        )
        self.assertEqual(
            graph.closures["vscode_extension"], graph.closures["verify_proof_action"]
        )
        self.assertEqual(
            graph.closures["neovim_plugin"], graph.closures["verify_proof_action"]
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
                in_proc = self.classify_visual_tool_graph_in_process([path])
                self.assertEqual(in_proc["ord_tui"], "true")
                self.assertEqual(in_proc["ord_mcp"], "true")
                self.assertEqual(in_proc["vscode_extension"], "true")
                self.assertEqual(in_proc["neovim_plugin"], "true")

        # Direct CLI smoke check for ci-scope-graph.py argument parsing and stdout formatting.
        cli_out = classify_graph_cli(["crates/pqvcs-cli-runtime/src/json.rs"])
        self.assertEqual(cli_out["ord_tui"], "true")
        self.assertEqual(cli_out["ord_mcp"], "true")
        self.assertEqual(cli_out["vscode_extension"], "true")
        self.assertEqual(cli_out["neovim_plugin"], "true")

        # Every non-dev transitive workspace dependency of pqvcs-cli triggers all four lanes.
        for dep in sorted(non_root_deps):
            with self.subTest(transitive_dep=dep):
                lanes = ci_scope_graph.classify_visual_tool_lanes_for_graph(
                    graph, [f"crates/{dep}/src/lib.rs"]
                )
                self.assertEqual(
                    lanes, {"ord_tui": True, "ord_mcp": True, "vscode_extension": True, "neovim_plugin": True}
                )

    def test_graph_closure_excludes_non_lib_test_paths_and_unrelated_crates(
        self,
    ) -> None:
        graph = self._workspace_graph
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
                    lanes, {"ord_tui": False, "ord_mcp": False, "vscode_extension": False, "neovim_plugin": False}
                )

        cli_out = classify_graph_cli(["crates/pqvcs-cli-runtime/tests/foo.rs"])
        self.assertEqual(cli_out["ord_tui"], "false")
        self.assertEqual(cli_out["ord_mcp"], "false")
        self.assertEqual(cli_out["vscode_extension"], "false")
        self.assertEqual(cli_out["neovim_plugin"], "false")

        # Unclassified global path and empty input fail closed.
        for fail_closed_paths in ([], ["unclassified/global.txt"]):
            with self.subTest(fail_closed_paths=fail_closed_paths):
                lanes = ci_scope_graph.classify_visual_tool_lanes_for_graph(
                    graph, fail_closed_paths
                )
                self.assertEqual(
                    lanes, {"ord_tui": True, "ord_mcp": True, "vscode_extension": True, "neovim_plugin": True}
                )

    def test_gha_pr_mode_graph_scoping_and_fail_closed_for_visual_tools(self) -> None:
        repo, base_sha = self.init_workspace_repo()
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
                out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": head_sha},
                    mode="check",
                    extra_keys=("ord_tui", "vscode_extension"),
                )
                self.assertEqual(out["ord_tui"], exp_tui)
                self.assertEqual(out["vscode_extension"], exp_vscode)

        # Fail closed when ci-scope-graph.py errors (malformed Cargo.toml) via real subprocess fallback.
        bench_sha = _commit_paths(
            repo, base_sha, ["crates/pqvcs-bench/src/lib.rs"], "bench_for_fc"
        )
        (repo / "Cargo.toml").write_text("[workspace\nbroken\n", encoding="utf-8")
        fc = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base_sha, "HEAD_SHA": bench_sha},
            mode="check",
            use_persistent_helper=False,
            extra_keys=("ord_tui", "vscode_extension"),
        )
        self.assertEqual(fc["ord_tui"], "true")
        self.assertEqual(fc["vscode_extension"], "true")

    def test_check_yml_wires_linux_ord_tui_and_linux_vscode_extension(self) -> None:
        text = CHECK_YML.read_text(encoding="utf-8")
        self.assertLess(
            CHECK_YML.stat().st_size,
            512_000,
            ".github/workflows/check.yml must stay under GitHub Actions' 512,000-byte workflow size limit",
        )
        neovim_wf = CHECK_YML.with_name("linux-neovim-plugin.yml")
        neovim_text = neovim_wf.read_text(encoding="utf-8")
        self.assertIn("ord_tui: ${{ steps.scope.outputs.ord_tui }}", text)
        self.assertIn("vscode_extension: ${{ steps.scope.outputs.vscode_extension }}", text)
        self.assertIn("neovim_plugin: ${{ steps.scope.outputs.neovim_plugin }}", text)
        self.assertIn("linux_ord_tui:", text)
        self.assertIn("linux_vscode_extension:", text)
        self.assertIn("linux_neovim_plugin:", text)
        self.assertIn("uses: ./.github/workflows/linux-neovim-plugin.yml", text)
        self.assertIn("editors/neovim/tests/run.sh", neovim_text)
        self.assertIn("--manifest-path sidecars/ord-tui/Cargo.toml", text)
        self.assertIn("npm run package", text)
        self.assertIn("python3 -m zipfile -t", text)
        self.assertIn("SCOPE_ORD_TUI: ${{ needs.scope.outputs.ord_tui }}", text)
        self.assertIn("SCOPE_VSCODE_EXTENSION: ${{ needs.scope.outputs.vscode_extension }}", text)
        self.assertIn("SCOPE_NEOVIM_PLUGIN: ${{ needs.scope.outputs.neovim_plugin }}", text)

        linux_build = extract_job_body(text, "linux_build")
        self.assertIn("uses: ./actions/batch-upload-artifacts", linux_build)
        self.assertIn('"name": "linux-ord-binary"', linux_build)
        self.assertIn('"paths": ["target/debug/ord"]', linux_build)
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

        neovim_caller = extract_job_body(text, "linux_neovim_plugin")
        self.assertIn("needs: [scope, linux_build]", neovim_caller)
        self.assertIn("!cancelled()", neovim_caller)
        self.assertIn("needs.scope.outputs.neovim_plugin == 'true'", neovim_caller)
        self.assertIn("needs.linux_build.result == 'success'", neovim_caller)
        self.assertIn("needs.scope.outputs.linux_rust != 'true'", neovim_caller)
        self.assertIn("uses: ./.github/workflows/linux-neovim-plugin.yml", neovim_caller)
        neovim_body = extract_job_body(neovim_text, "linux_neovim_plugin")
        self.assertIn("name: linux-ord-binary", neovim_body)
        self.assertIn("key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}", neovim_body)
        self.assertIn("uses: ./actions/restore-aws-lc-prefix", neovim_body)
        self.assertIn("uses: ./actions/restore-zstd-prefix", neovim_body)
        self.assertIn("uses: ./actions/setup-ci-tools", neovim_body)
        self.assertIn("ORD_BUILD_COMMIT: ci-build", neovim_body)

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
        self.assertIn("linux_neovim_plugin", prune_body)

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
            "SCOPE_NEOVIM_PLUGIN": "false",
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
            "LINUX_NEOVIM_PLUGIN_RESULT": "skipped",
        }
        cases = [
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
                "verify=false",
            ),
            (
                "cli_source_edit_passes_with_visual_tools",
                {
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ORD_TUI": "true",
                    "SCOPE_VSCODE_EXTENSION": "true",
                    "SCOPE_NEOVIM_PLUGIN": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_CLI_SMOKE_RESULT": "success",
                    "LINUX_ORD_TUI_RESULT": "success",
                    "LINUX_VSCODE_EXTENSION_RESULT": "success",
                    "LINUX_NEOVIM_PLUGIN_RESULT": "success",
                },
                0,
                "verify=false",
            ),
            (
                "ord_tui_only_passes_with_linux_build_skipped",
                {
                    "SCOPE_ORD_TUI": "true",
                    "LINUX_ORD_TUI_RESULT": "success",
                },
                0,
                "verify=false",
            ),
            (
                "vscode_only_passes_with_linux_build_skipped",
                {
                    "SCOPE_VSCODE_EXTENSION": "true",
                    "LINUX_VSCODE_EXTENSION_RESULT": "success",
                },
                0,
                "verify=false",
            ),
            (
                "ord_tui_only_fails_when_skipped",
                {
                    "SCOPE_ORD_TUI": "true",
                    "LINUX_ORD_TUI_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "vscode_only_fails_when_skipped",
                {
                    "SCOPE_VSCODE_EXTENSION": "true",
                    "LINUX_VSCODE_EXTENSION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "neovim_only_passes_with_linux_build_skipped",
                {"SCOPE_NEOVIM_PLUGIN": "true", "LINUX_NEOVIM_PLUGIN_RESULT": "success"},
                0,
                "verify=false",
            ),
            (
                "neovim_only_fails_when_skipped",
                {"SCOPE_NEOVIM_PLUGIN": "true", "LINUX_NEOVIM_PLUGIN_RESULT": "skipped"},
                1,
                None,
            ),
        ]
        self.run_gate_script_cases(
            gate_script,
            cases,
            base_env=base_env,
            use_github_output=True,
            subtest_key="gate_case",
        )

    def test_check_yml_wires_windows_and_macos_visual_tools(self) -> None:
        text = CHECK_YML.read_text(encoding="utf-8")

        macos_pr_core_script = (ROOT / "scripts" / "macos-pr-core-build.sh").read_text(encoding="utf-8")
        for build_job, artifact_name, bin_path, upload_mode in (
            ("windows_build", "windows-ord-binary", "target/debug/ord.exe", "batch_inline"),
            ("windows_pr_core_build", "windows-ord-binary", "target/debug/ord.exe", "batch_manifest_file"),
            ("macos_build", "macos-ord-binary", "target/debug/ord", "batch_inline"),
            ("macos_pr_core_build", "macos-ord-binary", "${target_dir}/debug/ord", "batch_manifest_file"),
        ):
            with self.subTest(builder=build_job):
                builder_body = extract_job_body(text, build_job)
                self.assertIn("uses: ./actions/batch-upload-artifacts", builder_body)
                if upload_mode == "batch_inline":
                    self.assertIn(f'"name": "{artifact_name}"', builder_body)
                    self.assertIn(f'"paths": ["{bin_path}"]', builder_body)
                    self.assertIn('"retentionDays": 1', builder_body)
                else:
                    self.assertIn("manifest-file:", builder_body)
                    self.assertIn("INCLUDE_ORD_BINARY: ${{ (needs.scope.outputs.ord_tui == 'true' || needs.scope.outputs.vscode_extension == 'true') && 'true' || 'false' }}", builder_body)
                    source_text = macos_pr_core_script if build_job == "macos_pr_core_build" else builder_body
                    self.assertIn(f"{artifact_name}={bin_path}", source_text)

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
                self.assertEqual(len(re.findall(rf"^\s{{12}}{re.escape(cache_prefix)}", body, flags=re.MULTILINE)), 8)
                if cache_prefix == "rust-target-macosbuild-":
                    self.assertNotIn("rust-target-build-", body)
                else:
                    self.assertIn("id: windows_linker", body)
                    self.assertIn("steps.windows_linker.outputs.rustflags_hash", body)
                if job_name == "windows_vscode_extension":
                    self.assertNotIn("~/AppData/Local/npm-cache", body)
                    self.assertRegex(
                        body,
                        r"- name: Restore npm cache\n(?:      (?:  |\s*$).*\n)*?          path: \$\{\{ runner\.temp \}\}/npm-cache\n",
                    )
                    self.assertRegex(
                        body,
                        r"- name: Test and package VS Code extension\n(?:      (?:  |\s*$).*\n)*?          NPM_CONFIG_CACHE: \$\{\{ runner\.temp \}\}/npm-cache\n",
                    )
                    self.assertRegex(
                        body,
                        r"- name: Save npm cache\n(?:      (?:  |\s*$).*\n)*?          path: \$\{\{ runner\.temp \}\}/npm-cache\n",
                    )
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
