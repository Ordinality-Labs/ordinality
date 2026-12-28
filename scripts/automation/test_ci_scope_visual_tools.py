#!/usr/bin/env python3
"""Regression tests for ord_tui and vscode_extension CI scope & check.yml wiring."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI_SCOPE = ROOT / "scripts" / "ci-scope.sh"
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
            "rust-toolchain.toml",
            ".github/workflows/check.yml",
        ):
            with self.subTest(path=path):
                flags = classify_paths([path])
                self.assertEqual(flags["ord_tui"], "true")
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

    def test_pqvcs_cli_subcrates_trigger_vscode_extension_scope(self) -> None:
        for path in (
            "crates/pqvcs-cli-mutate/src/commands/switch.rs",
            "crates/pqvcs-cli-mutate/src/commands/rebase.rs",
            "crates/pqvcs-cli-inspect/src/commands/status.rs",
        ):
            with self.subTest(path=path):
                flags = classify_paths([path])
                self.assertEqual(flags["vscode_extension"], "true")

        for path in (
            "crates/pqvcs-cli-mutate/tests/switch_test.rs",
            "crates/pqvcs-cli-test-support/src/lib.rs",
        ):
            with self.subTest(path=path):
                flags = classify_paths([path])
                self.assertEqual(flags["vscode_extension"], "false")

    def test_docs_only_skips_both_visual_tools(self) -> None:
        flags = classify_paths(["README.md", "docs/README.md"])
        self.assertEqual(flags["ord_tui"], "false")
        self.assertEqual(flags["vscode_extension"], "false")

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
                self.assertIn("id: ord_cache", body)
                self.assertIn("path: target/debug/ord", body)
                self.assertIn("uses: ./actions/restore-aws-lc-prefix", body)
                self.assertIn("uses: ./actions/setup-ci-tools", body)
                self.assertLess(
                    body.index("uses: ./actions/setup-ci-tools"),
                    body.index("run: scripts/sccache-probe.sh"),
                )
                self.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold", body)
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

        vscode_body = extract_job_body(text, "linux_vscode_extension")
        for step_name in (
            "Setup pinned Rust toolchain",
            "Setup CI tools",
            "Configure sccache",
            "Cache Cargo registry and tools",
            "Configure mold",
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
            "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_REFUSALS_RESULT": "skipped",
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
                    "LINUX_REFUSALS_RESULT": "success",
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
                    "LINUX_REFUSALS_RESULT": "success",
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
