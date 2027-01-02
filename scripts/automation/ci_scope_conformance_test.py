"""Mixin and helpers for CI scope conformance and public-docs routing tests."""

from __future__ import annotations

import re
import textwrap
from pathlib import Path

from docs.prototypes.run_browser_tests import discover_playwright_suites

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CHECK_WORKFLOW = _REPO_ROOT / ".github" / "workflows" / "check.yml"

BASE_LINUX_GATE_ENV = {
    "SCOPE_CONFORMANCE_STATIC": "false",
    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
    "SCOPE_DOCS_STATIC": "false",
    "LINUX_DOCS_STATIC_RESULT": "skipped",
    "SCOPE_PROTOTYPE_BROWSER": "false",
    "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
    "SCOPE_PULUMI": "false",
    "LINUX_PULUMI_RESULT": "skipped",
    "SCOPE_SITE": "false",
    "LINUX_SITE_RESULT": "skipped",
    "SCOPE_APPLIANCE_CONTAINER": "false",
    "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
    "SCOPE_VERIFY_PROOF_ACTION": "false",
    "SCOPE_ACTION_COLD": "false",
    "SCOPE_SENTRY_SIDECAR": "false",
    "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
    "LINUX_E5_RESULT": "skipped",
    "LINUX_CLI_SMOKE_RESULT": "skipped",
    "SCOPE_DOCTEST": "false",
}


def docs_static_linux_gate_cases() -> tuple[tuple[str, dict[str, str], int, str | None], ...]:
    return tuple(
        (
            label,
            {
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_LINUX_RUST": "false",
                "SCOPE_STATIC_SCRIPTS": "false",
                "SCOPE_CONFORMANCE_STATIC": "false",
                "SCOPE_DOCS_STATIC": "true",
                "SCOPE_PROTOTYPE_BROWSER": "false",
                "SCOPE_ACTIONS": "false",
                "SCOPE_SIGN_ACTION": "false",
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
                "LINUX_DOCS_STATIC_RESULT": docs_result,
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
            },
            rc,
            verify_out,
        )
        for label, docs_result, rc, verify_out in (
            ("docs_static_only_with_job_success_passes", "success", 0, "verify=false"),
            ("docs_static_only_with_job_skipped_fails", "skipped", 1, None),
            ("docs_static_only_with_job_failure_fails", "failure", 1, None),
        )
    )


def assert_docs_static_workflow_contract(
    test_case,
    scope_block: str,
    conformance_static_block: str,
    docs_static_block: str,
    linux_gate: str,
) -> None:
    test_case.assertIn(
        "docs_static: ${{ steps.scope.outputs.docs_static }}",
        scope_block,
    )
    test_case.assertIn("docs/m4 docs/m5 docs/m6 docs/m7 docs/m9", conformance_static_block)
    test_case.assertIn(
        "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.docs_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
        docs_static_block,
    )
    test_case.assertIn("python3 scripts/check-cli-docs-coverage.py", docs_static_block)
    test_case.assertIn(
        "python3 -m unittest discover -s scripts -p 'test_doc_honesty.py'",
        docs_static_block,
    )
    test_case.assertIn(
        "SCOPE_DOCS_STATIC: ${{ needs.scope.outputs.docs_static }}",
        linux_gate,
    )
    test_case.assertIn(
        "LINUX_DOCS_STATIC_RESULT: ${{ needs.linux_docs_static.result }}",
        linux_gate,
    )


class CiScopeConformanceMixin:
    def test_classify_stdin_m9_public_docs_format_md_and_onramp_action_test(self) -> None:
        cases = (
            (
                "docs/m9/test_m9_schemas.py",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "milestone-python",
                },
            ),
            (
                "docs/m9/requirements.md",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "tier": "docs",
                },
            ),
            (
                "README.md",
                {
                    "docs_static": "true",
                    "automation": "false",
                    "conformance_static": "false",
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "docs",
                },
            ),
            (
                "docs/format-spec/index.md",
                {
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/format-spec/01-encoding.md",
                {
                    "docs_static": "true",
                    "rust": "true",
                    "rust_compile": "false",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m2/format.md",
                {
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m3/format.md",
                {
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m4/approved-wire-table.json",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m4/operations-guide.md",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "rust_compile": "true",
                    "affected_crates": "pqvcs-server-hosted-lifecycle",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "macos_rust": "true",
                },
            ),
            (
                "docs/m4/standalone-format/registry.json",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m6/local_baseline.py",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m7/wire-vectors/README.md",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "rust_compile": "false",
                    "affected_crates": "",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "docs",
                },
            ),
            (
                "docs/m7/candidate-wire-table.json",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "rust_compile": "false",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "rust_workspace": "false",
                    "affected_crates": "pqvcs-server-proofs",
                },
            ),
            (
                "docs/m7/roster-transition-wire-table.json",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "rust_compile": "false",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "rust_workspace": "false",
                    "affected_crates": "pqvcs-server-proofs",
                },
            ),
            (
                "docs/m7/protected_journey_evidence.py",
                {
                    "binary_replay": "true",
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "local_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "milestone-python",
                },
            ),
            (
                "docs/m7/wire-vectors/manifest.json",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "rust_compile": "false",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m7/roster-transition-vectors/accept-epoch-1.bin",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/m9/schemas/rehearsal-v1.schema.json",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "rust_compile": "false",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                },
            ),
            (
                "docs/wire_cursor_common.py",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "milestone-python",
                },
            ),
            (
                "docs/m5/demo_contract.py",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "milestone-python",
                },
            ),
            (
                "docs/harness_common.py",
                {
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "milestone-python",
                },
            ),
            (
                "docs/guides/proofs-and-hosted.md",
                {"docs_static": "true", "rust": "false", "linux_rust": "false", "tier": "docs"},
            ),
            (
                "docs/m2/README.md",
                {"docs_static": "true", "rust": "false", "linux_rust": "false", "tier": "docs"},
            ),
            (
                "docs/m3/README.md",
                {"docs_static": "true", "rust": "false", "linux_rust": "false", "tier": "docs"},
            ),
            (
                "docs/onramp/README.md",
                {"docs_static": "true", "automation": "true", "rust": "false", "linux_rust": "false", "tier": "automation"},
            ),
            (
                "docs/architecture.md",
                {"docs_static": "true", "rust": "false", "linux_rust": "false"},
            ),
            (
                "docs/onramp/format.md",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "docs_static": "true",
                },
            ),
            (
                "docs/onramp/schemas/tlog-proof-v1.schema.json",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "docs_static": "true",
                    "rust_workspace": "false",
                    "affected_crates": "pqvcs-sign",
                },
            ),
            (
                "docs/m8/qualification-evidence-schema.json",
                {
                    "binary_replay": "true",
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "docs",
                },
            ),
            (
                "docs/m8/disposable-topology-contract.md",
                {
                    "binary_replay": "true",
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "docs",
                },
            ),
            (
                "docs/m8/qualification-case-registry.json",
                {
                    "binary_replay": "true",
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "docs",
                },
            ),
            (
                "docs/m8/case-fragments/backup.json",
                {
                    "binary_replay": "true",
                    "conformance_static": "true",
                    "docs_static": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "macos_rust": "false",
                    "tier": "docs",
                },
            ),
            (
                "scripts/onramp-action-test.sh",
                {
                    "sign_action": "true",
                    "rust": "false",
                    "linux_rust": "false",
                    "macos_rust": "false",
                    "macos_specific": "false",
                    "windows_rust": "false",
                    "deps": "false",
                },
            ),
        )
        for path, expected in cases:
            with self.subTest(path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                for key, val in expected.items():
                    self.assertEqual(out[key], val, f"{path}: {key}")
        for path in (
            "docs/onramp/format.md",
            "docs/onramp/schemas/tlog-proof-v1.schema.json",
            "docs/m8/qualification-evidence-schema.json",
            "docs/m8/disposable-topology-contract.md",
            "docs/m8/qualification-case-registry.json",
            "docs/m8/case-fragments/backup.json",
            "docs/format-spec/index.md",
            "docs/format-spec/01-encoding.md",
            "docs/m2/format.md",
            "docs/m3/format.md",
            "docs/m4/approved-wire-table.json",
            "docs/m4/operations-guide.md",
            "docs/m4/standalone-format/registry.json",
            "docs/m6/local_baseline.py",
            "docs/m7/candidate-wire-table.json",
            "docs/m7/roster-transition-wire-table.json",
            "docs/m7/wire-vectors/manifest.json",
            "docs/m7/roster-transition-vectors/accept-epoch-1.bin",
            "docs/m9/schemas/rehearsal-v1.schema.json",
            "docs/wire_cursor_common.py",
            "docs/harness_common.py",
            "scripts/onramp-action-test.sh",
        ):
            with self.subTest(codeql_path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql")["rust"], "false"
                )

    def test_classify_stdin_prototype_paths_and_fail_open(self) -> None:
        for mode in ("check", "codeql"):
            with self.subTest(fail_open_mode=mode):
                empty_out = self.run_classify_stdin("", mode=mode, include_metadata=True)
                self.assertEqual(empty_out["prototype_browser"], "true")
                self.assertEqual(empty_out["conformance_static"], "true")

        for proto_path in (
            "docs/prototypes/index.html",
            "docs/prototypes/prototype_audit.py",
            "docs/prototypes/test_action_log_cli_drawer.py",
        ):
            with self.subTest(proto_path=proto_path):
                out = self.run_classify_stdin(f"{proto_path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["conformance_static"], "true")
                self.assertEqual(out["prototype_browser"], "true")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["tier"], "milestone-python")

        rust_out = self.run_classify_stdin("crates/pqvcs-cli/src/main.rs\n", mode="check", include_metadata=True)
        self.assertEqual(rust_out["prototype_browser"], "false")
        self.assertEqual(rust_out["linux_rust"], "true")

        workflow_out = self.run_classify_stdin(".github/workflows/check.yml\n", mode="check", include_metadata=True)
        self.assertEqual(workflow_out["prototype_browser"], "true")
        self.assertEqual(workflow_out["linux_rust"], "true")

    def test_check_workflow_wires_prototype_static_and_browser_jobs(self) -> None:
        workflow_text = _CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_block = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn("prototype_browser: ${{ steps.scope.outputs.prototype_browser }}", scope_block)

        conformance_block = self._extract_check_workflow_job_body(workflow_text, "linux_conformance_static")
        self.assertIn("python3 docs/prototypes/prototype_audit.py --json", conformance_block)
        self.assertIn("python3 -m unittest docs/prototypes/test_prototype_audit.py", conformance_block)
        self.assertIn("docs/prototypes/test_prototype_css_audit.py", conformance_block)
        self.assertIn("docs/prototypes/test_prototype_json_envelope_audit.py", conformance_block)

        automation_block = self._extract_check_workflow_job_body(workflow_text, "linux_automation")
        self.assertIn("python3 -m unittest docs/prototypes/test_prototype_css_audit.py", automation_block)
        self.assertIn("python3 -m unittest docs/prototypes/test_prototype_json_envelope_audit.py", automation_block)

        docs_static_block = self._extract_check_workflow_job_body(workflow_text, "linux_docs_static")
        self.assertIn("python3 -m unittest docs/prototypes/test_prototype_css_audit.py", docs_static_block)
        self.assertIn("python3 -m unittest docs/prototypes/test_prototype_json_envelope_audit.py", docs_static_block)

        browser_block = self._extract_check_workflow_job_body(workflow_text, "linux_prototype_browser")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.prototype_browser == 'true'",
            browser_block,
        )
        self.assertIn("runs-on: ubuntu-latest", browser_block)
        self.assertIn("PLAYWRIGHT_VERSION:", browser_block)
        job_header = browser_block.split("\n    steps:\n", 1)[0]
        self.assertNotIn("runner.", job_header)
        self.assertIn("path: ${{ runner.temp }}/ms-playwright", browser_block)
        self.assertIn("PLAYWRIGHT_BROWSERS_PATH: ${{ runner.temp }}/ms-playwright", browser_block)
        self.assertIn("PLAYWRIGHT_VENV: ${{ runner.temp }}/playwright-venv", browser_block)
        self.assertIn('python3 -m venv "${PLAYWRIGHT_VENV}"', browser_block)
        self.assertNotIn("python3 -m pip install", browser_block)
        self.assertIn("playwright==${PLAYWRIGHT_VERSION}", browser_block)
        self.assertIn('printf \'%s\\n\' "${PLAYWRIGHT_VENV}/bin" >> "$GITHUB_PATH"', browser_block)
        self.assertIn("playwright-chromium-${{ runner.os }}-${{ runner.arch }}-${{ env.PLAYWRIGHT_VERSION }}", browser_block)
        self.assertIn("python3 docs/prototypes/run_browser_tests.py", browser_block)
        self.assertNotIn("python3 docs/prototypes/test_home_workbench.py", browser_block)

        discovered = [p.name for p in discover_playwright_suites()]
        self.assertEqual(discovered, sorted(discovered))
        expected_suites = {
            "test_action_log_cli_drawer.py",
            "test_conflict_resolver_keyboard.py",
            "test_cross_view_state_sync.py",
            "test_focus_manager.py",
            "test_git_bridge_workbench.py",
            "test_home_workbench.py",
            "test_keyboard_widgets.py",
            "test_more_views_workbench.py",
            "test_offline_proofs_lab.py",
            "test_pr_workbench_and_cli_coverage.py",
            "test_sticky_header_focus.py",
            "test_workbench_cli_browser.py",
        }
        self.assertTrue(
            expected_suites.issubset(discovered),
            f"Missing expected Playwright suites: {sorted(expected_suites - set(discovered))}",
        )
        for static_audit_mod in (
            "test_prototype_audit.py",
            "test_prototype_audit_parity.py",
            "test_prototype_css_audit.py",
            "test_prototype_json_envelope_audit.py",
        ):
            self.assertNotIn(static_audit_mod, discovered)

        linux_gate_body = self._extract_check_workflow_job_body(workflow_text, "linux")
        self.assertIn("linux_prototype_browser", linux_gate_body)
        self.assertIn("SCOPE_PROTOTYPE_BROWSER: ${{ needs.scope.outputs.prototype_browser }}", linux_gate_body)
        self.assertIn("LINUX_PROTOTYPE_BROWSER_RESULT: ${{ needs.linux_prototype_browser.result }}", linux_gate_body)

        gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match)
        assert gate_match is not None
        gate_script = textwrap.dedent(gate_match.group(1))

        base_proto_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_CONFORMANCE_STATIC": "true",
            "SCOPE_DOCS_STATIC": "true",
            "SCOPE_PROTOTYPE_BROWSER": "true",
            "SCOPE_ACTIONS": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "LINUX_SECONDARY_LANES": "[]",
            "LINUX_AUTOMATION_RESULT": "skipped",
            "LINUX_CONFORMANCE_STATIC_RESULT": "success",
            "LINUX_DOCS_STATIC_RESULT": "success",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_E5_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
        }
        proto_cases = [
            ("prototype_browser_required_success_passes", {**base_proto_env, "LINUX_PROTOTYPE_BROWSER_RESULT": "success"}, 0, "verify=false"),
            ("prototype_browser_required_skipped_fails", {**base_proto_env, "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped"}, 1, None),
            ("prototype_browser_required_failure_fails", {**base_proto_env, "LINUX_PROTOTYPE_BROWSER_RESULT": "failure"}, 1, None),
            (
                "rust_only_with_prototype_browser_skipped_passes",
                {
                    **base_proto_env,
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_DOCS_STATIC": "false",
                    "SCOPE_PROTOTYPE_BROWSER": "false",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_DOCS_STATIC_RESULT": "skipped",
                    "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_CLI_SMOKE_RESULT": "success",
                },
                0,
                "verify=false",
            ),
        ]
        self.run_gate_script_cases(
            gate_script,
            proto_cases,
            base_env=BASE_LINUX_GATE_ENV,
            use_github_output=True,
            subtest_key="prototype_browser_gate_case",
        )
