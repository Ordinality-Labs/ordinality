"""Mixin and helpers for CI scope conformance and public-docs routing tests."""

from __future__ import annotations

BASE_LINUX_GATE_ENV = {
    "SCOPE_CONFORMANCE_STATIC": "false",
    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
    "SCOPE_DOCS_STATIC": "false",
    "LINUX_DOCS_STATIC_RESULT": "skipped",
    "SCOPE_VERIFY_PROOF_ACTION": "false",
    "SCOPE_SENTRY_SIDECAR": "false",
    "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
    "LINUX_E5_RESULT": "skipped",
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
                "SCOPE_ACTIONS": "false",
                "SCOPE_SIGN_ACTION": "false",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "SCOPE_DOCTEST": "false",
                "LINUX_SECONDARY_LANES": "[]",
                "LINUX_AUTOMATION_RESULT": "skipped",
                "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                "LINUX_DOCS_STATIC_RESULT": docs_result,
                "LINUX_BUILD_RESULT": "skipped",
                "LINUX_STATIC_RESULT": "skipped",
                "LINUX_SECONDARY_RESULT": "skipped",
                "LINUX_SHARD_RESULT": "skipped",
                "LINUX_REFUSALS_RESULT": "skipped",
                "LINUX_E5_RESULT": "skipped",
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
                {"docs_static": "true", "rust": "false", "linux_rust": "false", "tier": "docs"},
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
                {"docs_static": "true", "rust": "false", "linux_rust": "false", "tier": "docs"},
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
                "scripts/onramp-action-test.sh",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "macos_rust": "true",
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
        for path in ("docs/onramp/format.md", "scripts/onramp-action-test.sh"):
            with self.subTest(codeql_path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql")["rust"], "false"
                )
