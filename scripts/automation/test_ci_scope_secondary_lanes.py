import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.ci_scope_secondary_windows_test import WINDOWS_GATE_CASES
except ModuleNotFoundError:
    from ci_scope_secondary_windows_test import WINDOWS_GATE_CASES

from ci_scope_test_support import (
    BASE_LINUX_GATE_ENV,
    BASH,
    CHECK_WORKFLOW,
    CiScopeTestBase,
    LINUX_GATE_BASE_ENV,
    assert_docs_static_workflow_contract,
    docs_static_linux_gate_cases,
    static_scripts_windows_gate_cases,
)


class CiScopeSecondaryLanesTest(CiScopeTestBase):
    def test_check_workflow_secondary_lane_gating_and_gate_contracts(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        for expected in (
            "binary_replay: ${{ steps.scope.outputs.binary_replay }}",
            "fault: ${{ steps.scope.outputs.fault }}",
            "no_default: ${{ steps.scope.outputs.no_default }}",
            "linux_fault: ${{ steps.scope.outputs.linux_fault }}",
            "linux_no_default: ${{ steps.scope.outputs.linux_no_default }}",
            "windows_fault: ${{ steps.scope.outputs.windows_fault }}",
            "windows_no_default: ${{ steps.scope.outputs.windows_no_default }}",
            "macos_fault: ${{ steps.scope.outputs.macos_fault }}",
            "macos_no_default: ${{ steps.scope.outputs.macos_no_default }}",
            "e5: ${{ steps.scope.outputs.e5 }}",
            "doctest: ${{ steps.scope.outputs.doctest }}",
            "linux_secondary_lanes: ${{ steps.scope.outputs.linux_secondary_lanes }}",
            "windows_secondary_lanes: ${{ steps.scope.outputs.windows_secondary_lanes }}",
        ):
            self.assertIn(expected, scope_body)
        for removed_output in ("windows_secondary_build_lanes:", "windows_secondary_shards:"):
            self.assertNotIn(removed_output, scope_body)

        linux_secondary = self._extract_check_workflow_job_body(workflow_text, "linux_secondary")
        self.assertIn("if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.linux_fault == 'true' || needs.scope.outputs.linux_no_default == 'true')", linux_secondary)
        self.assertIn("lane: ${{ fromJSON(needs.scope.outputs.linux_secondary_lanes || '[]') }}", linux_secondary)

        linux_build = self._extract_check_workflow_job_body(workflow_text, "linux_build")
        self.assertIn(
            "SCOPE_E5: ${{ needs.scope.outputs.e5 == 'true' || needs.scope.outputs.binary_replay == 'true' }}",
            linux_build,
        )
        self.assertIn('scripts/check.sh --ci-build --scope-e5 "${SCOPE_E5}"', linux_build)
        upload_linux_batch_match = re.search(
            r"^      - name: Upload Linux build artifacts\n(.*?)(?=^      - |\Z)",
            linux_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(upload_linux_batch_match, "missing Upload Linux build artifacts step in linux_build")
        assert upload_linux_batch_match is not None
        self.assertIn('"name": "linux-e5-test-adapter"', upload_linux_batch_match.group(1))
        self.assertIn(
            '"enabled": ${{ needs.scope.outputs.e5 == \'true\' || needs.scope.outputs.binary_replay == \'true\' }}',
            upload_linux_batch_match.group(1),
        )

        linux_e5 = self._extract_check_workflow_job_body(workflow_text, "linux_e5")
        for expected in (
            "needs: [scope, linux_build]",
            "if: \"!cancelled() && needs.scope.result == 'success' && needs.scope.outputs.skip != 'true' && ((needs.scope.outputs.linux_rust == 'true' && (needs.scope.outputs.e5 == 'true' || needs.scope.outputs.binary_replay == 'true') && needs.linux_build.result == 'success') || (needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true'))\"",
            "name: linux-nextest-helpers",
            "name: linux-e5-nextest-archive",
            "name: linux-e5-test-adapter",
            'scripts/check.sh --ci-lane E5 --archive-file "${RUNNER_TEMP}/linux-e5-nextest-archive.tar.zst"',
            "id: ord_cache_key",
            "scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli",
            "id: ord_cache",
            "uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0",
            "key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}",
            "path: target/debug/ord",
            "if: needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true'",
            "if: needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true' && steps.ord_cache.outputs.cache-hit != 'true'",
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true' && steps.ord_cache.outputs.cache-hit != 'true'",
            "uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0",
            "continue-on-error: true",
            "uses: ./actions/setup-rust-toolchain",
            "uses: ./actions/cargo-registry-cache",
            "scripts/aws-lc-prefix.py cache-key",
            "path: ~/.cache/aws-lc-prefix",
            "scripts/aws-lc-prefix.py verify --prefix ~/.cache/aws-lc-prefix",
            "cargo build --locked -q -p pqvcs-cli --bin ord",
            'ORD_M8_REPLAY_BIN="${PWD}/target/debug/ord" python3 -m unittest docs/m8/test_qualification_cases.py',
        ):
            self.assertIn(expected, linux_e5)
        self.assertNotIn("- name: Save target cache", linux_e5)

        linux_conformance_static = self._extract_check_workflow_job_body(workflow_text, "linux_conformance_static")
        for expected in (
            "if: env.PQVCS_RUN_AWS_LC_INTEGRATION != '0' && steps.boundary_cache.outputs.cache-hit != 'true' && runner.environment == 'github-hosted'",
            "scripts/aws-lc-prefix.py cache-key",
            "path: ~/.cache/aws-lc-prefix",
            "scripts/aws-lc-prefix.py verify --prefix ~/.cache/aws-lc-prefix",
        ):
            self.assertIn(expected, linux_conformance_static)

        self.assertIn(
            "  pull_request:\n    types: [opened, synchronize, reopened, ready_for_review]\n",
            workflow_text,
        )

        windows_build = self._extract_check_workflow_job_body(workflow_text, "windows_build")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
            windows_build,
        )
        self.assertNotIn("needs.scope.outputs.cache_pruning == 'true'\n", windows_build)
        upload_archive_match = re.search(
            r"^      - name: Upload Windows build artifacts\n(.*?)(?=^      - |\Z)",
            windows_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            upload_archive_match,
            "missing Upload Windows build artifacts step in windows_build",
        )
        assert upload_archive_match is not None
        self.assertIn('"name": "windows-nextest-archive-shard-1"', upload_archive_match.group(1))
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            upload_archive_match.group(1),
        )

        for job_name, expected_if, expected_needs in (
            (
                "windows_secondary_fault_build",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
                "needs: [scope]",
            ),
            (
                "windows_secondary_fault_shard",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_fault == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
                "needs: [scope, windows_secondary_fault_build]",
            ),
            (
                "windows_secondary_no_default_build",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
                "needs: [scope]",
            ),
            (
                "windows_secondary_no_default_shard",
                "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_no_default == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci'))",
                "needs: [scope, windows_secondary_no_default_build]",
            ),
        ):
            job_body = self._extract_check_workflow_job_body(workflow_text, job_name)
            self.assertIn(expected_if, job_body)
            self.assertIn(expected_needs, job_body)
            self.assertNotIn("needs.scope.outputs.cache_pruning == 'true'\n", job_body)
        for job_name, lane in (
            ("windows_secondary_fault_build", "FaultTests"),
            ("windows_secondary_no_default_build", "NoDefaultTests"),
        ):
            build_body = self._extract_check_workflow_job_body(workflow_text, job_name)
            upload_match = re.search(
                rf"^      - name: Upload Windows {lane} nextest archive\n(.*?)(?=^      - |\Z)",
                build_body,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(upload_match, f"missing archive upload step in {job_name}")
            assert upload_match is not None
            self.assertIn(
                "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
                upload_match.group(1),
            )
        windows_static = self._extract_check_workflow_job_body(
            workflow_text, "windows_static"
        )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.windows_static == 'true'",
            windows_static,
        )
        self.assertNotIn("-CiLane E5", windows_static)
        self.assertNotIn("cargo-nextest", windows_static)
        windows_build = self._extract_check_workflow_job_body(
            workflow_text, "windows_build"
        )
        for expected in (
            "SCOPE_E5: ${{ needs.scope.outputs.e5 == 'true' || needs.scope.outputs.binary_replay == 'true' }}",
            './scripts/check.ps1 -CiBuild -ScopeE5 "$env:SCOPE_E5"',
            "- name: Upload Windows build artifacts",
            '"name": "windows-e5-test-adapter"',
            '"paths": ["target/debug/pqvcs-e5-test-adapter.exe"]',
        ):
            self.assertIn(expected, windows_build)
        upload_windows_batch_match = re.search(
            r"^      - name: Upload Windows build artifacts\n(.*?)(?=^      - |\Z)",
            windows_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(upload_windows_batch_match, "missing Upload Windows build artifacts step in windows_build")
        assert upload_windows_batch_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            upload_windows_batch_match.group(1),
        )
        self.assertIn(
            '"enabled": ${{ needs.scope.outputs.e5 == \'true\' || needs.scope.outputs.binary_replay == \'true\' }}',
            upload_windows_batch_match.group(1),
        )
        linux_build = self._extract_check_workflow_job_body(
            workflow_text, "linux_build"
        )
        upload_linux_qual_match = re.search(
            r"^      - name: Upload Linux build artifacts\n(.*?)(?=^      - |\Z)",
            linux_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            upload_linux_qual_match,
            "missing Upload Linux build artifacts step in linux_build",
        )
        assert upload_linux_qual_match is not None
        self.assertNotIn('"name": "linux-qualification-adapter"', upload_linux_qual_match.group(1))
        self.assertIn("pqvcs-feature-qualification-adapter", upload_linux_qual_match.group(1))
        linux_agg = self._extract_check_workflow_job_body(workflow_text, "linux")
        self.assertIn(
            "      - name: Download Linux qualification adapter\n"
            "        if: steps.gate.outputs.verify == 'true'\n"
            "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n"
            "        with:\n"
            "          name: linux-nextest-helpers\n"
            "          path: ${{ runner.temp }}/adapter\n",
            linux_agg,
        )
        windows_e5 = self._extract_check_workflow_job_body(
            workflow_text, "windows_e5"
        )
        for expected in (
            "name: check (windows E5)",
            "needs: [scope, windows_build]",
            "if: \"!cancelled() && needs.scope.result == 'success' && needs.scope.outputs.skip != 'true' && (needs.windows_build.result == 'success' || needs.windows_build.result == 'skipped') && ((needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.e5 == 'true') || needs.scope.outputs.binary_replay == 'true')\"",
            "name: windows-nextest-helpers",
            "name: windows-e5-nextest-archive",
            "if: needs.windows_build.result == 'success'",
            "name: windows-e5-test-adapter",
            "- name: Download Windows ord binary",
            "name: windows-ord-binary",
            "path: ${{ runner.temp }}/ord-bin",
            "- name: Verify downloaded ord binary",
            "PQVCS_E5_TEST_ADAPTER_BIN: ${{ runner.temp }}\\adapter\\pqvcs-e5-test-adapter.exe",
            "      - name: Run Windows E5 checks (archive)\n"
            "        if: needs.windows_build.result == 'success'\n"
            "        shell: pwsh\n"
            "        env:\n"
            "          PQVCS_E5_TEST_ADAPTER_BIN: ${{ runner.temp }}\\adapter\\pqvcs-e5-test-adapter.exe\n"
            "          ORD_M8_REPLAY_BIN: ${{ runner.temp }}\\ord-bin\\ord.exe\n"
            '        run: ./scripts/check.ps1 -CiLane E5 -ArchiveFile "$env:RUNNER_TEMP\\windows-e5-nextest-archive.tar.zst"',
            "key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}",
            "- name: Stage cached ord binary (standalone)",
            "ORD_M8_REPLAY_BIN=$replayBin",
            "key: rust-target-build-${{ runner.os }}-${{ runner.arch }}-",
            "      - name: Run Windows E5 checks (standalone)\n"
            "        if: needs.windows_build.result != 'success' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.e5 == 'true'\n"
            "        shell: pwsh\n"
            '        run: ./scripts/check.ps1 -CiLane E5 -ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
            "- name: Build ord binary (standalone binary replay)",
            "run: cargo build --locked -q -p pqvcs-cli --bin ord",
            "- name: Save ord binary cache (standalone binary replay)",
            "- name: Run Windows E5 binary replay (standalone)",
            "python -m unittest docs/m8/test_qualification_cases.py",
        ):
            self.assertIn(expected, windows_e5)
        self.assertLess(
            windows_e5.index("- name: Stage cached ord binary (standalone)"),
            windows_e5.index("- name: Restore target cache"),
            "windows_e5 must stage cached ord.exe before Restore target cache",
        )
        for forbidden in (
            "windows_pr_core_build",
            "windows-pr-core-e5-archive",
            "windows-pr-core-e5-test-adapter",
            "Run Windows E5 checks (PR core archive)",
            "rust-target-E5-",
            "- name: Save target cache",
        ):
            self.assertNotIn(forbidden, windows_e5)
        for removed_job in (
            "windows_fault_build",
            "windows_fault",
            "windows_secondary",
            "windows_secondary_build",
            "windows_secondary_shard",
            "windows_secondary_no_default",
        ):
            self.assertNotIn(f"\n  {removed_job}:\n", workflow_text)

        # Exercise check (linux) gate script with per-lane combinations.
        linux_gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            self._extract_check_workflow_job_body(workflow_text, "linux"),
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(linux_gate_match)
        assert linux_gate_match is not None
        linux_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in linux_gate_match.group(1).splitlines()
        )

        base_linux_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "true",
            "SCOPE_ACTIONS": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_FAULT": "false",
            "SCOPE_NO_DEFAULT": "false",
            "SCOPE_E5": "false",
            "LINUX_SECONDARY_LANES": "[]",
            "LINUX_AUTOMATION_RESULT": "success",
            "LINUX_BUILD_RESULT": "success",
            "LINUX_STATIC_RESULT": "success",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "success",
            "LINUX_CLI_SMOKE_RESULT": "success",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
        }
        linux_cases = (
            (
                "all_secondary_disabled_and_skipped_passes_without_verify",
                dict(base_linux_env),
                0,
                "verify=false",
            ),
            (
                "e5_only_succeeds_without_four_lane_verify",
                {**base_linux_env, "SCOPE_E5": "true", "LINUX_E5_RESULT": "success"},
                0,
                "verify=false",
            ),
            (
                "e5_enabled_but_linux_e5_skipped_fails",
                {**base_linux_env, "SCOPE_E5": "true", "LINUX_E5_RESULT": "skipped"},
                1,
                None,
            ),
            (
                "fault_and_no_default_enabled_verifies_evidence",
                {
                    **base_linux_env,
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection"]',
                    "LINUX_SECONDARY_RESULT": "success",
                },
                0,
                "verify=true",
            ),
            (
                "missing_scope_flags_fail_closed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "",
                    "SCOPE_NO_DEFAULT": "",
                    "SCOPE_E5": "",
                    "SCOPE_DOCTEST": "",
                    "LINUX_SECONDARY_LANES": "",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_CLI_SMOKE_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "static_scripts_only_with_linux_static_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "static_scripts_only_with_linux_static_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "static_scripts_only_with_linux_static_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "failure",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "conformance_static_only_with_job_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "conformance_static_only_with_job_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "conformance_static_only_with_job_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "binary_replay_only_with_linux_e5_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_BINARY_REPLAY": "true",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_E5_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "binary_replay_only_with_linux_e5_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_BINARY_REPLAY": "true",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_E5_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "binary_replay_only_with_linux_e5_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_BINARY_REPLAY": "true",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_E5_RESULT": "failure",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "decoupled_linux_fault_only_passes_when_secondary_succeeds",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_LINUX_FAULT": "true",
                    "SCOPE_LINUX_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": '["FaultInjection"]',
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_E5_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "decoupled_linux_fault_only_fails_when_secondary_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_LINUX_FAULT": "true",
                    "SCOPE_LINUX_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": '["FaultInjection"]',
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_E5_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            *docs_static_linux_gate_cases(),
        )

        self.run_gate_script_cases(
            linux_gate_script, list(linux_cases),
            base_env={**BASE_LINUX_GATE_ENV, **LINUX_GATE_BASE_ENV, "SCOPE_DOCTEST": "false"},
            use_github_output=True, subtest_key="linux_gate_case",
        )

        # Exercise check (windows) gate script with per-lane combinations.
        windows_gate_body = self._extract_check_workflow_job_body(workflow_text, "windows")
        self.assertIn(
            "SCOPE_CACHE_PRUNING: ${{ needs.scope.outputs.cache_pruning }}",
            windows_gate_body,
        )
        windows_gate_match = re.search(
            r"^      - name: Require Windows checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            windows_gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(windows_gate_match)
        assert windows_gate_match is not None
        windows_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in windows_gate_match.group(1).splitlines()
        )

        pr_e5_windows_cases = (
            (
                "pr_without_full_ci_e5_with_pr_core_build_and_windows_e5_succeeded_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                    "WINDOWS_E5_RESULT": "success",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_e5_with_failed_pr_core_build_and_skipped_windows_e5_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_PR_CORE_BUILD_RESULT": "failure",
                    "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                    "WINDOWS_E5_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
        )
        windows_cases = (*WINDOWS_GATE_CASES, *pr_e5_windows_cases, *static_scripts_windows_gate_cases())

        self.run_gate_script_cases(
            windows_gate_script,
            [(label, env_overrides, expected_rc, None) for label, env_overrides, expected_rc in windows_cases],
            base_env={
                "SCOPE_DOCTEST": "false",
                "WINDOWS_E5_RESULT": "skipped",
                "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
                "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
                "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
                "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
                "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
                "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
                "SCOPE_SENTRY_SIDECAR": "false",
                "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped",
                "SCOPE_ORD_TUI": "false",
                "WINDOWS_ORD_TUI_RESULT": "skipped",
                "SCOPE_VSCODE_EXTENSION": "false",
                "WINDOWS_VSCODE_EXTENSION_RESULT": "skipped",
            },
            use_github_output=False,
            subtest_key="windows_gate_case",
        )


if __name__ == "__main__":
    unittest.main()
