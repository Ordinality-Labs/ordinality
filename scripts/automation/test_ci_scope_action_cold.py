"""Tests for action_cold scope gating, nightly cold verification, and warm verify-proof profile/cache."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from scripts.automation.ci_scope_conformance_test import BASE_LINUX_GATE_ENV
    from scripts.automation.ci_scope_pulumi_test import LINUX_GATE_BASE_ENV
    from scripts.automation.ci_scope_test_support import (
        BASH,
        CHECK_WORKFLOW,
        CiScopeTestBase,
        ROOT,
        SCRIPT,
        git,
    )
except ModuleNotFoundError:
    from ci_scope_conformance_test import BASE_LINUX_GATE_ENV
    from ci_scope_pulumi_test import LINUX_GATE_BASE_ENV
    from ci_scope_test_support import (
        BASH,
        CHECK_WORKFLOW,
        CiScopeTestBase,
        ROOT,
        SCRIPT,
        git,
    )

NIGHTLY_WORKFLOW = ROOT / ".github" / "workflows" / "nightly.yml"


def _extract_linux_gate_script(workflow_text: str) -> str:
    gate_run_match = re.search(
        r"      - name: Require Linux checks to pass\n.*?        run: \|\n(.*?)(?=\n      - name:|\n  [A-Za-z0-9_-]+:|\Z)",
        workflow_text,
        flags=re.DOTALL,
    )
    assert gate_run_match is not None, "missing Require Linux checks to pass run script"
    return "\n".join(
        line[10:] if line.startswith(" " * 10) else line
        for line in gate_run_match.group(1).splitlines()
    )


def _extract_map_failed_job_function(script_text: str) -> str:
    match = re.search(
        r"^map_failed_job_to_flags\(\)\s*\{.*?^\}",
        script_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match is not None, "missing map_failed_job_to_flags() in scripts/ci-scope.sh"
    return match.group(0)


class ActionColdAndWarmVerifyProofTests(CiScopeTestBase):
    def test_action_cold_classification_matrix(self) -> None:
        non_cold_cases = (
            ("crates/pqvcs-cli/src/main.rs", {"verify_proof_action": "true", "verify_provenance_action": "true", "action_cold": "false"}),
            ("crates/pqvcs-sign/src/main.rs", {"sign_action": "true", "action_cold": "false"}),
            ("actions/setup-ci-tools/action.yml", {"action_cold": "false"}),
            ("actions/restore-aws-lc-prefix/action.yml", {"action_cold": "false"}),
            ("actions/cargo-registry-cache/action.yml", {"action_cold": "false"}),
            ("actions/verify-proof/README.md", {"verify_proof_action": "false", "action_cold": "false"}),
            ("actions/verify-provenance/README.md", {"verify_provenance_action": "false", "verify_proof_action": "false", "action_cold": "false", "automation": "true", "docs_static": "true"}),
            ("examples/ci/verify-provenance.yml", {"automation": "true", "action_cold": "false"}),
            ("actions/sign/README.md", {"sign_action": "false", "action_cold": "false"}),
            ("README.md", {"action_cold": "false"}),
            ("docs/README.md", {"action_cold": "false"}),
            ("scripts/check.sh", {"action_cold": "false"}),
        )
        for path, expected in non_cold_cases:
            with self.subTest(non_cold_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                for key, val in expected.items():
                    self.assertEqual(out[key], val, f"{path}: expected {key}={val}, got {out[key]}")

        helper_plus_cli = self.run_classify_stdin(
            "actions/setup-ci-tools/action.yml\ncrates/pqvcs-cli/src/main.rs\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(helper_plus_cli["verify_proof_action"], "true")
        self.assertEqual(helper_plus_cli["action_cold"], "false")

        cold_paths = (
            "actions/sign/action.yml",
            "actions/verify-proof/action.yml",
            "actions/verify-proof/run.sh",
            "actions/verify-provenance/action.yml",
            "actions/verify-provenance/run.sh",
            "actions/fetch-preview-binary.sh",
            "actions/verify-common.sh",
            "scripts/fetch-release-binary.sh",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".github/workflows/check.yml",
        )
        for path in cold_paths:
            with self.subTest(cold_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["action_cold"], "true", f"{path} should set action_cold=true")
                if path.startswith("actions/verify-provenance/"):
                    self.assertEqual(out["automation"], "true", f"{path} should set automation=true")
                    self.assertEqual(out["verify_provenance_action"], "true", f"{path} should set verify_provenance_action=true")
                if path == "actions/verify-common.sh":
                    self.assertEqual(out["automation"], "true")
                    self.assertEqual(out["verify_proof_action"], "true")
                    self.assertEqual(out["verify_provenance_action"], "true")
                    self.assertEqual(out["sign_action"], "false")
                    self.assertEqual(out["linux_rust"], "false")
                    self.assertEqual(out["windows_rust"], "false")
                    self.assertEqual(out["macos_rust"], "false")

        # Fail-closed on empty diff
        empty_out = self.run_classify_stdin("", mode="check", include_metadata=True)
        self.assertEqual(empty_out["action_cold"], "true")

    def test_action_cold_gha_mode_and_fail_closed(self) -> None:
        # PR touching pqvcs-kernel sets warm sign/verify_proof via graph, keeps action_cold=false
        kernel_out = self.run_gha_mode(
            self._workspace_template_repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": self._workspace_base_sha,
                "HEAD_SHA": self._workspace_pr_shas["kernel_src"],
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(kernel_out["sign_action"], "true")
        self.assertEqual(kernel_out["verify_proof_action"], "true")
        self.assertEqual(kernel_out["verify_provenance_action"], "true")
        self.assertEqual(kernel_out["action_cold"], "false")

        # Graph resolution failure (missing Cargo.toml while Rust file changed) fails closed -> action_cold=true
        no_cargo_repo, no_cargo_base = self.init_repo()
        cli_file = no_cargo_repo / "crates" / "pqvcs-cli" / "src" / "main.rs"
        cli_file.parent.mkdir(parents=True, exist_ok=True)
        cli_file.write_text("fn main() {}\n", encoding="utf-8")
        git(no_cargo_repo, "add", "crates/pqvcs-cli/src/main.rs")
        git(no_cargo_repo, "commit", "-m", "cli change without Cargo.toml")
        no_cargo_out = self.run_gha_mode(
            no_cargo_repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": no_cargo_base,
                "HEAD_SHA": git(no_cargo_repo, "rev-parse", "HEAD"),
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(no_cargo_out["action_cold"], "true")

        # PR touching root Cargo.toml sets action_cold=true
        cargo_out = self.run_gha_mode(
            self._workspace_template_repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": self._workspace_base_sha,
                "HEAD_SHA": self._workspace_pr_shas["root_cargo_toml"],
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(cargo_out["action_cold"], "true")

        # PR touching scripts/fetch-release-binary.sh sets action_cold=true
        fetch_out = self.run_gha_mode(
            self._workspace_template_repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": self._workspace_base_sha,
                "HEAD_SHA": self._workspace_pr_shas["bench_plus_fetch_release"],
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(fetch_out["action_cold"], "true")

        # Fail-closed when git diff cannot resolve BASE_SHA
        head = git(no_cargo_repo, "rev-parse", "HEAD")
        fail_closed = self.run_gha_mode(
            no_cargo_repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": "deadbeef" * 5,
                "HEAD_SHA": head,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(fail_closed["action_cold"], "true")
        self.assertEqual(fail_closed["rust"], "true")

    def test_rerun_failed_job_mapping_isolates_cold_action_flags(self) -> None:
        func_body = _extract_map_failed_job_function(SCRIPT.read_text(encoding="utf-8"))
        probe_script = (
            f"{func_body}\n"
            'mode="check"\n'
            'force_action_cold=false; force_sign_action=false; force_verify_proof_action=false; force_verify_provenance_action=false\n'
            'map_failed_job_to_flags "$1"\n'
            'printf "force_action_cold=%s\\nforce_sign_action=%s\\nforce_verify_proof_action=%s\\nforce_verify_provenance_action=%s\\n" '
            '"$force_action_cold" "$force_sign_action" "$force_verify_proof_action" "$force_verify_provenance_action"\n'
        )
        cases = (
            ("linux_sign_action_cold", "true", "true", "false", "false"),
            ("check (linux sign action cold runner)", "true", "true", "false", "false"),
            ("linux_verify_proof_action_cold", "true", "false", "true", "false"),
            ("check (linux verify-proof action cold runner)", "true", "false", "true", "false"),
            ("linux_verify_provenance_action_cold", "true", "false", "false", "true"),
            ("check (linux verify-provenance action cold runner)", "true", "false", "false", "true"),
            ("linux_sign_action", "false", "true", "false", "false"),
            ("check (linux sign action)", "false", "true", "false", "false"),
            ("linux_verify_proof_action", "false", "false", "true", "false"),
            ("check (linux verify-proof action)", "false", "false", "true", "false"),
            ("linux_verify_provenance_action", "false", "false", "false", "true"),
            ("check (linux verify-provenance action)", "false", "false", "false", "true"),
            ("linux_build", "false", "false", "false", "false"),
        )
        for job_name, exp_cold, exp_sign, exp_verify, exp_prov in cases:
            with self.subTest(job_name=job_name):
                res = subprocess.run(
                    [BASH, "-euo", "pipefail", "-c", probe_script, "--", job_name],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                kv = dict(line.split("=", 1) for line in res.stdout.strip().splitlines())
                self.assertEqual(kv["force_action_cold"], exp_cold)
                self.assertEqual(kv["force_sign_action"], exp_sign)
                self.assertEqual(kv["force_verify_proof_action"], exp_verify)
                self.assertEqual(kv["force_verify_provenance_action"], exp_prov)

    def test_check_workflow_cold_gating_and_linux_gate_matrix(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn("action_cold: ${{ steps.scope.outputs.action_cold }}", scope_body)

        for job_name, scope_key in (
            ("linux_sign_action_cold", "sign_action"),
            ("linux_verify_proof_action_cold", "verify_proof_action"),
            ("linux_verify_provenance_action_cold", "verify_provenance_action"),
        ):
            body = self._extract_check_workflow_job_body(workflow_text, job_name)
            expected_if = (
                f"if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.{scope_key} == 'true' && "
                "(needs.scope.outputs.action_cold == 'true' || github.event_name == 'workflow_dispatch' || "
                "contains(github.event.pull_request.labels.*.name, 'full-ci'))"
            )
            self.assertIn(expected_if, body)
            self.assertNotIn("github.event_name == 'push'", body)

        gate_script = _extract_linux_gate_script(workflow_text)

        def base_env(**overrides: str) -> dict[str, str]:
            env = {
                "EVENT_NAME": "pull_request",
                "FULL_CI": "false",
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_LINUX_RUST": "false",
                "SCOPE_STATIC_SCRIPTS": "false",
                "SCOPE_ACTIONS": "true",
                "SCOPE_AUTOMATION": "false",
                "SCOPE_M8_LAB": "false",
                "SCOPE_SIGN_ACTION": "false",
                "SCOPE_VERIFY_PROOF_ACTION": "false",
                "SCOPE_VERIFY_PROVENANCE_ACTION": "false",
                "SCOPE_ACTION_COLD": "false",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "SCOPE_DOCTEST": "false",
                "LINUX_SECONDARY_LANES": "[]",
                "LINUX_AUTOMATION_RESULT": "skipped",
                "LINUX_BUILD_RESULT": "skipped",
                "LINUX_STATIC_RESULT": "skipped",
                "LINUX_SECONDARY_RESULT": "skipped",
                "LINUX_SHARD_RESULT": "skipped",
                "LINUX_SIGN_ACTION_RESULT": "skipped",
                "LINUX_SIGN_ACTION_COLD_RESULT": "skipped",
                "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                "LINUX_VERIFY_PROOF_ACTION_COLD_RESULT": "skipped",
                "LINUX_VERIFY_PROVENANCE_ACTION_RESULT": "skipped",
                "LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT": "skipped",
            }
            env.update(overrides)
            return env

        cases = [
            (
                "push_non_cold_verify_proof_passes_when_cold_skipped",
                base_env(EVENT_NAME="push", SCOPE_VERIFY_PROOF_ACTION="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success"),
                0,
                "verify=false",
            ),
            (
                "push_non_cold_sign_action_passes_when_cold_skipped",
                base_env(EVENT_NAME="push", SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="success"),
                0,
                "verify=false",
            ),
            (
                "pr_action_cold_verify_proof_fails_when_cold_skipped",
                base_env(SCOPE_VERIFY_PROOF_ACTION="true", SCOPE_ACTION_COLD="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success"),
                1,
                None,
            ),
            (
                "pr_action_cold_sign_action_fails_when_cold_skipped",
                base_env(SCOPE_SIGN_ACTION="true", SCOPE_ACTION_COLD="true", LINUX_SIGN_ACTION_RESULT="success"),
                1,
                None,
            ),
            (
                "pr_action_cold_both_pass_when_cold_succeeds",
                base_env(
                    SCOPE_SIGN_ACTION="true",
                    SCOPE_VERIFY_PROOF_ACTION="true",
                    SCOPE_ACTION_COLD="true",
                    LINUX_SIGN_ACTION_RESULT="success",
                    LINUX_SIGN_ACTION_COLD_RESULT="success",
                    LINUX_VERIFY_PROOF_ACTION_RESULT="success",
                    LINUX_VERIFY_PROOF_ACTION_COLD_RESULT="success",
                ),
                0,
                "verify=false",
            ),
            (
                "workflow_dispatch_fails_when_verify_proof_cold_skipped",
                base_env(EVENT_NAME="workflow_dispatch", SCOPE_VERIFY_PROOF_ACTION="true", LINUX_VERIFY_PROOF_ACTION_RESULT="success"),
                1,
                None,
            ),
            (
                "workflow_dispatch_fails_when_sign_cold_skipped",
                base_env(EVENT_NAME="workflow_dispatch", SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="success"),
                1,
                None,
            ),
            (
                "full_ci_pr_fails_when_sign_cold_skipped",
                base_env(FULL_CI="true", SCOPE_SIGN_ACTION="true", LINUX_SIGN_ACTION_RESULT="success"),
                1,
                None,
            ),
            (
                "push_non_cold_verify_provenance_passes_when_cold_skipped",
                base_env(EVENT_NAME="push", SCOPE_VERIFY_PROVENANCE_ACTION="true", LINUX_VERIFY_PROVENANCE_ACTION_RESULT="success"),
                0,
                "verify=false",
            ),
            (
                "pr_action_cold_verify_provenance_fails_when_cold_skipped",
                base_env(SCOPE_VERIFY_PROVENANCE_ACTION="true", SCOPE_ACTION_COLD="true", LINUX_VERIFY_PROVENANCE_ACTION_RESULT="success"),
                1,
                None,
            ),
            (
                "pr_action_cold_verify_provenance_passes_when_cold_succeeds",
                base_env(
                    SCOPE_VERIFY_PROVENANCE_ACTION="true",
                    SCOPE_ACTION_COLD="true",
                    LINUX_VERIFY_PROVENANCE_ACTION_RESULT="success",
                    LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT="success",
                ),
                0,
                "verify=false",
            ),
        ]
        self.run_gate_script_cases(
            gate_script,
            cases,
            base_env={**BASE_LINUX_GATE_ENV, **LINUX_GATE_BASE_ENV, "SCOPE_DOCTEST": "false"},
            use_github_output=True,
            subtest_key="case",
        )

    def test_check_workflow_warm_verify_proof_release_profile_and_cache(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_proof_action")

        self.assertIn("needs: [scope, linux_build]", body)
        self.assertIn("VERIFY_PROOF_BUILD_PROFILE: release", body)
        self.assertNotIn("linux-nextest-archive", body)
        self.assertIn("- name: Download Linux ord binary", body)
        self.assertIn("name: linux-ord-binary", body)
        self.assertIn("path: ${{ runner.temp }}/ord-bin", body)
        self.assertIn("- name: Compute ord binary cache key", body)
        self.assertIn("id: ord_cache_key", body)
        self.assertIn("python3 scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli", body)
        self.assertIn("- name: Restore ord binary cache", body)
        self.assertIn("id: ord_cache", body)
        self.assertIn("path: target/debug/ord", body)
        self.assertIn("key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}", body)
        self.assertIn("- name: Verify downloaded ord binary", body)
        self.assertIn("if: needs.scope.outputs.linux_rust == 'true' || steps.ord_cache.outputs.cache-hit == 'true'", body)
        self.assertIn('ord_bin="${GITHUB_WORKSPACE}/target/debug/ord"', body)
        self.assertIn('chmod +x "$ord_bin"', body)
        self.assertIn('if [[ ! -x "$ord_bin" ]]; then', body)
        self.assertIn("- name: Start local preview archive server", body)
        self.assertIn("ORDINALITY_RELEASE_BASE_URL: ${{ steps.preview_server.outputs.base-url }}", body)
        self.assertIn("ORDINALITY_RELEASE_TAG: v0.1.0-preview.0", body)
        self.assertEqual(body.count('verify-attestation: "false"'), 2)
        self.assertIn("- name: Stop local preview archive server", body)
        self.assertIn("if: always() && steps.preview_server.outputs.server-pid != ''", body)
        self.assertIn('if [[ -e "$RUNNER_TEMP/ord-verify-proof-target" ]]; then', body)

        self.assertIn("- name: Restore verify-proof target cache", body)
        self.assertIn("path: ${{ runner.temp }}/ord-verify-proof-target", body)
        self.assertIn(
            "key: ord-verify-proof-target-${{ runner.os }}-${{ runner.arch }}-${{ env.VERIFY_PROOF_BUILD_PROFILE }}-${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-${{ needs.scope.outputs.cache_bucket }}",
            body,
        )
        self.assertNotIn("${{ github.sha }}", body)
        self.assertIn("restore-keys: |", body)
        self.assertIn(
            "ord-verify-proof-target-${{ runner.os }}-${{ runner.arch }}-${{ env.VERIFY_PROOF_BUILD_PROFILE }}-${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-",
            body,
        )
        self.assertIn(
            "ord-verify-proof-target-${{ runner.os }}-${{ runner.arch }}-${{ env.VERIFY_PROOF_BUILD_PROFILE }}-${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}-${{ hashFiles('rust-toolchain.toml') }}-",
            body,
        )
        self.assertIn(
            "ord-verify-proof-target-${{ runner.os }}-${{ runner.arch }}-${{ env.VERIFY_PROOF_BUILD_PROFILE }}-awslc1-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-",
            body,
        )
        self.assertIn(
            "ord-verify-proof-target-${{ runner.os }}-${{ runner.arch }}-${{ env.VERIFY_PROOF_BUILD_PROFILE }}-awslc1-${{ hashFiles('rust-toolchain.toml') }}-",
            body,
        )
        main_awslc_save_if = (
            "if: needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true'"
            " && runner.environment == 'github-hosted'"
            " && github.event_name == 'push' && github.ref == 'refs/heads/main'"
            " && steps.aws_lc_prefix.outputs.valid == 'true' && steps.verify_proof_target_cache.outputs.cache-hit != 'true'"
        )
        self.assertIn("- name: Restore source mtimes from verify-proof target cache", body)
        self.assertIn(
            "if: needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true' && runner.environment == 'github-hosted' && steps.verify_proof_target_cache.outputs.cache-matched-key != ''",
            body,
        )
        self.assertIn(
            'run: python3 scripts/prune-target-cache.py --restore-mtimes --target "${RUNNER_TEMP}/ord-verify-proof-target" --repo .',
            body,
        )
        self.assertIn("- name: Prepare verify-proof target cache pruning", body)
        self.assertIn(
            'run: python3 scripts/prune-target-cache.py --prepare --target "${RUNNER_TEMP}/ord-verify-proof-target" --marker "${RUNNER_TEMP}/verify-proof-target-cache-marker.json"',
            body,
        )
        self.assertIn("- name: Prune stale verify-proof target artifacts", body)
        self.assertIn(
            'run: python3 scripts/prune-target-cache.py --target "${RUNNER_TEMP}/ord-verify-proof-target" --repo . --marker "${RUNNER_TEMP}/verify-proof-target-cache-marker.json"',
            body,
        )
        self.assertIn("- name: Save verify-proof target cache", body)
        self.assertEqual(body.count(main_awslc_save_if), 3)
        self.assertEqual(body.count("build-profile: ${{ env.VERIFY_PROOF_BUILD_PROFILE }}"), 3)
        self.assertEqual(body.count('cache: "false"'), 3)
        self.assertIn('ord_bin="$RUNNER_TEMP/ord-verify-proof-target/${VERIFY_PROOF_BUILD_PROFILE}/ord"', body)
        self.assertNotIn('ord_bin="$RUNNER_TEMP/ord-verify-proof-target/release-dist/ord"', body)

    def test_check_workflow_cold_verify_proof_release_profile(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_proof_action_cold")

        self.assertIn("VERIFY_PROOF_BUILD_PROFILE: release", body)
        self.assertEqual(body.count("build-profile: ${{ env.VERIFY_PROOF_BUILD_PROFILE }}"), 2)
        self.assertEqual(body.count('cache: "false"'), 2)
        self.assertEqual(body.count('build-from-source: "true"'), 2)
        self.assertIn('ord_bin="$RUNNER_TEMP/ord-verify-proof-target/${VERIFY_PROOF_BUILD_PROFILE}/ord"', body)
        self.assertIn('[[ -x "$RUNNER_TEMP/ord-verify-proof-target/${VERIFY_PROOF_BUILD_PROFILE}/ord" ]]', body)
        self.assertIn('if [[ -e "$RUNNER_TEMP/ord-verify-proof-target" ]]; then', body)
        self.assertNotIn("release-dist", body)

    def test_nightly_workflow_runs_uncached_cold_action_jobs(self) -> None:
        nightly_text = NIGHTLY_WORKFLOW.read_text(encoding="utf-8")
        for job_name, action_uses in (
            ("sign_action_cold", "uses: ./actions/sign"),
            ("verify_proof_action_cold", "uses: ./actions/verify-proof"),
        ):
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                nightly_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in nightly.yml")
            assert match is not None
            body = match.group(1)
            self.assertIn(action_uses, body)
            self.assertIn('build-from-source: "true"', body)
            self.assertIn('cache: "false"', body)
            if job_name == "sign_action_cold":
                self.assertNotIn("build-profile: release", body)
                self.assertNotIn("VERIFY_PROOF_BUILD_PROFILE: release", body)
            else:
                self.assertIn("VERIFY_PROOF_BUILD_PROFILE: release", body)
                self.assertEqual(body.count("build-profile: ${{ env.VERIFY_PROOF_BUILD_PROFILE }}"), 2)
                self.assertEqual(body.count('cache: "false"'), 2)
                self.assertEqual(body.count('build-from-source: "true"'), 2)
                self.assertIn('ord_bin="$RUNNER_TEMP/ord-verify-proof-target/${VERIFY_PROOF_BUILD_PROFILE}/ord"', body)
                self.assertIn('[[ -x "$RUNNER_TEMP/ord-verify-proof-target/${VERIFY_PROOF_BUILD_PROFILE}/ord" ]]', body)
                self.assertNotIn('ord_bin="$RUNNER_TEMP/ord-verify-proof-target/release-dist/ord"', body)
                self.assertNotIn('[[ -x "$RUNNER_TEMP/ord-verify-proof-target/release-dist/ord" ]]', body)
                self.assertIn(
                    'if [[ -e "$RUNNER_TEMP/ord-verify-proof-target/release/ord" || -e "$RUNNER_TEMP/ord-verify-proof-target/release-dist/ord" ]]; then',
                    body,
                )

    def test_nightly_verify_proof_cold_binary_path_matches_action_profile_contract(self) -> None:
        by_name = {p.parent.name: p for p in ROOT.glob("actions/*/action.yml")}
        action_text = by_name["verify-proof"].read_text(encoding="utf-8")
        default_match = re.search(
            r"(?ms)^  build-profile:\n(.*?)(?=^  [A-Za-z0-9_-]+:|\noutputs:|\Z)",
            action_text,
        )
        self.assertIsNotNone(default_match, "missing build-profile input in actions/verify-proof/action.yml")
        assert default_match is not None
        default_value_match = re.search(r'(?m)^    default:\s*["\']?([^"\'\s]+)["\']?\s*$', default_match.group(1))
        self.assertIsNotNone(default_value_match, "missing default for build-profile in actions/verify-proof/action.yml")
        assert default_value_match is not None
        action_default_profile = default_value_match.group(1)

        nightly_text = NIGHTLY_WORKFLOW.read_text(encoding="utf-8")
        job_match = re.search(
            r"^  verify_proof_action_cold:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            nightly_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(job_match, "missing job verify_proof_action_cold in nightly.yml")
        assert job_match is not None
        job_body = job_match.group(1)

        job_env: dict[str, str] = {}
        env_match = re.search(
            r"(?ms)^    env:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            job_body,
        )
        if env_match is not None:
            for line in env_match.group(1).splitlines():
                kv = re.match(r"^\s{6}([A-Za-z_][A-Za-z0-9_]*):\s*(.+?)\s*$", line)
                if kv is not None:
                    job_env[kv.group(1)] = kv.group(2).strip("'\"")

        steps_match = re.search(r"(?ms)^    steps:\n(.*)$", job_body)
        self.assertIsNotNone(steps_match, "missing steps in verify_proof_action_cold")
        assert steps_match is not None
        raw_steps = re.split(r"(?m)^      - ", steps_match.group(1))

        action_profiles: list[str] = []
        checked_profiles: list[str] = []
        saw_dual_profile_guard = False

        for raw_step in raw_steps:
            if not raw_step.strip():
                continue
            if "uses: ./actions/verify-proof" in raw_step and 'build-from-source: "true"' in raw_step:
                bp_match = re.search(r"(?m)^\s+build-profile:\s*(.+?)\s*$", raw_step)
                if bp_match is None:
                    resolved = action_default_profile
                else:
                    raw_val = bp_match.group(1).strip("'\"")
                    expr_match = re.fullmatch(r"\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}", raw_val)
                    if expr_match is not None:
                        env_name = expr_match.group(1)
                        self.assertIn(env_name, job_env, f"undefined env var {env_name} in verify_proof_action_cold")
                        resolved = job_env[env_name]
                    else:
                        resolved = raw_val
                action_profiles.append(resolved)
                continue

            if "Unexpected source build during prebuilt binary path." in raw_step:
                self.assertIn('$RUNNER_TEMP/ord-verify-proof-target/release/ord', raw_step)
                self.assertIn('$RUNNER_TEMP/ord-verify-proof-target/release-dist/ord', raw_step)
                saw_dual_profile_guard = True
                continue

            for path_match in re.finditer(r"ord-verify-proof-target/([^/\"'\s]+)/ord", raw_step):
                segment = path_match.group(1)
                shell_var = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", segment)
                if shell_var is not None:
                    env_name = shell_var.group(1)
                    self.assertIn(env_name, job_env, f"undefined shell env var {env_name} in verify_proof_action_cold")
                    resolved = job_env[env_name]
                else:
                    resolved = segment
                checked_profiles.append(resolved)

        self.assertEqual(len(action_profiles), 2, f"expected 2 source-build action steps, got {action_profiles!r}")
        self.assertEqual(len(checked_profiles), 2, f"expected 2 source-build binary checks, got {checked_profiles!r}")
        self.assertEqual(
            set(checked_profiles),
            set(action_profiles),
            f"nightly verify_proof_action_cold checks {checked_profiles!r} but builds {action_profiles!r}",
        )
        self.assertTrue(saw_dual_profile_guard, "missing prebuilt dual-profile unexpected-source-build guard")

    def test_verify_proof_action_build_profile_default_and_validation(self) -> None:
        by_name = {p.parent.name: p for p in ROOT.glob("actions/*/action.yml")}
        action_path = by_name["verify-proof"]
        run_sh = action_path.parent / "run.sh"
        action_text = action_path.read_text(encoding="utf-8")
        self.assertIn("build-profile:", action_text)
        self.assertIn('default: "release"', action_text)
        self.assertIn("if ! rustup show active-toolchain >/dev/null 2>&1; then", action_text)
        self.assertNotIn('"$TOOLCHAIN_INSTALLED" != "true"', action_text)

        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir)
            (ws / "dummy.ocp").write_text("{}", encoding="utf-8")
            (ws / "signers").mkdir()
            base_env = {
                **os.environ,
                "GITHUB_WORKSPACE": ws.as_posix(),
                "INPUT_FILES": "dummy.ocp",
                "INPUT_TRUST_ANCHORS": "signers",
                "INPUT_CACHE": "true",
                "INPUT_BUILD_FROM_SOURCE": "true",
                "INPUT_VERIFY_ATTESTATION": "false",
            }
            for profile in (None, "release-dist", "release"):
                with self.subTest(valid_profile=profile):
                    env = dict(base_env)
                    if profile is not None:
                        env["INPUT_BUILD_PROFILE"] = profile
                    else:
                        env.pop("INPUT_BUILD_PROFILE", None)
                    res = subprocess.run(
                        [BASH, run_sh.as_posix(), "--validate-only"],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)

            for bad_profile in ("dev", "release-dist;rm", "debug"):
                with self.subTest(invalid_profile=bad_profile):
                    env = {**base_env, "INPUT_BUILD_PROFILE": bad_profile}
                    res = subprocess.run(
                        [BASH, run_sh.as_posix(), "--validate-only"],
                        env=env,
                        capture_output=True,
                        text=True,
                    )
                    self.assertNotEqual(res.returncode, 0, f"expected failure for profile={bad_profile!r}")

    def test_check_workflow_linux_verify_proof_action_smoke_job(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        verify_body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_proof_action")
        verify_lines = {line.strip() for line in verify_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", verify_lines)
        self.assertIn("needs: [scope, linux_build]", verify_lines)
        self.assertIn(
            'if: "!cancelled() && needs.scope.result == \'success\' && needs.scope.outputs.skip != \'true\' && needs.scope.outputs.verify_proof_action == \'true\' && ((needs.scope.outputs.linux_rust == \'true\' && needs.linux_build.result == \'success\') || needs.scope.outputs.linux_rust != \'true\')"',
            verify_lines,
        )
        self.assertNotIn("contents: write", verify_body)
        self.assertNotIn("linux-nextest-archive", verify_body)
        self.assertIn("name: linux-ord-binary", verify_lines)
        self.assertIn("path: ${{ runner.temp }}/ord-bin", verify_lines)
        self.assertIn("key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}", verify_lines)
        self.assertIn("if: needs.scope.outputs.linux_rust == 'true' || steps.ord_cache.outputs.cache-hit == 'true'", verify_lines)
        self.assertIn('chmod +x "$ord_bin"', verify_body)
        self.assertIn('if [[ ! -x "$ord_bin" ]]; then', verify_body)
        self.assertIn("ORDINALITY_RELEASE_BASE_URL: ${{ steps.preview_server.outputs.base-url }}", verify_lines)
        self.assertIn("ORDINALITY_RELEASE_TAG: v0.1.0-preview.0", verify_lines)
        self.assertIn('verify-attestation: "false"', verify_lines)
        self.assertIn("if: always() && steps.preview_server.outputs.server-pid != ''", verify_lines)
        self.assertIn("uses: ./actions/setup-rust-toolchain", verify_lines)
        self.assertIn("uses: ./actions/verify-proof", verify_lines)
        self.assertIn("pqvcs/proof-verify-result/v1", verify_body)
        self.assertIn("pqvcs/proof-refusal/v1", verify_body)
        self.assertNotIn("verify-proof-action-cold-fixtures", verify_body)

        cold_body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_proof_action_cold")
        cold_lines = {line.strip() for line in cold_body.splitlines()}
        self.assertIn("needs: [scope]", cold_lines)
        self.assertNotIn("verify-proof-action-cold-fixtures", cold_body)
        self.assertNotIn("actions/download-artifact", cold_body)
        self.assertIn('rm -rf "$RUNNER_TEMP/ord-verify-proof-target"', cold_body)
        self.assertIn('if [[ -e "$RUNNER_TEMP/ord-verify-proof-target" ]]; then', cold_body)

    def test_check_workflow_linux_verify_provenance_action_warm_and_cold_jobs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        self.assertIn("verify_provenance_action: ${{ steps.scope.outputs.verify_provenance_action }}", scope_body)
        prune_body = self._extract_check_workflow_job_body(workflow_text, "prune_target_caches")
        self.assertIn("linux_verify_provenance_action", prune_body)

        warm_body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_provenance_action")
        warm_lines = {line.strip() for line in warm_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", warm_lines)
        self.assertIn("needs: [scope, linux_build]", warm_lines)
        self.assertIn("VERIFY_PROVENANCE_BUILD_PROFILE: release", warm_lines)
        self.assertIn("uses: ./actions/verify-provenance", warm_lines)
        self.assertIn("name: linux-ord-binary", warm_lines)
        self.assertIn("id: ord_cache_key", warm_lines)
        self.assertIn("id: ord_cache", warm_lines)
        self.assertIn("key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}", warm_lines)
        self.assertIn("if: needs.scope.outputs.linux_rust == 'true' || steps.ord_cache.outputs.cache-hit == 'true'", warm_lines)
        self.assertIn("if: needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true'", warm_lines)
        self.assertIn('ord_bin="${GITHUB_WORKSPACE}/target/debug/ord"', warm_body)
        self.assertIn("ord-verify-provenance-target-${{ runner.os }}-${{ runner.arch }}-${{ env.VERIFY_PROVENANCE_BUILD_PROFILE }}-", warm_body)
        self.assertIn("revoked_signer", warm_body)
        self.assertIn('status == "verified"', warm_body)
        self.assertIn('"$FAIL_STATUS" != "revoked"', warm_body)
        self.assertNotIn("contents: write", warm_body)

        cold_body = self._extract_check_workflow_job_body(workflow_text, "linux_verify_provenance_action_cold")
        cold_lines = {line.strip() for line in cold_body.splitlines()}
        self.assertIn("needs: [scope]", cold_lines)
        self.assertIn("VERIFY_PROVENANCE_BUILD_PROFILE: release", cold_lines)
        self.assertIn("uses: ./actions/verify-provenance", cold_lines)
        self.assertEqual(cold_body.count('build-from-source: "true"'), 2)
        self.assertEqual(cold_body.count('cache: "false"'), 2)
        self.assertIn('rm -rf "$RUNNER_TEMP/ord-verify-provenance-target"', cold_body)
        self.assertIn('if [[ -e "$RUNNER_TEMP/ord-verify-provenance-target" ]]; then', cold_body)
        self.assertNotIn("actions/download-artifact", cold_body)
        self.assertNotIn("release-dist", cold_body)


if __name__ == "__main__":
    unittest.main()
