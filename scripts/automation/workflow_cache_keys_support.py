import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_ACTIONS_CACHE_SHA = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
EXPECTED_ACTIONS_CACHE_VERSION = "v6.1.0"


def assert_mtime_restore_contract(test_case: unittest.TestCase) -> None:
    """Verify mtime restore steps are gated on cache-matched-key and use cmd on Windows."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    windows_jobs = {
        "windows_build", "windows_static", "windows_e5", "windows_pr_core_build",
        "windows_secondary_fault_build", "windows_secondary_no_default",
    }
    target_cache_jobs = (
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_sign_action",
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_pr_core_build",
        "windows_secondary_fault_build",
        "windows_secondary_no_default",
        "macos_build",
        "macos_clippy",
        "macos_secondary",
    )
    for job_name in target_cache_jobs:
        with test_case.subTest(workflow="check.yml", job=job_name):
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                check_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            step_match = re.search(
                r"^      - name: Restore source mtimes from target cache\n((?:        [^\n]*\n)+)",
                match.group(1),
                flags=re.MULTILINE,
            )
            test_case.assertIsNotNone(step_match, f"missing mtime restore step in {job_name}")
            assert step_match is not None
            step_body = step_match.group(1)
            expected_mtime_if = (
                "if: runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
            )
            if job_name == "linux_static":
                expected_mtime_if = (
                    "if: needs.scope.outputs.linux_rust == 'true' && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
                )
            test_case.assertIn(expected_mtime_if, step_body)
            if job_name in windows_jobs:
                test_case.assertIn("shell: cmd", step_body)
                test_case.assertNotIn("shell: pwsh", step_body)
                test_case.assertIn(
                    "run: python scripts/prune-target-cache.py --restore-mtimes --target target",
                    step_body,
                )
            else:
                test_case.assertIn(
                    "run: python3 scripts/prune-target-cache.py --restore-mtimes --target target",
                    step_body,
                )

    bencher_text = (ROOT / ".github" / "workflows" / "bencher.yml").read_text(encoding="utf-8")
    bencher_step = re.search(
        r"^      - name: Restore source mtimes from target cache\n((?:        [^\n]*\n)+)",
        bencher_text,
        flags=re.MULTILINE,
    )
    test_case.assertIsNotNone(bencher_step, "missing mtime restore step in bencher.yml")
    assert bencher_step is not None
    test_case.assertIn(
        "if: steps.target_cache.outputs.cache-matched-key != ''",
        bencher_step.group(1),
    )
    test_case.assertIn(
        "run: python3 scripts/prune-target-cache.py --restore-mtimes --target target",
        bencher_step.group(1),
    )


def assert_secondary_jobs_restore_cargo_nextest_cache(
    test_case: unittest.TestCase,
) -> None:
    check_path = ROOT / ".github" / "workflows" / "check.yml"
    workflow_text = check_path.read_text(encoding="utf-8")
    expected_tools_step = (
        "      - name: Setup CI tools\n"
        "        uses: ./actions/setup-ci-tools\n"
    )
    expected_build_env_step = (
        "      - name: Setup Rust build environment\n"
        "        id: build_env\n"
        "        uses: ./actions/setup-rust-build-env\n"
    )
    for job_name in (
        "linux_secondary", "windows_e5", "windows_secondary_fault_build", "windows_secondary_no_default",
    ):
        with test_case.subTest(nextest_restore_job=job_name):
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            body = match.group(1)
            expected = expected_build_env_step if job_name == "linux_secondary" else expected_tools_step
            test_case.assertIn(expected, body)
            test_case.assertNotIn("- name: Restore cargo-nextest cache", body)
            test_case.assertNotIn("- name: Cache cargo-nextest", body)


def assert_macos_job_caches_cargo_nextest_dual_paths_main_only(
    test_case: unittest.TestCase,
) -> None:
    check_path = ROOT / ".github" / "workflows" / "check.yml"
    workflow_text = check_path.read_text(encoding="utf-8")
    match = re.search(
        r"^  macos_build:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(match, "missing job macos_build in check.yml")
    assert match is not None
    body = match.group(1)

    expected_step = (
        "      - name: Setup Rust build environment\n"
        "        id: build_env\n"
        "        uses: ./actions/setup-rust-build-env\n"
        "        with:\n"
        "          save-toolchain: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}\n"
        "          save-registry: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}\n"
        "          save-tools: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}\n"
    )
    test_case.assertIn(expected_step, body)
    test_case.assertNotIn("- name: Restore cargo-nextest cache", body)
    test_case.assertNotIn("- name: Cache cargo-nextest", body)

    build_env_text = (ROOT / "actions" / "setup-rust-build-env" / "action.yml").read_text(encoding="utf-8")
    test_case.assertIn("uses: ./actions/setup-ci-tools", build_env_text)
    test_case.assertIn("save: ${{ inputs.save-tools }}", build_env_text)

    action_text = (ROOT / "actions" / "setup-ci-tools" / "action.yml").read_text(encoding="utf-8")
    for token in (
        'default: "false"',
        f"uses: actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
        f"uses: actions/cache/save@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
        "~/.cargo/bin/cargo-nextest*",
        "~/.install-action/bin/cargo-nextest*",
        "tool: nextest@0.9.152",
        "continue-on-error: true",
    ):
        test_case.assertIn(token, action_text)


def assert_sentry_sidecar_cache_contract(
    test_case: unittest.TestCase, extract_steps
) -> None:
    """Verify sentry sidecar jobs restore mtimes, cache registry/src, and gate saves to main."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    for job_name in ("linux_sentry_sidecar", "windows_sentry_sidecar"):
        with test_case.subTest(job=job_name):
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                check_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            body = match.group(1)
            steps = extract_steps(body)

            reg_restore = [s for s in steps if s.name == "Restore sidecar Cargo registry cache"]
            reg_save = [s for s in steps if s.name == "Save sidecar Cargo registry cache"]
            test_case.assertEqual(len(reg_restore), 1)
            test_case.assertEqual(len(reg_save), 1)
            test_case.assertTrue(
                reg_restore[0].uses_raw and reg_restore[0].uses_raw.startswith("actions/cache/restore@")
            )
            test_case.assertTrue(
                reg_save[0].uses_raw and reg_save[0].uses_raw.startswith("actions/cache/save@")
            )
            test_case.assertIn("~/.cargo/registry/src", reg_restore[0].with_inputs.get("path", ""))
            test_case.assertIn("~/.cargo/registry/src", reg_save[0].with_inputs.get("path", ""))
            test_case.assertIn(
                "-src-${{ hashFiles('rust-toolchain.toml') }}",
                reg_restore[0].with_inputs.get("key", ""),
            )
            test_case.assertEqual(
                reg_save[0].with_inputs.get("key"),
                "${{ steps.sidecar_registry_cache.outputs.cache-primary-key }}",
            )

            tgt_restore = [s for s in steps if s.name == "Restore sidecar target cache"]
            tgt_save = [s for s in steps if s.name == "Save sidecar target cache"]
            test_case.assertEqual(len(tgt_restore), 1)
            test_case.assertEqual(len(tgt_save), 1)
            test_case.assertTrue(
                tgt_restore[0].uses_raw and tgt_restore[0].uses_raw.startswith("actions/cache/restore@")
            )
            test_case.assertTrue(
                tgt_save[0].uses_raw and tgt_save[0].uses_raw.startswith("actions/cache/save@")
            )
            tgt_key = tgt_restore[0].with_inputs.get("key", "")
            test_case.assertIn(
                "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')",
                tgt_key,
            )
            test_case.assertIn("hashFiles('sidecars/sentry-telemetry/Cargo.toml')", tgt_key)
            test_case.assertIn("needs.scope.outputs.cache_bucket", tgt_key)
            test_case.assertNotIn("src/**/*.rs", tgt_key)
            test_case.assertEqual(
                tgt_save[0].with_inputs.get("key"),
                "${{ steps.sidecar_target_cache.outputs.cache-primary-key }}",
            )

            test_case.assertIn(
                "if: steps.sidecar_target_cache.outputs.cache-matched-key != ''",
                body,
            )
            test_case.assertIn(
                "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.sidecar_registry_cache.outputs.cache-hit != 'true'",
                body,
            )
            test_case.assertIn(
                "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.sidecar_target_cache.outputs.cache-hit != 'true'",
                body,
            )
            test_case.assertIn(
                "--restore-mtimes --target sidecars/sentry-telemetry/target --repo .", body
            )
            test_case.assertIn("--prepare --target sidecars/sentry-telemetry/target --marker", body)
            if job_name == "windows_sentry_sidecar":
                test_case.assertIn("--max-age-days 1", body)
                test_case.assertIn("shell: cmd", body)
            else:
                test_case.assertNotIn("--max-age-days 1", body)
