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


LINUX_TOOLS_KEY = "ci-tools-${{ runner.os }}-${{ runner.arch }}-sccache-0.21.0-mold-3.0.0-nextest-0.9.152-deny-0.22.3"
WIN_MAC_TOOLS_KEY = "ci-tools-${{ runner.os }}-${{ runner.arch }}-sccache-0.21.0-nextest-0.9.152"
TOOL_WRITER_JOBS = ("linux_build", "windows_build", "macos_build")
LINUX_TOOL_JOBS = (
    "linux_build", "linux_static", "linux_secondary",
    "linux_sign_action", "linux_verify_proof_action", "linux_sentry_sidecar",
)
WINDOWS_TOOL_JOBS = (
    "windows_build", "windows_static", "windows_e5",
    "windows_secondary_fault_build", "windows_secondary_no_default",
    "windows_pr_core_build", "windows_sentry_sidecar",
)
MACOS_TOOL_JOBS = ("macos_build", "macos_clippy", "macos_secondary", "macos_extra_checks")
SHARD_JOBS = (
    "linux_shard", "linux_refusals", "linux_e5",
    "windows_shard", "windows_secondary_fault_shard", "windows_pr_core_shard",
    "macos_shard",
)


def _job_body(workflow_text: str, job_name: str, test_case: unittest.TestCase) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
    assert match is not None
    return match.group(1)


def assert_secondary_jobs_restore_cargo_nextest_cache(
    test_case: unittest.TestCase,
) -> None:
    workflow_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    for job_name in (
        "linux_secondary", "windows_e5", "windows_secondary_fault_build", "windows_secondary_no_default",
    ):
        with test_case.subTest(tools_restore_job=job_name):
            body = _job_body(workflow_text, job_name, test_case)
            expected_key = LINUX_TOOLS_KEY if job_name.startswith("linux_") else WIN_MAC_TOOLS_KEY
            restore_pos = body.find("- name: Restore CI tools cache")
            probe_pos = body.find("- name: Check preinstalled cargo-nextest")
            test_case.assertGreater(restore_pos, -1, f"{job_name} missing Restore CI tools cache")
            test_case.assertGreater(probe_pos, restore_pos, f"{job_name} must restore CI tools before probing nextest")
            test_case.assertIn(f"key: {expected_key}", body)
            test_case.assertNotIn("- name: Save CI tools cache", body)
            test_case.assertNotIn("- name: Restore cargo-nextest cache", body)
            test_case.assertNotIn("- name: Cache cargo-nextest", body)


def assert_consolidated_ci_tools_cache_contract(
    test_case: unittest.TestCase,
) -> None:
    workflow_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    for legacy in (
        "Restore sccache cache", "Save sccache cache",
        "Restore mold cache", "Save mold cache",
        "Restore cargo-nextest cache", "Save cargo-nextest cache",
        "Restore cargo-deny cache", "Save cargo-deny cache",
    ):
        test_case.assertNotIn(f"- name: {legacy}", workflow_text)

    test_case.assertEqual(len(re.findall(r"- name: Save CI tools cache\b", workflow_text)), 3)
    main_miss = (
        "runner.environment == 'github-hosted' && github.event_name == 'push' "
        "&& github.ref == 'refs/heads/main' && steps.tools_cache.outputs.cache-hit != 'true'"
    )
    all_tool_jobs = [(j, LINUX_TOOLS_KEY) for j in LINUX_TOOL_JOBS] + [
        (j, WIN_MAC_TOOLS_KEY) for j in WINDOWS_TOOL_JOBS + MACOS_TOOL_JOBS
    ]
    for job_name, expected_key in all_tool_jobs:
        with test_case.subTest(ci_tools_job=job_name):
            body = _job_body(workflow_text, job_name, test_case)
            restores = re.findall(
                r"^      - name: Restore CI tools cache\n((?:        [^\n]*\n)+)",
                body,
                flags=re.MULTILINE,
            )
            test_case.assertEqual(len(restores), 1, f"{job_name} must have exactly one Restore CI tools cache step")
            restore_body = restores[0]
            test_case.assertIn("id: tools_cache", restore_body)
            test_case.assertIn("runner.environment == 'github-hosted'", restore_body)
            test_case.assertIn(
                f"uses: actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
                restore_body,
            )
            test_case.assertIn(f"key: {expected_key}", restore_body)
            saves = re.findall(
                r"^      - name: Save CI tools cache\n((?:        [^\n]*\n)+)",
                body,
                flags=re.MULTILINE,
            )
            if job_name in TOOL_WRITER_JOBS:
                test_case.assertEqual(len(saves), 1, f"writer job {job_name} must save CI tools cache")
                test_case.assertIn("- name: Verify CI tools bundle ready", body)
                test_case.assertIn("id: tools_ready", body)
                save_body = saves[0]
                test_case.assertIn(f"if: {main_miss} && steps.tools_ready.outputs.ready == 'true'", save_body)
                test_case.assertIn(
                    f"uses: actions/cache/save@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
                    save_body,
                )
                test_case.assertIn("continue-on-error: true", save_body)
                test_case.assertIn("key: ${{ steps.tools_cache.outputs.cache-primary-key }}", save_body)
            else:
                test_case.assertEqual(saves, [], f"non-writer job {job_name} must not save CI tools cache")

    for shard_job in SHARD_JOBS:
        with test_case.subTest(shard_job=shard_job):
            body = _job_body(workflow_text, shard_job, test_case)
            test_case.assertNotIn("actions/cache", body, f"{shard_job} must make zero GHA cache calls")
            test_case.assertIn("tool: nextest@0.9.152", body)
