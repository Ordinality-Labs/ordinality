import re
import unittest

from ci_scope_test_support import CHECK_WORKFLOW
from harness_helpers import read_check_workflow_suite_text


def assert_windows_and_macos_ui_cache_and_sccache_parity(
    test_case: unittest.TestCase,
) -> None:
    """Verify Windows/macOS builders publish ord-replay-* and all 4 UI jobs match Linux parity."""
    workflow_text = read_check_workflow_suite_text(CHECK_WORKFLOW.parents[2])
    main_guard = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    closure_cmd = "scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli"
    cache_sha = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"

    for build_job, shell_name, py_cmd, bin_path, artifact_name in (
        ("windows_build", "pwsh", "python", "target/debug/ord.exe", "windows-ord-binary"),
        ("macos_build", "bash", "python3", "target/debug/ord", "macos-ord-binary"),
    ):
        with test_case.subTest(builder=build_job):
            body = test_case._extract_check_workflow_job_body(workflow_text, build_job)
            test_case.assertIn(f'"name": "{artifact_name}"', body)
            test_case.assertIn(f"shell: {shell_name}", body)
            test_case.assertIn(f"{py_cmd} {closure_cmd}", body)
            test_case.assertIn("id: ord_replay_key", body)
            test_case.assertIn("id: ord_replay_lookup", body)
            test_case.assertIn("lookup-only: true", body)
            test_case.assertIn(
                "key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_replay_key.outputs.hash }}",
                body,
            )
            save_match = re.search(
                r"^      - name: Save ord binary cache\n((?:        [^\n]*\n)+)",
                body,
                flags=re.MULTILINE,
            )
            test_case.assertIsNotNone(save_match, f"missing Save ord binary cache step in {build_job}")
            assert save_match is not None
            save_body = save_match.group(1)
            test_case.assertIn(
                f"if: {main_guard} && steps.ord_replay_lookup.outputs.cache-hit != 'true'",
                save_body,
            )
            test_case.assertIn(f"uses: actions/cache/save@{cache_sha}", save_body)
            test_case.assertIn("continue-on-error: true", save_body)
            test_case.assertIn(f"path: {bin_path}", save_body)

    for ui_job, py_cmd, probe_cmd, bin_path in (
        ("windows_ord_tui", "python", "./scripts/sccache-probe.ps1", "target/debug/ord.exe"),
        ("windows_vscode_extension", "python", "./scripts/sccache-probe.ps1", "target/debug/ord.exe"),
        ("macos_ord_tui", "python3", "scripts/sccache-probe.sh", "target/debug/ord"),
        ("macos_vscode_extension", "python3", "scripts/sccache-probe.sh", "target/debug/ord"),
    ):
        with test_case.subTest(ui_job=ui_job):
            body = test_case._extract_check_workflow_job_body(workflow_text, ui_job)
            test_case.assertIn("id: ord_cache_key", body)
            test_case.assertIn(f"{py_cmd} {closure_cmd}", body)
            test_case.assertIn(
                "key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}",
                body,
            )
            test_case.assertNotIn("hashFiles('Cargo.toml', 'crates/**')", body)
            test_case.assertIn(f"path: {bin_path}", body)
            test_case.assertIn("uses: ./actions/export-gha-cache-env", body)
            test_case.assertIn(f"run: {probe_cmd}", body)
            test_case.assertIn("if: always() && steps.sccache.outputs.enabled == 'true'", body)
            test_case.assertIn("run: sccache --show-stats", body)

    windows_tui_body = test_case._extract_check_workflow_job_body(workflow_text, "windows_ord_tui")
    tui_restore_match = re.search(
        r"^      - name: Restore ord-tui target cache\n((?:        [^\n]*\n)+)",
        windows_tui_body,
        flags=re.MULTILINE,
    )
    test_case.assertIsNotNone(tui_restore_match, "missing Restore ord-tui target cache in windows_ord_tui")
    assert tui_restore_match is not None
    test_case.assertIn("${{ steps.windows_linker.outputs.rustflags_hash }}", tui_restore_match.group(1))

    for tui_job in ("windows_ord_tui", "macos_ord_tui"):
        with test_case.subTest(tui_validation=tui_job):
            body = test_case._extract_check_workflow_job_body(workflow_text, tui_job)
            test_case.assertNotIn("cargo check --locked --manifest-path sidecars/ord-tui/Cargo.toml", body)
            test_case.assertIn("cargo fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check", body)
            test_case.assertIn(
                "cargo clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
                body,
            )
            test_case.assertIn("cargo nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml", body)

    assert_windows_pr_core_no_fsync_contract(test_case)


def assert_windows_pr_core_no_fsync_contract(test_case: unittest.TestCase) -> None:
    """Verify Windows/macOS PR core shards enable ORD_TEST_NO_FSYNC=1 while Linux stays on real fsync."""
    workflow_text = read_check_workflow_suite_text(CHECK_WORKFLOW.parents[2])
    win_pr_core_body = test_case._extract_check_workflow_job_body(workflow_text, "windows_pr_core_shard")
    mac_pr_core_body = test_case._extract_check_workflow_job_body(workflow_text, "macos_pr_core_shard")
    linux_shard_body = test_case._extract_check_workflow_job_body(workflow_text, "linux_shard")

    test_case.assertIn("ORD_TEST_NO_FSYNC: 1", win_pr_core_body)
    test_case.assertIn("ORD_TEST_NO_FSYNC: 1", mac_pr_core_body)
    test_case.assertNotIn("ORD_TEST_NO_FSYNC", linux_shard_body)

    ci_modes_text = (CHECK_WORKFLOW.parents[2] / "scripts" / "check_ps1" / "ci_modes.ps1").read_text(
        encoding="utf-8"
    )
    for label, start_marker, end_marker in (
        ("CiPrCore", "} elseif ($CiPrCore) {", '} elseif ($CiLane -ne "") {'),
        ("E5", 'if (Test-StepEnabled "E5") {', '} elseif (Test-StepEnabled "ConformanceBinary")'),
        ("NoDefaultTests", 'if (Test-StepEnabled "NoDefaultTests") {', 'if (Test-StepEnabled "FaultTests") {'),
    ):
        with test_case.subTest(windows_runner_branch=label):
            start = ci_modes_text.index(start_marker)
            end = ci_modes_text.index(end_marker, start)
            test_case.assertIn(
                'if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }',
                ci_modes_text[start:end],
            )

    fault_start = ci_modes_text.index('if (Test-StepEnabled "FaultTests") {')
    fault_end = ci_modes_text.index("} elseif ($CiShard -ne 0) {", fault_start)
    fault_block = ci_modes_text[fault_start:fault_end]
    test_case.assertIn("Remove-Item Env:ORD_TEST_NO_FSYNC", fault_block)
    test_case.assertNotIn('$env:ORD_TEST_NO_FSYNC = "1"', fault_block)


def assert_ord_upload_guards_and_adapter_dedupe(test_case: unittest.TestCase) -> None:
    """Verify ord binary upload guards, compressionLevel 0, adapter dedupe, and check.yml 512 KiB budget."""
    workflow_bytes = CHECK_WORKFLOW.read_bytes()
    test_case.assertLessEqual(
        len(workflow_bytes),
        512 * 1024,
        f".github/workflows/check.yml exceeds 512 KiB GitHub Actions limit ({len(workflow_bytes)} bytes)",
    )
    workflow_text = read_check_workflow_suite_text(CHECK_WORKFLOW.parents[2])

    windows_build = test_case._extract_check_workflow_job_body(workflow_text, "windows_build")
    win_ord_match = re.search(
        r'\{\s*"name": "windows-ord-binary",.*?\n\s*\}',
        windows_build,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(win_ord_match, "missing windows-ord-binary entry in windows_build")
    assert win_ord_match is not None
    win_ord_block = win_ord_match.group(0)
    test_case.assertIn(
        "\"enabled\": ${{ inputs.e5 == 'true' || inputs.binary_replay == 'true' || inputs.ord_tui == 'true' || inputs.vscode_extension == 'true' }}",
        win_ord_block,
    )
    test_case.assertIn('"compressionLevel": 0', win_ord_block)

    macos_build = test_case._extract_check_workflow_job_body(workflow_text, "macos_build")
    mac_ord_match = re.search(
        r'\{\s*"name": "macos-ord-binary",.*?\n\s*\}',
        macos_build,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(mac_ord_match, "missing macos-ord-binary entry in macos_build")
    assert mac_ord_match is not None
    mac_ord_block = mac_ord_match.group(0)
    test_case.assertIn(
        "\"enabled\": ${{ inputs.ord_tui == 'true' || inputs.vscode_extension == 'true' }}",
        mac_ord_block,
    )
    test_case.assertIn('"compressionLevel": 0', mac_ord_block)

    macos_pr_core = test_case._extract_check_workflow_job_body(workflow_text, "macos_pr_core_build")
    test_case.assertIn(
        "INCLUDE_ORD_BINARY: ${{ (inputs.ord_tui == 'true' || inputs.vscode_extension == 'true') && 'true' || 'false' }}",
        macos_pr_core,
    )
    test_case.assertIn("run: bash scripts/macos-pr-core-build.sh", macos_pr_core)
    test_case.assertIn("uses: ./actions/batch-upload-artifacts", macos_pr_core)
    test_case.assertIn("manifest-file: ${{ runner.temp }}/macos-pr-core-upload-manifest.json", macos_pr_core)

    test_case.assertNotIn("linux-qualification-adapter", workflow_text)
    linux_build = test_case._extract_check_workflow_job_body(workflow_text, "linux_build")
    helpers_match = re.search(
        r'\{\s*"name": "linux-nextest-helpers",.*?\n\s*\}',
        linux_build,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(helpers_match, "missing linux-nextest-helpers entry in linux_build")
    assert helpers_match is not None
    test_case.assertIn("pqvcs-feature-qualification-adapter", helpers_match.group(0))

    linux_body = test_case._extract_check_workflow_job_body(workflow_text, "linux")
    dl_match = re.search(
        r"      - name: Download Linux qualification adapter\n(.*?)(?=      - |\Z)",
        linux_body,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(dl_match, "missing Download Linux qualification adapter step in linux")
    assert dl_match is not None
    dl_step = dl_match.group(1)
    test_case.assertIn("name: linux-nextest-helpers", dl_step)
    test_case.assertIn("path: ${{ runner.temp }}/adapter", dl_step)
