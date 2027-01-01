import re
import unittest

from ci_scope_test_support import CHECK_WORKFLOW


def assert_windows_and_macos_ui_cache_and_sccache_parity(
    test_case: unittest.TestCase,
) -> None:
    """Verify Windows/macOS builders publish ord-replay-* and all 4 UI jobs match Linux parity."""
    workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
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
