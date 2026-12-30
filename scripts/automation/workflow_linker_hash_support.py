import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATIC_DRIFT_REFRESH_JOBS = frozenset({"linux_static", "windows_static", "macos_clippy"})
STATIC_DRIFT_REFRESH_SUFFIX = "${{ hashFiles('Cargo.toml', 'crates/**/Cargo.toml') }}-${{ needs.scope.outputs.cache_bucket }}-"


def static_drift_refresh_cache_clause(job_id: str) -> str:
    """Return the drift-refresh target-cache condition used by static Clippy jobs on main."""
    if job_id == "linux_static":
        prefix_expr = (
            "format('rust-target-static-{0}-{1}-awslc1-{2}-{3}-{4}-{5}-{6}-', "
            "runner.os, runner.arch, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), needs.scope.outputs.cache_bucket)"
        )
    elif job_id == "windows_static":
        prefix_expr = (
            "format('rust-target-static-{0}-{1}-awslc1-{2}-{3}-{4}-{5}-{6}-{7}-', "
            "runner.os, runner.arch, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "steps.windows_linker.outputs.rustflags_hash, "
            "hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), needs.scope.outputs.cache_bucket)"
        )
    elif job_id == "macos_clippy":
        prefix_expr = (
            "format('rust-target-macosclippy-{0}-{1}-awslc1-{2}-{3}-{4}-{5}-{6}-', "
            "runner.os, runner.arch, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), needs.scope.outputs.cache_bucket)"
        )
    else:
        raise ValueError(f"unsupported static drift-refresh job: {job_id}")
    return (
        f"(!startsWith(steps.target_cache.outputs.cache-matched-key, {prefix_expr}) "
        "|| steps.restore_mtimes.outputs.needs_refresh == 'true')"
    )


def assert_target_cache_encodes_linker_rustflags_hash(
    test_case: unittest.TestCase,
) -> None:
    """Verify Windows rust-target-* jobs (and windows_sentry_sidecar) encode windows_linker rustflags_hash,
    and Linux target-cache jobs omit linux_linker (Linux selects mold via .cargo/linux-x86_64-linker.sh)."""
    pruner_expr = "${{ hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py') }}"
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    jobs_section = check_text.split("\njobs:\n", 1)[1]
    job_re = re.compile(
        r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )

    windows_target_jobs = {
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_secondary_fault_build",
        "windows_secondary_no_default_build",
        "windows_pr_core_build",
        "windows_ord_tui",
        "windows_vscode_extension",
    }
    linux_target_jobs = {
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_ord_tui",
        "linux_ord_mcp",
        "linux_vscode_extension",
    }
    found_windows: set[str] = set()
    found_linux: set[str] = set()

    for match in job_re.finditer(jobs_section):
        job_id = match.group(1)
        body = match.group(2)
        if "key: rust-target-" not in body:
            continue
        if job_id in windows_target_jobs:
            found_windows.add(job_id)
            linker_id = "windows_linker"
        elif job_id in linux_target_jobs:
            found_linux.add(job_id)
            with test_case.subTest(workflow="check.yml", job=job_id):
                test_case.assertNotIn("id: linux_linker", body)
                test_case.assertNotIn("steps.linux_linker.outputs.rustflags_hash", body)
            continue
        else:
            continue

        hash_expr = f"${{{{ steps.{linker_id}.outputs.rustflags_hash }}}}"
        expected_segment = f"{pruner_expr}-{hash_expr}-"

        with test_case.subTest(workflow="check.yml", job=job_id):
            linker_pos = body.find(f"id: {linker_id}")
            restore_pos = body.find("- name: Restore target cache")
            test_case.assertNotEqual(linker_pos, -1, f"{job_id} missing id: {linker_id}")
            test_case.assertLess(
                linker_pos,
                restore_pos,
                f"{job_id} must run {linker_id} step before Restore target cache",
            )

            restore_match = re.search(
                r"^      - name: Restore target cache\n(.*?)(?=^      - |\Z)",
                body,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(restore_match, f"{job_id} missing Restore target cache")
            assert restore_match is not None
            restore_body = restore_match.group(1)

            primary_match = re.search(r"^\s+key:\s*(rust-target-.+?)\s*$", restore_body, flags=re.MULTILINE)
            test_case.assertIsNotNone(primary_match, f"{job_id} missing rust-target-* primary key")
            assert primary_match is not None
            test_case.assertIn(
                expected_segment,
                primary_match.group(1),
                f"{job_id} primary key must include {expected_segment}",
            )

            restore_keys = re.findall(r"^\s{12}(rust-target-.+?)\s*$", restore_body, flags=re.MULTILINE)
            half = len(restore_keys) // 2
            state_scoped = restore_keys[:half]
            fallbacks = restore_keys[half:]
            if job_id in STATIC_DRIFT_REFRESH_JOBS:
                bucket_seg = f"{expected_segment}{STATIC_DRIFT_REFRESH_SUFFIX}"
                test_case.assertTrue(
                    state_scoped[0].endswith(bucket_seg),
                    f"{job_id} first restore-key must end with {bucket_seg}: {state_scoped[0]}",
                )
                test_case.assertTrue(
                    fallbacks[0].endswith(bucket_seg),
                    f"{job_id} first awslc1 fallback restore-key must end with {bucket_seg}: {fallbacks[0]}",
                )
                test_case.assertTrue(
                    state_scoped[1].endswith(expected_segment),
                    f"{job_id} second restore-key must end with {expected_segment}: {state_scoped[1]}",
                )
                test_case.assertTrue(
                    fallbacks[1].endswith(expected_segment),
                    f"{job_id} second awslc1 fallback restore-key must end with {expected_segment}: {fallbacks[1]}",
                )
                broader_restores = state_scoped[2:] + fallbacks[2:]
            else:
                test_case.assertTrue(
                    state_scoped[0].endswith(expected_segment),
                    f"{job_id} first restore-key must end with {expected_segment}: {state_scoped[0]}",
                )
                test_case.assertTrue(
                    fallbacks[0].endswith(expected_segment),
                    f"{job_id} first awslc1 fallback restore-key must end with {expected_segment}: {fallbacks[0]}",
                )
                broader_restores = state_scoped[1:] + fallbacks[1:]
            for rk in broader_restores:
                test_case.assertNotIn(
                    "rustflags_hash",
                    rk,
                    f"{job_id} broader fallback restore-key must omit rustflags_hash: {rk}",
                )

            prefix_match = re.search(
                r"^\s+CACHE_KEY_PREFIX:\s*(rust-target-.+?)\s*$",
                body,
                flags=re.MULTILINE,
            )
            if prefix_match is not None:
                test_case.assertTrue(
                    prefix_match.group(1).endswith(expected_segment),
                    f"{job_id} CACHE_KEY_PREFIX must end with {expected_segment}: {prefix_match.group(1)}",
                )

    test_case.assertEqual(found_windows, windows_target_jobs)
    test_case.assertEqual(found_linux, linux_target_jobs)

    # windows_sentry_sidecar must also encode windows_linker rustflags_hash.
    sidecar_match = re.search(
        r"^  windows_sentry_sidecar:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        jobs_section,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(sidecar_match, "missing windows_sentry_sidecar in check.yml")
    assert sidecar_match is not None
    sidecar_body = sidecar_match.group(1)
    win_seg = f"{pruner_expr}-${{{{ steps.windows_linker.outputs.rustflags_hash }}}}-"
    test_case.assertIn("id: windows_linker", sidecar_body)
    test_case.assertLess(
        sidecar_body.index("id: windows_linker"),
        sidecar_body.index("- name: Restore sidecar target cache"),
    )
    sidecar_restore = re.search(
        r"^      - name: Restore sidecar target cache\n(.*?)(?=^      - |\Z)",
        sidecar_body,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(sidecar_restore)
    assert sidecar_restore is not None
    sidecar_key = re.search(r"^\s+key:\s*(sentry-sidecar-target-.+?)\s*$", sidecar_restore.group(1), flags=re.MULTILINE)
    test_case.assertIsNotNone(sidecar_key)
    assert sidecar_key is not None
    test_case.assertIn(win_seg, sidecar_key.group(1))
    sidecar_rks = re.findall(r"^\s{12}(sentry-sidecar-target-.+?)\s*$", sidecar_restore.group(1), flags=re.MULTILINE)
    test_case.assertEqual(len(sidecar_rks), 6)
    test_case.assertTrue(sidecar_rks[0].endswith(win_seg))
    test_case.assertTrue(sidecar_rks[3].endswith(win_seg))
    for rk in (sidecar_rks[1], sidecar_rks[2], sidecar_rks[4], sidecar_rks[5]):
        test_case.assertNotIn("rustflags_hash", rk)

    # windows_ord_tui ord_tui_target_cache must also encode windows_linker rustflags_hash.
    tui_match = re.search(
        r"^  windows_ord_tui:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        jobs_section,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(tui_match, "missing windows_ord_tui in check.yml")
    assert tui_match is not None
    tui_body = tui_match.group(1)
    test_case.assertIn("id: windows_linker", tui_body)
    test_case.assertLess(
        tui_body.index("id: windows_linker"),
        tui_body.index("- name: Restore ord-tui target cache"),
    )
    tui_restore = re.search(
        r"^      - name: Restore ord-tui target cache\n(.*?)(?=^      - |\Z)",
        tui_body,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(tui_restore)
    assert tui_restore is not None
    tui_key = re.search(r"^\s+key:\s*(ord-tui-target-.+?)\s*$", tui_restore.group(1), flags=re.MULTILINE)
    test_case.assertIsNotNone(tui_key)
    assert tui_key is not None
    test_case.assertIn(win_seg, tui_key.group(1))
    tui_rks = re.findall(r"^\s{12}(ord-tui-target-.+?)\s*$", tui_restore.group(1), flags=re.MULTILINE)
    test_case.assertEqual(len(tui_rks), 3)
    test_case.assertTrue(tui_rks[0].endswith(win_seg))
    for rk in tui_rks[1:]:
        test_case.assertNotIn("rustflags_hash", rk)

    # Verify nightly.yml (tier4_rust) and bencher.yml (bench) omit linux_linker rustflags_hash.
    for rel_path, job_id in (
        (".github/workflows/nightly.yml", "tier4_rust"),
        (".github/workflows/bencher.yml", "bench"),
    ):
        with test_case.subTest(workflow=rel_path, job=job_id):
            wf_text = (ROOT / rel_path).read_text(encoding="utf-8")
            wf_jobs = wf_text.split("\njobs:\n", 1)[1]
            wf_match = re.search(
                rf"^  {re.escape(job_id)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                wf_jobs,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(wf_match, f"{rel_path} missing job {job_id}")
            assert wf_match is not None
            wf_body = wf_match.group(1)
            test_case.assertNotIn("id: linux_linker", wf_body)
            test_case.assertNotIn("steps.linux_linker.outputs.rustflags_hash", wf_body)


def assert_windows_macos_ui_cache_and_sccache_parity(
    test_case: unittest.TestCase,
) -> None:
    """Verify windows_build/macos_build publish ord-replay-* on main and all 4 Windows/macOS UI jobs
    have closure-hash keys, sccache miss wiring, Windows ord_tui_target_cache rustflags_hash,
    and no redundant cargo check before cargo clippy --all-targets."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    jobs_section = check_text.split("\njobs:\n", 1)[1]
    main_guard = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    closure_cmd = "scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli"

    def job_body(job_id: str) -> str:
        match = re.search(
            rf"^  {re.escape(job_id)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            jobs_section,
            flags=re.MULTILINE | re.DOTALL,
        )
        test_case.assertIsNotNone(match, f"missing job {job_id} in check.yml")
        assert match is not None
        return match.group(1)

    for build_job, artifact_name, bin_path, shell_name, py_bin in (
        ("windows_build", "windows-ord-binary", "target/debug/ord.exe", "pwsh", "python"),
        ("macos_build", "macos-ord-binary", "target/debug/ord", "bash", "python3"),
    ):
        with test_case.subTest(build_job=build_job):
            body = job_body(build_job)
            test_case.assertIn(f"name: {artifact_name}", body)
            test_case.assertIn(f"path: {bin_path}", body)
            test_case.assertIn("id: ord_replay_key", body)
            test_case.assertIn(f"shell: {shell_name}", body)
            test_case.assertIn(f"{py_bin} {closure_cmd}", body)
            test_case.assertIn("id: ord_replay_lookup", body)
            test_case.assertIn("lookup-only: true", body)
            test_case.assertIn(
                "key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_replay_key.outputs.hash }}",
                body,
            )
            test_case.assertIn(
                f"if: {main_guard} && steps.ord_replay_lookup.outputs.cache-hit != 'true'",
                body,
            )
            test_case.assertIn("continue-on-error: true", body)

    for ui_job, is_win, is_tui in (
        ("windows_ord_tui", True, True),
        ("windows_vscode_extension", True, False),
        ("macos_ord_tui", False, True),
        ("macos_vscode_extension", False, False),
    ):
        with test_case.subTest(ui_job=ui_job):
            body = job_body(ui_job)
            py_bin = "python" if is_win else "python3"
            probe_cmd = "./scripts/sccache-probe.ps1" if is_win else "scripts/sccache-probe.sh"
            test_case.assertIn("id: ord_cache_key", body)
            test_case.assertIn(f"{py_bin} {closure_cmd}", body)
            test_case.assertIn(
                "key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}",
                body,
            )
            test_case.assertNotIn("hashFiles('Cargo.toml', 'crates/**')", body)
            test_case.assertIn("uses: ./actions/export-gha-cache-env", body)
            test_case.assertIn(f"run: {probe_cmd}", body)
            test_case.assertIn("run: sccache --show-stats", body)
            test_case.assertLess(
                body.index("uses: ./actions/export-gha-cache-env"),
                body.index(f"run: {probe_cmd}"),
            )
            test_case.assertLess(
                body.index(f"run: {probe_cmd}"),
                body.index("- name: Build ord CLI binary"),
            )
            if is_tui:
                test_case.assertNotIn(
                    "cargo check --locked --manifest-path sidecars/ord-tui/Cargo.toml",
                    body,
                )
                test_case.assertIn("cargo fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check", body)
                test_case.assertIn(
                    "cargo clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
                    body,
                )
                test_case.assertIn("cargo nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml", body)
                if is_win:
                    test_case.assertIn(
                        "${{ hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py') }}-${{ steps.windows_linker.outputs.rustflags_hash }}-${{ hashFiles('sidecars/ord-tui/Cargo.toml') }}",
                        body,
                    )