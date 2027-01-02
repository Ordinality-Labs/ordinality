import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
try:
    from scripts.automation.harness_helpers import check_workflow_suite_paths
except ModuleNotFoundError:
    from harness_helpers import check_workflow_suite_paths

BUILD_DRIFT_REFRESH_JOBS = frozenset({
    "linux_build",
    "windows_build",
    "macos_build",
})
STATIC_DRIFT_REFRESH_JOBS = frozenset({
    "linux_static",
    "windows_static",
    "macos_clippy",
})
DRIFT_REFRESH_JOBS = STATIC_DRIFT_REFRESH_JOBS | BUILD_DRIFT_REFRESH_JOBS
WINDOWS_DAILY_BUCKET_RESTORE_JOBS = DRIFT_REFRESH_JOBS | frozenset({
    "windows_e5",
    "windows_pr_core_build",
    "windows_ord_tui",
    "windows_vscode_extension",
})
STATIC_DRIFT_REFRESH_SUFFIX = "${{ hashFiles('Cargo.toml', 'crates/**/Cargo.toml') }}-${{ needs.scope.outputs.cache_bucket }}-"
REUSABLE_DRIFT_REFRESH_SUFFIX = "${{ hashFiles('Cargo.toml', 'crates/**/Cargo.toml') }}-${{ inputs.cache_bucket }}-"


def drift_refresh_threshold_suffix(job_id: str) -> str:
    """Return the --refresh-threshold flag for drift-refreshed target-cache jobs."""
    if job_id in BUILD_DRIFT_REFRESH_JOBS:
        return " --refresh-threshold 40"
    if job_id in STATIC_DRIFT_REFRESH_JOBS:
        return " --refresh-threshold 15"
    return ""


def static_drift_refresh_cache_clause(job_id: str) -> str:
    """Return the drift-refresh target-cache condition used by build and static Clippy jobs on main."""
    zstd_arg = "(steps.zstd_prefix.outputs.valid == 'true' && 'zstd1' || 'zstd0')"
    if job_id == "linux_build":
        prefix_expr = (
            "format('rust-target-build-{0}-{1}-awslc1-{2}-strip1-{3}-{4}-{5}-{6}-{7}-', "
            f"runner.os, runner.arch, {zstd_arg}, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), needs.scope.outputs.cache_bucket)"
        )
    elif job_id in ("linux_static", "windows_static"):
        bucket_ref = "inputs.cache_bucket" if job_id == "windows_static" else "needs.scope.outputs.cache_bucket"
        prefix_expr = (
            "format('rust-target-static-{0}-{1}-awslc1-{2}-{3}-{4}-{5}-{6}-{7}-', "
            f"runner.os, runner.arch, {zstd_arg}, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            f"hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), {bucket_ref})"
        )
    elif job_id == "windows_build":
        prefix_expr = (
            "format('rust-target-build-{0}-{1}-awslc1-{2}-strip1-{3}-{4}-{5}-{6}-{7}-{8}-', "
            f"runner.os, runner.arch, {zstd_arg}, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "steps.windows_linker.outputs.rustflags_hash, "
            "hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), inputs.cache_bucket)"
        )
    elif job_id == "macos_build":
        prefix_expr = (
            "format('rust-target-macosbuild-{0}-{1}-awslc1-{2}-strip1-{3}-{4}-{5}-{6}-{7}-', "
            f"runner.os, runner.arch, {zstd_arg}, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), inputs.cache_bucket)"
        )
    elif job_id == "macos_clippy":
        prefix_expr = (
            "format('rust-target-macosclippy-{0}-{1}-awslc1-{2}-{3}-{4}-{5}-{6}-{7}-', "
            f"runner.os, runner.arch, {zstd_arg}, hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "hashFiles('Cargo.toml', 'crates/**/Cargo.toml'), inputs.cache_bucket)"
        )
    else:
        raise ValueError(f"unsupported drift-refresh job: {job_id}")
    duration_step_id = "static_checks" if job_id in STATIC_DRIFT_REFRESH_JOBS else "build_archive"
    return (
        f"(!startsWith(steps.target_cache.outputs.cache-matched-key, {prefix_expr}) "
        "|| steps.restore_mtimes.outputs.needs_refresh == 'true' "
        f"|| steps.{duration_step_id}.outputs.duration_refresh == 'true')"
    )


def static_drift_refresh_prepare_clause(
    job_id: str,
    aws_lc_guard: str = "steps.aws_lc_prefix.outputs.valid == 'true'",
) -> str:
    """Return the main-branch Prepare target cache pruning guard for drift-refreshed jobs."""
    base = f"github.event_name == 'push' && github.ref == 'refs/heads/main' && {aws_lc_guard}"
    if job_id == "linux_static":
        return f"{base} && needs.scope.outputs.fault == 'true' && needs.scope.outputs.no_default == 'true'"
    if job_id == "windows_static":
        return (
            f"{base} && inputs.fault == 'true' "
            "&& inputs.no_default == 'true' "
            "&& inputs.doctest == 'true'"
        )
    return base


def assert_static_drift_refresh_duration_step(
    test_case: unittest.TestCase,
    job_id: str,
    body: str,
) -> None:
    """Assert that drift-refreshed build and static Clippy jobs evaluate build duration with calibrated thresholds."""
    if job_id not in DRIFT_REFRESH_JOBS:
        return
    if job_id in STATIC_DRIFT_REFRESH_JOBS:
        step_id = "static_checks"
        expected_min_secs = 60 if job_id == "macos_clippy" else 120
    else:
        step_id = "build_archive"
        expected_min_secs = {
            "linux_build": 150,
            "windows_build": 240,
            "macos_build": 180,
        }[job_id]
    test_case.assertIn(f"id: {step_id}", body)
    test_case.assertIn("--check-duration --marker ", body)
    test_case.assertIn(f"--min-duration-seconds {expected_min_secs}", body)
    if job_id == "linux_static":
        advisory_restore_pos = body.find("- name: Restore cargo-deny advisory-db cache")
        prepare_pos = body.find("- name: Prepare target cache pruning")
        test_case.assertNotEqual(
            advisory_restore_pos,
            -1,
            "linux_static missing Restore cargo-deny advisory-db cache",
        )
        test_case.assertNotEqual(
            prepare_pos,
            -1,
            "linux_static missing Prepare target cache pruning",
        )
        test_case.assertLess(
            advisory_restore_pos,
            prepare_pos,
            "linux_static must restore cargo-deny advisory-db cache before Prepare target cache pruning",
        )


def assert_target_cache_encodes_linker_rustflags_hash(
    test_case: unittest.TestCase,
) -> None:
    """Verify Windows rust-target-* jobs (and windows_sentry_sidecar) encode windows_linker rustflags_hash,
    and Linux target-cache jobs omit linux_linker (Linux selects mold via .cargo/linux-x86_64-linker.sh)."""
    pruner_expr = "${{ hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py') }}"
    jobs_section = "\n".join(
        p.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
        for p in check_workflow_suite_paths(ROOT)
    )
    job_re = re.compile(
        r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )

    windows_target_jobs = {
        "windows_build",
        "windows_e5",
        "windows_secondary_fault_build",
        "windows_secondary_no_default_build",
        "windows_pr_core_build",
        "windows_ord_tui",
        "windows_vscode_extension",
    }
    windows_no_linker_target_jobs = {"windows_static"}
    linux_target_jobs = {
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_ord_tui",
        "linux_ord_mcp",
        "linux_vscode_extension",
    }
    found_windows: set[str] = set()
    found_windows_no_linker: set[str] = set()
    found_linux: set[str] = set()

    for match in job_re.finditer(jobs_section):
        job_id = match.group(1)
        body = match.group(2)
        if "key: rust-target-" not in body:
            continue
        if job_id in windows_target_jobs:
            found_windows.add(job_id)
            linker_id = "windows_linker"
        elif job_id in windows_no_linker_target_jobs:
            found_windows_no_linker.add(job_id)
            with test_case.subTest(workflow="check.yml", job=job_id):
                test_case.assertNotIn("id: windows_linker", body)
                test_case.assertNotIn("configure-windows-lld-link", body)
                test_case.assertNotIn("steps.windows_linker.outputs.rustflags_hash", body)
            continue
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
            if job_id in WINDOWS_DAILY_BUCKET_RESTORE_JOBS:
                bucket_seg = f"{expected_segment}{REUSABLE_DRIFT_REFRESH_SUFFIX}"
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
    test_case.assertEqual(found_windows_no_linker, windows_no_linker_target_jobs)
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

    # windows_ord_tui ord-tui-target-* must also encode windows_linker rustflags_hash.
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
