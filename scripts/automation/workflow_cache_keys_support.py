import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci_scope_graph import load_workspace_closures
from scripts.automation.workflow_linker_hash_support import STATIC_DRIFT_REFRESH_JOBS, static_drift_refresh_cache_clause

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_ACTIONS_CACHE_SHA = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
EXPECTED_ACTIONS_CACHE_VERSION = "v6.1.0"


def assert_mtime_restore_contract(test_case: unittest.TestCase) -> None:
    """Verify mtime restore steps are gated on cache-matched-key and use cmd on Windows."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    windows_jobs = {
        "windows_build", "windows_static", "windows_e5", "windows_pr_core_build",
        "windows_secondary_fault_build", "windows_secondary_no_default_build",
    }
    target_cache_jobs = (
        "linux_build", "linux_static", "linux_e5", "linux_cli_smoke", "linux_secondary", "linux_ord_tui", "linux_ord_mcp",
        "linux_vscode_extension", "windows_build", "windows_static", "windows_e5",
        "windows_pr_core_build", "windows_secondary_fault_build", "windows_secondary_no_default_build",
        "macos_build", "macos_clippy", "macos_pr_core_build", "macos_secondary",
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
                    "if: (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true') && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
                )
            elif job_name == "windows_e5":
                expected_mtime_if = (
                    "if: needs.windows_build.result != 'success' && ((needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.e5 == 'true') || steps.ord_cache.outputs.cache-hit != 'true') && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
                )
            elif job_name in ("linux_ord_tui", "linux_ord_mcp", "linux_vscode_extension", "linux_e5", "linux_cli_smoke"):
                scope_clause = {"linux_e5": " && needs.scope.outputs.binary_replay == 'true'", "linux_cli_smoke": " && needs.scope.outputs.cli_smoke == 'true'"}.get(job_name, "")
                expected_mtime_if = (
                    f"if: needs.scope.outputs.linux_rust != 'true'{scope_clause} && steps.ord_cache.outputs.cache-hit != 'true' && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''")
            test_case.assertIn(expected_mtime_if, step_body)
            refresh_suffix = " --refresh-threshold 40" if job_name in STATIC_DRIFT_REFRESH_JOBS else ""
            if job_name in STATIC_DRIFT_REFRESH_JOBS:
                test_case.assertIn("id: restore_mtimes", step_body)
            if job_name in windows_jobs:
                test_case.assertIn("shell: cmd", step_body)
                test_case.assertNotIn("shell: pwsh", step_body)
                test_case.assertIn(f"run: python scripts/prune-target-cache.py --restore-mtimes --target target{refresh_suffix}", step_body)
            else:
                test_case.assertIn(f"run: python3 scripts/prune-target-cache.py --restore-mtimes --target target{refresh_suffix}", step_body)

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
    expected_step = (
        "      - name: Setup CI tools\n"
        "        uses: ./actions/setup-ci-tools\n"
    )
    for job_name in (
        "linux_secondary", "windows_e5", "windows_secondary_fault_build", "windows_secondary_no_default_build",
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
            expected_job_step = expected_step
            if job_name == "windows_e5":
                expected_job_step = (
                    "      - name: Setup CI tools\n"
                    "        if: needs.windows_build.result != 'success' && ((needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.e5 == 'true') || steps.ord_cache.outputs.cache-hit != 'true')\n"
                    "        uses: ./actions/setup-ci-tools\n"
                )
            test_case.assertIn(expected_job_step, body)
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
        "      - name: Setup CI tools\n"
        "        uses: ./actions/setup-ci-tools\n"
        "        with:\n"
        "          save: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}\n"
    )
    test_case.assertIn(expected_step, body)
    test_case.assertNotIn("- name: Restore cargo-nextest cache", body)
    test_case.assertNotIn("- name: Cache cargo-nextest", body)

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


AWS_LC_PREFIX_STATE_SEGMENT = (
    "${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}"
)
AWS_LC_PREFIX_VALID_GUARD = "steps.aws_lc_prefix.outputs.valid == 'true'"


def assert_target_cache_encodes_aws_lc_prefix_state(
    test_case: unittest.TestCase,
) -> None:
    """Verify every rust-target-* restore, prune, and save step in check.yml enforces AWS-LC prefix state."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
    jobs_section = check_text.split("\njobs:\n", 1)[1]
    job_re = re.compile(
        r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )
    key_prefix_re = re.compile(
        r"^rust-target-[^\n]+-\$\{\{ runner\.os \}\}-\$\{\{ runner\.arch \}\}-"
        + re.escape(AWS_LC_PREFIX_STATE_SEGMENT)
        + r"-"
    )

    visual_tools_jobs = {
        f"{os_}_{tool}" for os_ in ("linux", "windows", "macos") for tool in ("ord_tui", "vscode_extension")
    }
    expected_restore_jobs = {
        "linux_build", "linux_static", "linux_e5", "linux_cli_smoke", "linux_secondary", "linux_ord_mcp", "windows_build",
        "windows_static", "windows_e5", "windows_secondary_fault_build",
        "windows_secondary_no_default_build", "windows_pr_core_build",
        "macos_build", "macos_clippy", "macos_pr_core_build", "macos_secondary",
    } | visual_tools_jobs
    expected_save_jobs = expected_restore_jobs - (
        {"linux_e5", "linux_cli_smoke", "windows_pr_core_build", "windows_e5", "macos_pr_core_build", "linux_ord_mcp"} | visual_tools_jobs
    )
    expected_cache_key_prefix_jobs = {
        "linux_build", "windows_build",
        "windows_secondary_fault_build",
        "windows_secondary_no_default_build",
    }

    found_restore_jobs: set[str] = set()
    found_save_jobs: set[str] = set()
    found_cache_key_prefix_jobs: set[str] = set()

    for match in job_re.finditer(jobs_section):
        job_id, body = match.group(1), match.group(2)
        # Skip non-target-cache jobs and linux_appliance_container (Bookworm glibc 2.36 cannot reuse host AWS-LC prefix).
        if "key: rust-target-" not in body or job_id == "linux_appliance_container":
            continue
        found_restore_jobs.add(job_id)

        with test_case.subTest(job=job_id):
            aws_pos = body.find("id: aws_lc_prefix")
            restore_pos = body.find("- name: Restore target cache")
            test_case.assertNotEqual(aws_pos, -1, f"{job_id} missing id: aws_lc_prefix")
            test_case.assertLess(
                aws_pos,
                restore_pos,
                f"{job_id} must run Activate AWS-LC static prefix before Restore target cache",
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
            primary_key = primary_match.group(1)
            test_case.assertRegex(
                primary_key,
                key_prefix_re,
                f"{job_id} primary key must place AWS-LC state right after runner.os-runner.arch-: {primary_key}",
            )

            restore_keys = re.findall(
                r"^\s{12}(rust-target-.+?)\s*$", restore_body, flags=re.MULTILINE
            )
            test_case.assertGreaterEqual(
                len(restore_keys), 6, f"{job_id} must define state-scoped and awslc1 fallback restore-keys"
            )
            test_case.assertEqual(
                len(restore_keys) % 2, 0, f"{job_id} restore-keys must pair state-scoped and awslc1 fallbacks"
            )
            half = len(restore_keys) // 2
            state_scoped_keys = restore_keys[:half]
            fallback_keys = restore_keys[half:]
            for rk in state_scoped_keys:
                test_case.assertRegex(
                    rk,
                    key_prefix_re,
                    f"{job_id} restore-key must place AWS-LC state right after runner.os-runner.arch-: {rk}",
                )
            test_case.assertEqual(
                fallback_keys,
                [rk.replace(AWS_LC_PREFIX_STATE_SEGMENT, "awslc1") for rk in state_scoped_keys],
                f"{job_id} must append matching explicit awslc1 fallback restore-keys",
            )

            prefix_match = re.search(
                r"^\s+CACHE_KEY_PREFIX:\s*(rust-target-.+?)\s*$",
                body,
                flags=re.MULTILINE,
            )
            if prefix_match is not None:
                found_cache_key_prefix_jobs.add(job_id)
                test_case.assertEqual(
                    prefix_match.group(1),
                    restore_keys[1] if job_id in STATIC_DRIFT_REFRESH_JOBS else restore_keys[0],
                    f"{job_id} CACHE_KEY_PREFIX must match its pruner-scoped restore-key",
                )

            save_match = re.search(
                r"^      - name: Save target cache\n(.*?)(?=^      - |\Z)",
                body,
                flags=re.MULTILINE | re.DOTALL,
            )
            if save_match is not None:
                found_save_jobs.add(job_id)
                save_if = next(
                    (
                        line.strip()
                        for line in save_match.group(1).splitlines()
                        if line.strip().startswith("if:")
                    ),
                    "",
                )
                test_case.assertIn(
                    AWS_LC_PREFIX_VALID_GUARD,
                    save_if,
                    f"{job_id} Save target cache must gate on {AWS_LC_PREFIX_VALID_GUARD}: {save_if}",
                )

                static_full_scope_guard = (
                    "needs.scope.outputs.fault == 'true' && "
                    "needs.scope.outputs.no_default == 'true'"
                )
                if job_id in ("linux_static", "windows_static"):
                    test_case.assertIn(
                        static_full_scope_guard,
                        save_if,
                        f"{job_id} Save target cache must gate on {static_full_scope_guard}: {save_if}",
                    )

                cache_gate = static_drift_refresh_cache_clause(job_id) if job_id in STATIC_DRIFT_REFRESH_JOBS else "steps.target_cache.outputs.cache-hit != 'true'"
                main_prune_clause = f"github.event_name == 'push' && github.ref == 'refs/heads/main' && {AWS_LC_PREFIX_VALID_GUARD} && {cache_gate}"
                if job_id in ("linux_static", "windows_static"):
                    main_prune_clause += f" && {static_full_scope_guard}"
                pr_prune_clause = (
                    "(github.event_name == 'pull_request' && "
                    "needs.scope.outputs.cache_pruning == 'true')"
                )
                for step_name in (
                    "Prepare target cache pruning",
                    "Prune stale target artifacts",
                ):
                    step_match = re.search(
                        rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
                        body,
                        flags=re.MULTILINE | re.DOTALL,
                    )
                    test_case.assertIsNotNone(step_match, f"{job_id} missing {step_name}")
                    assert step_match is not None
                    step_if = next(
                        (
                            line.strip()
                            for line in step_match.group(1).splitlines()
                            if line.strip().startswith("if:")
                        ),
                        "",
                    )
                    test_case.assertIn(
                        f"({main_prune_clause}) || {pr_prune_clause}",
                        step_if,
                        f"{job_id} {step_name} must gate main-branch pruning on {AWS_LC_PREFIX_VALID_GUARD} and keep pull_request cache_pruning dry run independent: {step_if}",
                    )

    test_case.assertEqual(found_restore_jobs, expected_restore_jobs)
    test_case.assertEqual(found_save_jobs, expected_save_jobs)
    test_case.assertEqual(found_cache_key_prefix_jobs, expected_cache_key_prefix_jobs)

    # Also enforce the same AWS-LC prefix state contract on nightly.yml and bencher.yml.
    for rel_path, expected_job, expect_save in (
        (".github/workflows/nightly.yml", "tier4_rust", False),
        (".github/workflows/bencher.yml", "bench", True),
    ):
        with test_case.subTest(workflow=rel_path, job=expected_job):
            wf_text = (ROOT / rel_path).read_text(encoding="utf-8")
            wf_jobs = wf_text.split("\njobs:\n", 1)[1]
            wf_match = re.search(
                rf"^  {re.escape(expected_job)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                wf_jobs,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(wf_match, f"{rel_path} missing job {expected_job}")
            assert wf_match is not None
            wf_body = wf_match.group(1)

            aws_pos = wf_body.find("id: aws_lc_prefix")
            restore_pos = wf_body.find("- name: Restore target cache")
            test_case.assertNotEqual(aws_pos, -1, f"{rel_path}:{expected_job} missing id: aws_lc_prefix")
            test_case.assertLess(aws_pos, restore_pos)

            restore_match = re.search(
                r"^      - name: Restore target cache\n(.*?)(?=^      - |\Z)",
                wf_body,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(restore_match)
            assert restore_match is not None
            restore_body = restore_match.group(1)
            primary_match = re.search(r"^\s+key:\s*(rust-target-.+?)\s*$", restore_body, flags=re.MULTILINE)
            test_case.assertIsNotNone(primary_match)
            assert primary_match is not None
            test_case.assertRegex(primary_match.group(1), key_prefix_re)

            restore_keys = re.findall(
                r"^\s{12}(rust-target-.+?)\s*$", restore_body, flags=re.MULTILINE
            )
            test_case.assertGreaterEqual(len(restore_keys), 6)
            test_case.assertEqual(len(restore_keys) % 2, 0)
            half = len(restore_keys) // 2
            state_scoped_keys = restore_keys[:half]
            fallback_keys = restore_keys[half:]
            for rk in state_scoped_keys:
                test_case.assertRegex(rk, key_prefix_re)
            test_case.assertEqual(
                fallback_keys,
                [rk.replace(AWS_LC_PREFIX_STATE_SEGMENT, "awslc1") for rk in state_scoped_keys],
                f"{rel_path}:{expected_job} must append matching explicit awslc1 fallback restore-keys",
            )

            if expect_save:
                for step_name in (
                    "Prepare target cache pruning",
                    "Prune stale target artifacts",
                    "Save target cache",
                ):
                    step_match = re.search(
                        rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
                        wf_body,
                        flags=re.MULTILINE | re.DOTALL,
                    )
                    test_case.assertIsNotNone(step_match, f"{rel_path}:{expected_job} missing {step_name}")
                    assert step_match is not None
                    step_if = next(
                        (
                            line.strip()
                            for line in step_match.group(1).splitlines()
                            if line.strip().startswith("if:")
                        ),
                        "",
                    )
                    test_case.assertIn(AWS_LC_PREFIX_VALID_GUARD, step_if)


def assert_release_and_nightly_restore_shared_rust_caches_readonly(
    test_case: unittest.TestCase,
    iter_workflow_and_action_files,
    extract_steps,
    strip_yaml_scalar,
    cargo_registry_cache_action: str,
) -> None:
    by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
    release_text = by_rel[".github/workflows/release.yml"].read_text(encoding="utf-8")
    release_steps = extract_steps(release_text)
    reg_steps = [
        s
        for s in release_steps
        if s.uses_raw and strip_yaml_scalar(s.uses_raw) == cargo_registry_cache_action
    ]
    test_case.assertEqual(len(reg_steps), 2, "release.yml must call ./actions/cargo-registry-cache twice")
    test_case.assertEqual([s.with_inputs.get("save") for s in reg_steps], ["false", "false"])
    test_case.assertLess(
        release_text.index("uses: ./actions/setup-rust-toolchain"),
        release_text.index(f"uses: {cargo_registry_cache_action}"),
    )
    test_case.assertLess(
        release_text.index(f"uses: {cargo_registry_cache_action}"),
        release_text.index("cargo build --locked --profile release-dist"),
    )

    nightly_text = by_rel[".github/workflows/nightly.yml"].read_text(encoding="utf-8")
    tier4_match = re.search(
        r"^  tier4_rust:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        nightly_text,
        flags=re.MULTILINE | re.DOTALL,
    )
    test_case.assertIsNotNone(tier4_match, "missing tier4_rust job in nightly.yml")
    assert tier4_match is not None
    tier4_body = tier4_match.group(1)
    tier4_steps = extract_steps(tier4_body)
    save_steps = [
        s
        for s in tier4_steps
        if s.uses_raw and strip_yaml_scalar(s.uses_raw).startswith("actions/cache/save@")
    ]
    test_case.assertEqual(save_steps, [], "nightly.yml tier4_rust must stay restore-only")
    setup_ci_tools_steps = [
        s for s in tier4_steps if s.uses_raw and strip_yaml_scalar(s.uses_raw) == "./actions/setup-ci-tools"
    ]
    test_case.assertEqual(len(setup_ci_tools_steps), 1, "nightly.yml tier4_rust must call ./actions/setup-ci-tools once")
    save_input = setup_ci_tools_steps[0].with_inputs.get("save")
    test_case.assertTrue(save_input in (None, "false"), f"tier4_rust setup-ci-tools must be restore-only, got {save_input!r}")
    for token in (
        "CARGO_PROFILE_DEV_DEBUG: 0",
        "CARGO_PROFILE_TEST_DEBUG: 0",
        "CARGO_PROFILE_DEV_STRIP: symbols",
        "CARGO_PROFILE_TEST_STRIP: symbols",
        "uses: ./actions/setup-ci-tools",
        "uses: ./actions/export-gha-cache-env",
        "SCCACHE_GHA_RW_MODE: READ_ONLY",
        "run: scripts/sccache-probe.sh",
        "uses: ./actions/restore-aws-lc-prefix",
        "rust-target-build-${{ runner.os }}-${{ runner.arch }}-${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}-strip1-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-",
        "rust-target-build-${{ runner.os }}-${{ runner.arch }}-awslc1-strip1-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-",
        "if: runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''",
        "run: python3 scripts/prune-target-cache.py --restore-mtimes --target target",
        "cargo test --locked -p pqvcs-server-sim --test integration --test sim_atc --test sim_recovery -- atc12_at09_",
        "cargo test --locked -p pqvcs-server-sim --test integration --test sim_atc --test sim_recovery -- df02_storage_performance",
        "cargo build --locked -p pqvcs-cli --bin ord",
        "--exec-ord-bin target/debug/ord",
    ):
        test_case.assertIn(token, tier4_body)
    for forbidden in (
        "READ_WRITE",
        "taiki-e/install-action",
        "key: sccache-${{ runner.os }}-${{ runner.arch }}-0.21.0",
        "key: mold-${{ runner.os }}-${{ runner.arch }}-3.0.0",
        "- name: Configure mold",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold",
        "cargo test --workspace",
        "--release",
        "target/release/ord",
    ):
        test_case.assertNotIn(forbidden, tier4_body)


def assert_action_deps_cache_contract(
    test_case: unittest.TestCase,
    text: str,
    *,
    restore_name: str,
    save_name: str,
    target_dir: str,
    key_prefix: str,
    check_no_secrets: bool = False,
    include_deps_env_hash: bool = False,
) -> None:
    """Verify Cargo target dependency restore/save steps in composite actions."""
    deps_restore = re.search(rf"    - name: {re.escape(restore_name)}\n(.*?)(?=    - name:|\Z)", text, flags=re.DOTALL)
    test_case.assertIsNotNone(deps_restore, f"missing {restore_name!r}")
    assert deps_restore is not None
    restore_body = deps_restore.group(1)
    for subdir in ("deps", "build", ".fingerprint"):
        test_case.assertIn(
            f"${{{{ runner.temp }}}}/{target_dir}/${{{{ steps.cache_keys.outputs.build-profile }}}}/{subdir}", restore_body)
    env_seg = "-${{ steps.cache_keys.outputs.deps-env-hash }}" if include_deps_env_hash else ""
    primary_key = f"{key_prefix}-${{{{ runner.os }}}}-${{{{ runner.arch }}}}-${{{{ steps.cache_keys.outputs.build-profile }}}}-${{{{ steps.cache_keys.outputs.toolchain-hash }}}}{env_seg}-${{{{ steps.cache_keys.outputs.cargo-lock-hash }}}}"
    restore_prefix = f"{key_prefix}-${{{{ runner.os }}}}-${{{{ runner.arch }}}}-${{{{ steps.cache_keys.outputs.build-profile }}}}-${{{{ steps.cache_keys.outputs.toolchain-hash }}}}{env_seg}-"
    for token in (f"key: {primary_key}", "restore-keys:", restore_prefix):
        test_case.assertIn(token, restore_body)
    if include_deps_env_hash:
        rk_block = restore_body.split("restore-keys:", 1)[1]
        test_case.assertNotIn(primary_key, rk_block)
    if check_no_secrets:
        test_case.assertNotIn("INPUT_KEY", restore_body)
        test_case.assertNotIn("PQVCS_SIGNING_KEY", restore_body)

    deps_save = re.search(
        rf"    - name: {re.escape(save_name)}\n(.*?)(?=    - name:|\Z)",
        text,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(deps_save, f"missing {save_name!r}")
    assert deps_save is not None
    save_body = deps_save.group(1)
    test_case.assertIn("steps.deps_cache.outputs.cache-hit != 'true'", save_body)
    test_case.assertIn(
        "(github.repository != 'Ordinality-Labs/ordinality' || (github.event_name == 'push' && github.ref == 'refs/heads/main'))",
        save_body,
    )
    if check_no_secrets:
        test_case.assertNotIn("INPUT_KEY", save_body)
        test_case.assertNotIn("PQVCS_SIGNING_KEY", save_body)


def assert_sign_action_hashes_pqvcs_sign_closure_and_checks_local_stamp(
    test_case: unittest.TestCase,
    text: str,
) -> None:
    """Verify actions/sign hashes the pqvcs-sign crate closure and validates deps/binary caches."""
    import tomllib

    ws_deps: dict[str, set[str]] = {}
    for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
        parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
        pkg_name = parsed["package"]["name"]
        deps: set[str] = set()
        for section in ("dependencies", "build-dependencies"):
            for dep_name, spec in parsed.get(section, {}).items():
                if isinstance(spec, dict) and ("path" in spec or spec.get("workspace")):
                    deps.add(dep_name)
        ws_deps[pkg_name] = deps
    closure: set[str] = set()
    stack = ["pqvcs-sign"]
    while stack:
        cur = stack.pop()
        if cur in closure:
            continue
        closure.add(cur)
        for dep in ws_deps.get(cur, ()):
            if dep in ws_deps:
                stack.append(dep)
    test_case.assertEqual(
        sorted(closure),
        [
            "pqvcs-kernel",
            "pqvcs-keystore",
            "pqvcs-path-guard",
            "pqvcs-platform-signers",
            "pqvcs-sign",
        ],
    )
    test_case.assertNotIn("LC_ALL=C find Cargo.toml crates ", text)
    for crate_name in sorted(closure):
        test_case.assertIn(f"crates/{crate_name}", text)
    for token in (
        "local-bin-hit=", "steps.cache_keys.outputs.local-bin-hit != 'true'", "pqvcs-sign.cache-stamp",
        "deps-env-hash=", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
        "CARGO_TARGET_.*_RUSTFLAGS", "AWS_LC_SYS_", ".cargo/config.toml", 'build_stamp="${build_profile}:https-transport:${toolchain_hash}:${cargo_lock_hash}:${source_hash}:${deps_env_hash}"',
        "-path 'crates/*/tests'", "-path 'crates/*/benches'", "-path 'crates/*/examples'", "-prune -o",
        "key: pqvcs-sign-build-${{ runner.os }}-${{ runner.arch }}-${{ steps.cache_keys.outputs.build-profile }}-https-${{ steps.cache_keys.outputs.toolchain-hash }}-${{ steps.cache_keys.outputs.deps-env-hash }}-${{ steps.cache_keys.outputs.cargo-lock-hash }}-${{ steps.cache_keys.outputs.source-hash }}",
        "key: pqvcs-sign-deps-${{ runner.os }}-${{ runner.arch }}-${{ steps.cache_keys.outputs.build-profile }}-",
    ):
        test_case.assertIn(token, text)
    restore_step = re.search(
        r"    - name: Restore pqvcs-sign build cache \(opt-in\)\n(.*?)(?=    - name:|\Z)",
        text,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(restore_step)
    assert restore_step is not None
    test_case.assertNotIn("restore-keys:", restore_step.group(1))
    assert_action_deps_cache_contract(
        test_case,
        text,
        restore_name="Restore pqvcs-sign dependency cache (opt-in)",
        save_name="Save pqvcs-sign dependency cache (opt-in)",
        target_dir="pqvcs-sign-target",
        key_prefix="pqvcs-sign-deps",
        check_no_secrets=True,
        include_deps_env_hash=True,
    )


def assert_verify_proof_source_hash_closure_and_pruning(
    test_case: unittest.TestCase,
    action_text: str,
) -> None:
    """Assert verify-proof hashes the exact pqvcs-cli non-dev closure and prunes test dirs."""
    member_dir_to_pkg, closures = load_workspace_closures(ROOT)
    pkg_to_member_dir = {pkg: rel_dir for rel_dir, pkg in member_dir_to_pkg.items()}
    closure_roots, closure_deps = closures["verify_proof_action"]
    expected_dirs = {pkg_to_member_dir[pkg] for pkg in (closure_roots | closure_deps)}

    source_hash_match = re.search(
        r'source_hash="\$\(\s*cd "\$action_repo"\s*(LC_ALL=C find Cargo\.toml .*?\| awk \'\{print \$1\}\')\s*\)"',
        action_text,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(
        source_hash_match,
        "missing source_hash find command in actions/verify-proof/action.yml",
    )
    assert source_hash_match is not None
    source_hash_cmd = source_hash_match.group(1)
    find_paths_match = re.search(
        r"LC_ALL=C find Cargo\.toml\s+(.*?)\s+\\\(\s+\\\(\s+-path",
        source_hash_cmd,
        flags=re.DOTALL,
    )
    test_case.assertIsNotNone(
        find_paths_match,
        "could not parse crate directory list from source_hash find command",
    )
    assert find_paths_match is not None
    listed_dirs = [
        token.rstrip("\\")
        for token in find_paths_match.group(1).split()
        if token != "\\"
    ]
    test_case.assertEqual(
        len(listed_dirs),
        len(set(listed_dirs)),
        f"duplicate crate directories in actions/verify-proof/action.yml: {listed_dirs}",
    )
    test_case.assertEqual(
        set(listed_dirs),
        expected_dirs,
        "actions/verify-proof/action.yml source_hash crate list drifted from pqvcs-cli non-dev closure; "
        f"missing={sorted(expected_dirs - set(listed_dirs))}, extra={sorted(set(listed_dirs) - expected_dirs)}",
    )
    test_case.assertEqual(
        listed_dirs,
        sorted(listed_dirs),
        "crate directories in actions/verify-proof/action.yml source_hash must remain sorted alphabetically",
    )

    if shutil.which("bash") is None or shutil.which("sha256sum") is None:
        return

    with tempfile.TemporaryDirectory() as tmpdir:
        repo = Path(tmpdir)
        (repo / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
        for crate_dir in listed_dirs:
            src_dir = repo / crate_dir / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (repo / crate_dir / "Cargo.toml").write_text("[package]\n", encoding="utf-8")
            (src_dir / "lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")

        def compute_source_hash() -> str:
            proc = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", source_hash_cmd],
                cwd=repo,
                capture_output=True,
                text=True,
                check=True,
            )
            digest = proc.stdout.strip()
            test_case.assertRegex(digest, r"^[0-9a-f]{64}$")
            return digest

        baseline_hash = compute_source_hash()
        for pruned_subdir in ("tests", "benches", "examples"):
            pruned_file = repo / "crates/pqvcs-proof-verifier" / pruned_subdir / "sample.rs"
            pruned_file.parent.mkdir(parents=True, exist_ok=True)
            pruned_file.write_text("fn pruned() {}\n", encoding="utf-8")
        test_case.assertEqual(
            compute_source_hash(),
            baseline_hash,
            "edits under crates/pqvcs-proof-verifier/{tests,benches,examples} must remain pruned",
        )
        (repo / "crates/pqvcs-proof-verifier/src/lib.rs").write_text(
            "pub fn v() -> u32 { 2 }\n", encoding="utf-8"
        )
        test_case.assertNotEqual(
            compute_source_hash(),
            baseline_hash,
            "editing crates/pqvcs-proof-verifier/src/lib.rs must invalidate source_hash",
        )



def assert_visual_tools_cache_and_ci_tools_contract(
    test_case: unittest.TestCase,
    extract_steps,
) -> None:
    """Verify linux_ord_tui and linux_vscode_extension setup-ci-tools, mold, sccache, and target caches."""
    check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")

    def _job_body(name: str) -> str:
        match = re.search(
            rf"^  {re.escape(name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            check_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        test_case.assertIsNotNone(match, f"missing job {name} in check.yml")
        assert match is not None
        return match.group(1)

    fallback_guard = "needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true'"

    for job_name in ("linux_ord_tui", "linux_ord_mcp", "linux_vscode_extension"):
        with test_case.subTest(job=job_name):
            body = _job_body(job_name)
            for token in ("uses: ./actions/setup-ci-tools", "run: scripts/sccache-probe.sh", "- name: Restore target cache", "- name: Restore source mtimes from target cache"):
                test_case.assertIn(token, body)
            for before, after in (
                ("uses: ./actions/setup-ci-tools", "run: scripts/sccache-probe.sh"),
                ("- name: Restore AWS-LC static prefix", "- name: Restore target cache"),
                ("- name: Restore target cache", "- name: Restore source mtimes from target cache"),
                ("- name: Restore source mtimes from target cache", "- name: Build ord CLI binary"),
            ):
                test_case.assertLess(body.index(before), body.index(after), f"{job_name}: {before} must precede {after}")
            for forbidden in ("- name: Configure mold", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold", "- name: Save target cache"):
                test_case.assertNotIn(forbidden, body)
            test_case.assertIn("run: sccache --show-stats", body)

    ord_tui_body = _job_body("linux_ord_tui")
    ord_tui_steps = extract_steps(ord_tui_body)
    tui_restore = [s for s in ord_tui_steps if s.name == "Restore ord-tui target cache"]
    tui_save = [s for s in ord_tui_steps if s.name == "Save ord-tui target cache"]
    test_case.assertEqual(len(tui_restore), 1)
    test_case.assertEqual(len(tui_save), 1)
    tui_key = tui_restore[0].with_inputs.get("key", "")
    test_case.assertTrue(tui_key.startswith("ord-tui-target-${{ runner.os }}-${{ runner.arch }}-"))
    test_case.assertNotIn("awslc", tui_key)
    for token in (
        "hashFiles('rust-toolchain.toml')",
        "hashFiles('.cargo/config.toml')",
        "hashFiles('sidecars/ord-tui/Cargo.lock')",
        "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')",
        "hashFiles('sidecars/ord-tui/Cargo.toml')",
        "needs.scope.outputs.cache_bucket",
    ):
        test_case.assertIn(token, tui_key)
    test_case.assertEqual(
        tui_save[0].with_inputs.get("key"),
        "${{ steps.ord_tui_target_cache.outputs.cache-primary-key }}",
    )
    test_case.assertIn("if: steps.ord_tui_target_cache.outputs.cache-matched-key != ''", ord_tui_body)
    test_case.assertIn("--restore-mtimes --target sidecars/ord-tui/target --repo .", ord_tui_body)
    test_case.assertIn("--prepare --target sidecars/ord-tui/target --marker", ord_tui_body)
    test_case.assertIn("--target sidecars/ord-tui/target --repo . --marker", ord_tui_body)
    test_case.assertIn(
        "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.ord_tui_target_cache.outputs.cache-hit != 'true'",
        ord_tui_body,
    )

    vscode_body = _job_body("linux_vscode_extension")
    for step_name in (
        "Setup pinned Rust toolchain",
        "Setup CI tools",
        "Export GitHub Actions cache env",
        "Configure sccache",
        "Cache Cargo registry and tools",
        "Restore AWS-LC static prefix",
        "Restore target cache",
        "Restore source mtimes from target cache",
        "Build ord CLI binary",
    ):
        step_match = re.search(
            rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)",
            vscode_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        test_case.assertIsNotNone(step_match, f"missing step {step_name} in linux_vscode_extension")
        assert step_match is not None
        test_case.assertIn(
            fallback_guard,
            step_match.group(1),
            f"{step_name} in linux_vscode_extension must be gated on {fallback_guard}",
        )

    prune_body = _job_body("prune_target_caches")
    test_case.assertIn("linux_ord_tui", prune_body)
    test_case.assertIn("linux_ord_mcp", prune_body)


def validate_download_artifact_steps(
    rel_path: str,
    text: str,
    extract_steps,
    strip_yaml_scalar,
) -> list[str]:
    """Fail if any actions/download-artifact step sets merge-multiple: true without pattern."""
    violations: list[str] = []
    for step in extract_steps(text):
        if not step.uses_raw:
            continue
        uses_ref = strip_yaml_scalar(step.uses_raw)
        if not uses_ref.startswith("actions/download-artifact@"):
            continue
        if step.with_inputs.get("merge-multiple", "").strip().lower() == "true":
            if not step.with_inputs.get("pattern", "").strip():
                label = f"{rel_path}:{step.line_no}" + (f" ({step.name})" if step.name else "")
                violations.append(
                    f"{label}: actions/download-artifact with merge-multiple: true must set a non-empty pattern"
                )
    return violations


def assert_download_artifact_merge_multiple_requires_pattern(
    test_case: unittest.TestCase,
    iter_workflow_and_action_files,
    extract_steps,
    strip_yaml_scalar,
) -> None:
    """Verify every actions/download-artifact step with merge-multiple: true specifies pattern."""
    yaml_files = iter_workflow_and_action_files()
    test_case.assertTrue(yaml_files, "expected workflow/action YAML files to scan")
    merge_multiple_steps = 0
    violations: list[str] = []
    for path in yaml_files:
        rel_path = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        for step in extract_steps(text):
            if (
                step.uses_raw
                and strip_yaml_scalar(step.uses_raw).startswith("actions/download-artifact@")
                and step.with_inputs.get("merge-multiple", "").strip().lower() == "true"
            ):
                merge_multiple_steps += 1
        violations.extend(
            validate_download_artifact_steps(rel_path, text, extract_steps, strip_yaml_scalar)
        )
    test_case.assertGreaterEqual(merge_multiple_steps, 4)
    test_case.assertEqual(violations, [], "\n".join(violations))

    compare_text = (ROOT / "actions" / "compare-repro-records" / "action.yml").read_text(
        encoding="utf-8"
    )
    test_case.assertRegex(
        compare_text,
        r"(?m)^inputs:\n\s+record-pattern:\n(?:[^\n]*\n)*?\s+required:\s*false\n\s+default:\s*[\"']record-\*[\"']",
    )
    dl_steps = [s for s in extract_steps(compare_text) if s.name == "Download build records"]
    test_case.assertEqual(len(dl_steps), 1)
    test_case.assertEqual(dl_steps[0].with_inputs.get("pattern"), "${{ inputs.record-pattern }}")
    test_case.assertEqual(dl_steps[0].with_inputs.get("path"), "records")
    test_case.assertEqual(dl_steps[0].with_inputs.get("merge-multiple"), "true")

    synthetic_bad = (
        "jobs:\n  demo:\n    steps:\n"
        "      - name: Missing pattern\n"
        "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n"
        "        with:\n          path: out\n          merge-multiple: true\n"
        "      - name: Blank pattern\n"
        "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n"
        "        with:\n          pattern: \"   \"\n          merge-multiple: true\n"
        "      - name: Valid pattern\n"
        "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n"
        "        with:\n          pattern: record-*\n          merge-multiple: true\n"
        "      - name: Non-merged download\n"
        "        uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2\n"
        "        with:\n          name: single-artifact\n          merge-multiple: false\n"
    )
    bad_violations = validate_download_artifact_steps(
        "synthetic.yml", synthetic_bad, extract_steps, strip_yaml_scalar
    )
    test_case.assertEqual(len(bad_violations), 2, "\n".join(bad_violations))
    test_case.assertIn("Missing pattern", bad_violations[0])
    test_case.assertIn("Blank pattern", bad_violations[1])


EXPECTED_STRIP_ENV = (("CARGO_PROFILE_DEV_STRIP", "symbols"), ("CARGO_PROFILE_TEST_STRIP", "symbols"))


def validate_target_cache_strip_state(workflow_texts: dict[str, str]) -> list[str]:
    """Validate strip env parity and strip1 cache key tokens across all rust-target-* jobs."""
    violations: list[str] = []
    lane_members: dict[str, list[tuple[str, tuple[tuple[str, str], ...]]]] = {}
    job_re = re.compile(r"^  ([A-Za-z0-9_-]+):\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", re.M | re.S)
    for rel_path, wf_text in workflow_texts.items():
        if "\njobs:\n" not in wf_text:
            continue
        for match in job_re.finditer(wf_text.split("\njobs:\n", 1)[1]):
            job_id, body = match.group(1), match.group(2)
            if "key: rust-target-" not in body:
                continue
            label = f"{rel_path}:{job_id}"
            env_m = re.search(r"^    env:\n((?:      [^\n]*\n)*)", body, flags=re.M)
            strip_env = tuple(sorted(
                (m.group(1), m.group(2).strip().strip("'\""))
                for line in (env_m.group(1).splitlines() if env_m else ())
                if (m := re.match(r"^\s+(CARGO_PROFILE_[A-Z0-9_]+_STRIP):\s*(.+?)\s*$", line))
            ))
            is_stripped = strip_env == EXPECTED_STRIP_ENV
            if strip_env and not is_stripped:
                violations.append(f"{label}: incomplete/unexpected strip env {dict(strip_env)}")
            restore_m = re.search(r"^      - name: Restore target cache\n(.*?)(?=^      - |\Z)", body, re.M | re.S)
            key_m = re.search(r"^\s+key:\s*(rust-target-.+?)\s*$", restore_m.group(1), flags=re.M) if restore_m else None
            if restore_m is None or key_m is None:
                violations.append(f"{label}: missing Restore target cache step or rust-target-* primary key")
                continue
            primary_key = key_m.group(1)
            if lane_m := re.match(r"^(rust-target-[^-]+)-\$\{\{ runner\.os \}\}-\$\{\{ runner\.arch \}\}-", primary_key):
                lane_members.setdefault(lane_m.group(1), []).append((label, strip_env))
            restore_keys = re.findall(r"^\s{12}(rust-target-.+?)\s*$", restore_m.group(1), flags=re.M)
            half, state_tok, fb_tok = len(restore_keys) // 2, f"{AWS_LC_PREFIX_STATE_SEGMENT}-strip1-", "-awslc1-strip1-"
            checks = [(primary_key, state_tok, "primary key")] + [(rk, state_tok, "restore-key") for rk in restore_keys[:half]] + [(rk, fb_tok, "fallback restore-key") for rk in restore_keys[half:]]
            if prefix_m := re.search(r"^\s+CACHE_KEY_PREFIX:\s*(rust-target-.+?)\s*$", body, flags=re.M):
                checks.append((prefix_m.group(1), state_tok, "CACHE_KEY_PREFIX"))
            for val, tok, kind in checks:
                if is_stripped and tok not in val:
                    violations.append(f"{label}: stripped job {kind} must include strip1 after AWS-LC segment: {val}")
                elif not strip_env and "-strip1-" in val:
                    violations.append(f"{label}: unstripped job {kind} must omit strip1: {val}")
    for lane, members in sorted(lane_members.items()):
        if len({env for _, env in members}) > 1:
            violations.append(f"lane {lane} has mismatched CARGO_PROFILE_*_STRIP settings: " + ", ".join(f"{lbl}={dict(env)}" for lbl, env in members))
    return violations


def assert_target_cache_strip_state_contract(test_case: unittest.TestCase) -> None:
    """Verify real workflows and synthetic regressions for target cache strip-state parity."""
    real_texts = {p: (ROOT / p).read_text(encoding="utf-8") for p in (".github/workflows/check.yml", ".github/workflows/nightly.yml", ".github/workflows/bencher.yml")}
    violations = validate_target_cache_strip_state(real_texts)
    test_case.assertEqual(violations, [], "\n".join(violations))
    check_text = real_texts[".github/workflows/check.yml"]
    sim_missing_env = re.sub(r"(  linux_ord_tui:\n.*?CARGO_PROFILE_DEV_STRIP: symbols\n)      CARGO_PROFILE_TEST_STRIP: symbols\n", r"\1", check_text, count=1, flags=re.S)
    test_case.assertNotEqual(sim_missing_env, check_text)
    env_violations = "\n".join(validate_target_cache_strip_state({".github/workflows/check.yml": sim_missing_env}))
    test_case.assertIn("linux_ord_tui", env_violations)
    test_case.assertIn("lane rust-target-build has mismatched CARGO_PROFILE_*_STRIP settings", env_violations)
    sim_missing_key = re.sub(r"(  linux_build:\n.*?key: rust-target-build-\$\{\{ runner\.os \}\}-\$\{\{ runner\.arch \}\}-" + re.escape(AWS_LC_PREFIX_STATE_SEGMENT) + r"-)strip1-", r"\1", check_text, count=1, flags=re.S)
    test_case.assertNotEqual(sim_missing_key, check_text)
    key_violations = "\n".join(validate_target_cache_strip_state({".github/workflows/check.yml": sim_missing_key}))
    test_case.assertIn("linux_build: stripped job primary key must include strip1", key_violations)
