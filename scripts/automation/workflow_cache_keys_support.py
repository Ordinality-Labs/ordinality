import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci_scope_graph import load_workspace_closures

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
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_ord_tui",
        "linux_vscode_extension",
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_pr_core_build",
        "windows_secondary_fault_build",
        "windows_secondary_no_default_build",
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
                    "if: (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.linux_rust_static == 'true') && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
                )
            elif job_name == "windows_e5":
                expected_mtime_if = (
                    "if: needs.windows_build.result != 'success' && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
                )
            elif job_name in ("linux_ord_tui", "linux_vscode_extension"):
                expected_mtime_if = (
                    "if: needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true' && runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''"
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
                    "        if: needs.windows_build.result != 'success'\n"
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

    expected_restore_jobs = {
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_ord_tui",
        "linux_vscode_extension",
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_secondary_fault_build",
        "windows_secondary_no_default_build",
        "windows_pr_core_build",
        "macos_build",
        "macos_clippy",
        "macos_secondary",
    }
    expected_save_jobs = expected_restore_jobs - {
        "windows_pr_core_build",
        "windows_e5",
        "linux_ord_tui",
        "linux_vscode_extension",
    }
    expected_cache_key_prefix_jobs = {
        "linux_build",
        "windows_build",
        "windows_secondary_fault_build",
        "windows_secondary_no_default_build",
    }

    found_restore_jobs: set[str] = set()
    found_save_jobs: set[str] = set()
    found_cache_key_prefix_jobs: set[str] = set()

    for match in job_re.finditer(jobs_section):
        job_id = match.group(1)
        body = match.group(2)
        if "key: rust-target-" not in body:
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
                    restore_keys[0],
                    f"{job_id} CACHE_KEY_PREFIX must match its first restore-key",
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

                main_prune_clause = (
                    f"github.event_name == 'push' && github.ref == 'refs/heads/main' && "
                    f"{AWS_LC_PREFIX_VALID_GUARD} && steps.target_cache.outputs.cache-hit != 'true'"
                )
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
                        main_prune_clause,
                        step_if,
                        f"{job_id} {step_name} must gate main-branch pruning on {AWS_LC_PREFIX_VALID_GUARD}: {step_if}",
                    )
                    test_case.assertIn(
                        f"|| {pr_prune_clause}",
                        step_if,
                        f"{job_id} {step_name} must keep pull_request cache_pruning dry run independent of AWS-LC prefix state: {step_if}",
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
    test_case.assertEqual(len(reg_steps), 1, "release.yml must call ./actions/cargo-registry-cache once")
    test_case.assertEqual(reg_steps[0].with_inputs.get("save"), "false")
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
        "uses: ./actions/setup-ci-tools",
        "uses: ./actions/export-gha-cache-env",
        "SCCACHE_GHA_RW_MODE: READ_ONLY",
        "run: scripts/sccache-probe.sh",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold",
        "uses: ./actions/restore-aws-lc-prefix",
        "rust-target-build-${{ runner.os }}-${{ runner.arch }}-${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-",
        "rust-target-build-${{ runner.os }}-${{ runner.arch }}-awslc1-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-",
        "if: runner.environment == 'github-hosted' && steps.target_cache.outputs.cache-matched-key != ''",
        "run: python3 scripts/prune-target-cache.py --restore-mtimes --target target",
        "cargo test --locked -p pqvcs-server-sim --test integration --test sim_atc --test sim_recovery -- atc12_at09_",
        "cargo test --locked -p pqvcs-server-sim --test integration --test sim_atc --test sim_recovery -- df02_storage_performance",
    ):
        test_case.assertIn(token, tier4_body)
    for forbidden in (
        "READ_WRITE",
        "taiki-e/install-action",
        "key: sccache-${{ runner.os }}-${{ runner.arch }}-0.21.0",
        "key: mold-${{ runner.os }}-${{ runner.arch }}-3.0.0",
        "cargo test --workspace",
    ):
        test_case.assertNotIn(forbidden, tier4_body)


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

    for job_name in ("linux_ord_tui", "linux_vscode_extension"):
        with test_case.subTest(job=job_name):
            body = _job_body(job_name)
            test_case.assertIn("uses: ./actions/setup-ci-tools", body)
            test_case.assertIn("run: scripts/sccache-probe.sh", body)
            test_case.assertLess(
                body.index("uses: ./actions/setup-ci-tools"),
                body.index("run: scripts/sccache-probe.sh"),
                f"{job_name} must run ./actions/setup-ci-tools before scripts/sccache-probe.sh",
            )
            test_case.assertIn("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold", body)
            test_case.assertIn("- name: Restore target cache", body)
            test_case.assertIn("- name: Restore source mtimes from target cache", body)
            test_case.assertNotIn("- name: Save target cache", body)
            test_case.assertLess(
                body.index("- name: Restore AWS-LC static prefix"),
                body.index("- name: Restore target cache"),
            )
            test_case.assertLess(
                body.index("- name: Restore target cache"),
                body.index("- name: Restore source mtimes from target cache"),
            )
            test_case.assertLess(
                body.index("- name: Restore source mtimes from target cache"),
                body.index("- name: Build ord CLI binary"),
            )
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
        "Configure mold",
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


def assert_target_cache_encodes_linker_rustflags_hash(
    test_case: unittest.TestCase,
) -> None:
    """Verify every Windows and Linux rust-target-* job (plus windows_sentry_sidecar) encodes linker rustflags_hash."""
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
    }
    linux_target_jobs = {
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_ord_tui",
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
            linker_id = "linux_linker"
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
            if linker_id == "linux_linker":
                test_case.assertIn('echo "rustflags_hash=${rustflags_hash}" >> "$GITHUB_OUTPUT"', body)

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
            test_case.assertTrue(
                state_scoped[0].endswith(expected_segment),
                f"{job_id} first restore-key must end with {expected_segment}: {state_scoped[0]}",
            )
            test_case.assertTrue(
                fallbacks[0].endswith(expected_segment),
                f"{job_id} first awslc1 fallback restore-key must end with {expected_segment}: {fallbacks[0]}",
            )
            for rk in state_scoped[1:] + fallbacks[1:]:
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

    # Also verify nightly.yml (tier4_rust) and bencher.yml (bench) mirror linux_linker rustflags_hash.
    linux_seg = f"{pruner_expr}-${{{{ steps.linux_linker.outputs.rustflags_hash }}}}-"
    for rel_path, job_id, pruner_scoped_count in (
        (".github/workflows/nightly.yml", "tier4_rust", 2),
        (".github/workflows/bencher.yml", "bench", 1),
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
            test_case.assertIn("id: linux_linker", wf_body)
            test_case.assertIn('echo "rustflags_hash=${rustflags_hash}" >> "$GITHUB_OUTPUT"', wf_body)
            test_case.assertLess(
                wf_body.index("id: linux_linker"),
                wf_body.index("- name: Restore target cache"),
            )
            wf_restore = re.search(
                r"^      - name: Restore target cache\n(.*?)(?=^      - |\Z)",
                wf_body,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(wf_restore)
            assert wf_restore is not None
            wf_key = re.search(r"^\s+key:\s*(rust-target-.+?)\s*$", wf_restore.group(1), flags=re.MULTILINE)
            test_case.assertIsNotNone(wf_key)
            assert wf_key is not None
            test_case.assertIn(linux_seg, wf_key.group(1))
            wf_rks = re.findall(r"^\s{12}(rust-target-.+?)\s*$", wf_restore.group(1), flags=re.MULTILINE)
            half = len(wf_rks) // 2
            for group in (wf_rks[:half], wf_rks[half:]):
                for idx, rk in enumerate(group):
                    if idx < pruner_scoped_count:
                        test_case.assertIn(linux_seg, rk)
                    else:
                        test_case.assertNotIn("rustflags_hash", rk)
