import os
import re
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXPECTED_ACTIONS_CACHE_SHA = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
EXPECTED_ACTIONS_CACHE_VERSION = "v6.1.0"
SAVE_TARGET_CACHE_ACTION = "./actions/save-target-cache"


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


def assert_secondary_jobs_restore_cargo_nextest_cache(
    test_case: unittest.TestCase,
) -> None:
    check_path = ROOT / ".github" / "workflows" / "check.yml"
    workflow_text = check_path.read_text(encoding="utf-8")
    expected_restore_step = (
        "      - name: Restore cargo-nextest cache\n"
        "        if: runner.environment == 'github-hosted'\n"
        f"        uses: actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}\n"
        "        with:\n"
        "          path: ~/.cargo/bin/cargo-nextest*\n"
        "          key: cargo-nextest-${{ runner.os }}-${{ runner.arch }}-0.9.152\n"
        "      - name: Check preinstalled cargo-nextest\n"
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
            test_case.assertIn(expected_restore_step, body)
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

    expected_block = (
        "      - name: Restore cargo-nextest cache\n"
        "        id: nextest_cache\n"
        "        if: runner.environment == 'github-hosted'\n"
        f"        uses: actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}\n"
        "        with:\n"
        "          path: |\n"
        "            ~/.cargo/bin/cargo-nextest*\n"
        "            ~/.install-action/bin/cargo-nextest*\n"
        "          key: cargo-nextest-${{ runner.os }}-${{ runner.arch }}-0.9.152\n"
        "      - name: Check preinstalled cargo-nextest\n"
        "        id: preinstalled\n"
        "        run: |\n"
        '          for candidate_dir in "$HOME/.cargo/bin" "$HOME/.install-action/bin"; do\n'
        '            if [[ -x "$candidate_dir/cargo-nextest" ]]; then\n'
        '              export PATH="$candidate_dir:$PATH"\n'
        '              echo "$candidate_dir" >> "$GITHUB_PATH"\n'
        "              break\n"
        "            fi\n"
        "          done\n"
        '          if [[ "$(cargo nextest --version 2>/dev/null)" == "cargo-nextest 0.9.152"* ]]; then\n'
        '            echo "nextest=true" >> "$GITHUB_OUTPUT"\n'
        "          fi\n"
        "      - name: Install cargo-nextest\n"
        "        if: steps.preinstalled.outputs.nextest != 'true'\n"
        "        uses: taiki-e/install-action@8ec25d6ca4de8cb6c8261af8377a9b9bab4fa112 # v2\n"
        "        with:\n"
        "          tool: nextest@0.9.152\n"
        "      - name: Save cargo-nextest cache\n"
        "        if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.nextest_cache.outputs.cache-hit != 'true'\n"
        f"        uses: actions/cache/save@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}\n"
        "        continue-on-error: true\n"
        "        with:\n"
        "          path: |\n"
        "            ~/.cargo/bin/cargo-nextest*\n"
        "            ~/.install-action/bin/cargo-nextest*\n"
        "          key: ${{ steps.nextest_cache.outputs.cache-primary-key }}\n"
    )
    test_case.assertIn(expected_block, body)
    test_case.assertNotIn("- name: Cache cargo-nextest", body)


def assert_save_target_cache_contract(
    test_case: unittest.TestCase,
    extract_steps_fn,
    iter_files_fn,
) -> None:
    """Verify actions/save-target-cache/action.yml and all 15 target-cache consumers."""
    action_path = ROOT / "actions" / "save-target-cache" / "action.yml"
    test_case.assertTrue(action_path.is_file(), "missing actions/save-target-cache/action.yml")
    action_text = action_path.read_text(encoding="utf-8")

    test_case.assertIn("using: composite", action_text)
    for input_name in (
        "target",
        "repo",
        "marker",
        "active-units",
        "max-age-days",
        "dry-run",
        "cache-primary-key",
        "cache-matched-key",
        "cache-key-prefix",
        "save-enabled",
        "continue-on-error",
    ):
        test_case.assertRegex(
            action_text,
            rf"(?m)^  {re.escape(input_name)}:\s*$",
            f"actions/save-target-cache/action.yml missing input {input_name!r}",
        )
    test_case.assertRegex(
        action_text,
        r"(?m)^  max-age-days:\n(?:    [^\n]*\n)*?    default:\s*[\"']1[\"']",
    )
    test_case.assertIn("scripts/prune-target-cache.py", action_text)
    test_case.assertIn('("deps", "build", ".fingerprint")', action_text)
    test_case.assertIn("No target artifacts were rebuilt since build_start; skipping Save target cache.", action_text)
    test_case.assertNotIn("shell: pwsh", action_text)

    action_steps = extract_steps_fn(action_text)
    test_case.assertEqual(len(action_steps), 2, "expected prune/guard step and cache save step in save-target-cache")
    save_step = action_steps[1]
    test_case.assertEqual(
        save_step.uses_raw,
        f"actions/cache/save@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
    )
    test_case.assertEqual(save_step.with_inputs.get("path"), "${{ inputs.target }}")
    test_case.assertEqual(save_step.with_inputs.get("key"), "${{ inputs.cache-primary-key }}")
    test_case.assertIn("inputs.save-enabled == 'true'", action_text)
    test_case.assertIn("inputs.dry-run != 'true'", action_text)
    test_case.assertIn("steps.prune_target_cache.outputs.should_save == 'true'", action_text)
    test_case.assertIn("continue-on-error: ${{ inputs.continue-on-error == 'true' }}", action_text)

    shared_action_counts: dict[str, int] = {}
    texts_by_rel: dict[str, str] = {}
    for yaml_path in iter_files_fn():
        rel = yaml_path.relative_to(ROOT).as_posix()
        text = yaml_path.read_text(encoding="utf-8")
        texts_by_rel[rel] = text
        count = len(re.findall(r"uses:\s*\./actions/save-target-cache\b", text))
        if count:
            shared_action_counts[rel] = count

    test_case.assertEqual(
        shared_action_counts,
        {
            ".github/workflows/check.yml": 13,
            ".github/workflows/bencher.yml": 1,
            ".github/workflows/codeql.yml": 1,
        },
    )

    for rel in (".github/workflows/check.yml", ".github/workflows/bencher.yml", ".github/workflows/codeql.yml"):
        test_case.assertNotIn("should_save", texts_by_rel[rel], f"{rel} still contains inline should_save logic")
        test_case.assertNotIn("$shouldSave", texts_by_rel[rel], f"{rel} still contains inline PowerShell shouldSave logic")

    check_text = texts_by_rel[".github/workflows/check.yml"]
    check_cargo_jobs = (
        "linux_build",
        "linux_static",
        "linux_secondary",
        "linux_sentry_sidecar",
        "windows_build",
        "windows_static",
        "windows_e5",
        "windows_secondary_fault_build",
        "windows_secondary_no_default",
        "windows_sentry_sidecar",
        "macos_build",
        "macos_clippy",
        "macos_secondary",
    )
    for job_name in check_cargo_jobs:
        with test_case.subTest(check_target_cache_job=job_name):
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                check_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            body = match.group(1)
            steps = extract_steps_fn(body)
            save_steps = [s for s in steps if s.uses_raw == SAVE_TARGET_CACHE_ACTION]
            test_case.assertEqual(len(save_steps), 1, f"{job_name} must invoke {SAVE_TARGET_CACHE_ACTION} once")
            inputs = save_steps[0].with_inputs
            for req in ("target", "marker", "active-units", "cache-primary-key", "cache-matched-key", "cache-key-prefix", "save-enabled"):
                test_case.assertTrue(inputs.get(req), f"{job_name} missing {req!r} input on {SAVE_TARGET_CACHE_ACTION}")
            test_case.assertIn("--prepare --skip-atime-rewind", body, f"{job_name} must prepare with --skip-atime-rewind")
            if job_name in ("linux_sentry_sidecar", "windows_sentry_sidecar"):
                test_case.assertEqual(inputs.get("max-age-days"), "1")
                test_case.assertEqual(inputs.get("continue-on-error"), "true")

    bencher_text = texts_by_rel[".github/workflows/bencher.yml"]
    test_case.assertEqual(
        bencher_text.count("'actions/save-target-cache/**'"),
        2,
        ".github/workflows/bencher.yml must list 'actions/save-target-cache/**' in both push.paths and pull_request.paths",
    )
    bencher_save = [s for s in extract_steps_fn(bencher_text) if s.uses_raw == SAVE_TARGET_CACHE_ACTION]
    test_case.assertEqual(len(bencher_save), 1)
    test_case.assertTrue(bencher_save[0].with_inputs.get("active-units"))
    test_case.assertIn("--prepare --skip-atime-rewind", bencher_text)

    codeql_text = texts_by_rel[".github/workflows/codeql.yml"]
    codeql_save = [s for s in extract_steps_fn(codeql_text) if s.uses_raw == SAVE_TARGET_CACHE_ACTION]
    test_case.assertEqual(len(codeql_save), 1)
    test_case.assertNotIn("active-units", codeql_save[0].with_inputs)
    test_case.assertEqual(codeql_save[0].with_inputs.get("max-age-days"), "1")
    test_case.assertEqual(codeql_save[0].with_inputs.get("continue-on-error"), "true")
    test_case.assertNotIn("--skip-atime-rewind", codeql_text)


def assert_save_target_cache_runtime_should_save(
    test_case: unittest.TestCase,
    extract_steps_fn,
) -> None:
    """Execute the Python evaluator from actions/save-target-cache/action.yml on real temp dirs."""
    action_path = ROOT / "actions" / "save-target-cache" / "action.yml"
    action_text = action_path.read_text(encoding="utf-8")
    py_match = re.search(r"\"\$py\" - <<'PY'\n(.*?)\n        PY\b", action_text, flags=re.DOTALL)
    test_case.assertIsNotNone(py_match, "could not locate embedded Python script in save-target-cache action")
    assert py_match is not None
    raw_lines = py_match.group(1).splitlines()
    non_empty = [line for line in raw_lines if line.strip()]
    min_indent = min(len(line) - len(line.lstrip(" ")) for line in non_empty)
    script_src = "\n".join(line[min_indent:] if len(line) >= min_indent else "" for line in raw_lines) + "\n"

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        target_dir = tmp_path / "target"
        deps_dir = target_dir / "debug" / "deps"
        deps_dir.mkdir(parents=True)
        artifact = deps_dir / "libdemo-0123456789abcdef.rlib"
        artifact.write_bytes(b"artifact")
        old_ts = time.time() - 120.0
        os.utime(artifact, (old_ts, old_ts))

        marker_path = tmp_path / "marker.json"
        marker_path.write_text(f'{{"build_start": {time.time() - 10.0}, "atime_supported": false}}\n', encoding="utf-8")
        active_units = tmp_path / "active-units.jsonl"
        active_units.write_text(
            f'{{"reason":"compiler-artifact","filenames":["{artifact.as_posix()}"]}}\n',
            encoding="utf-8",
        )

        def run_eval(*, matched_key: str, key_prefix: str, marker: str) -> tuple[str, str]:
            out_file = tmp_path / "github_output.txt"
            out_file.write_text("", encoding="utf-8")
            env = dict(os.environ)
            env.update(
                {
                    "INPUT_TARGET": str(target_dir),
                    "INPUT_REPO": "",
                    "INPUT_MARKER": marker,
                    "INPUT_ACTIVE_UNITS": str(active_units),
                    "INPUT_MAX_AGE_DAYS": "1",
                    "INPUT_DRY_RUN": "true",
                    "INPUT_CACHE_MATCHED_KEY": matched_key,
                    "INPUT_CACHE_KEY_PREFIX": key_prefix,
                    "GITHUB_OUTPUT": str(out_file),
                }
            )
            proc = subprocess.run(
                ["python3", "-c", script_src],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            return out_file.read_text(encoding="utf-8").strip(), proc.stdout

        # 1. No-op build with matching prefix and older artifacts -> should_save=false.
        out, stdout = run_eval(
            matched_key="rust-target-build-Linux-X64-abc-2026-12-26",
            key_prefix="rust-target-build-Linux-X64-abc-",
            marker=str(marker_path),
        )
        test_case.assertEqual(out, "should_save=false")
        test_case.assertIn("skipping Save target cache", stdout)

        # 2. Prefix mismatch -> should_save=true.
        out, _ = run_eval(
            matched_key="rust-target-build-Linux-X64-old-",
            key_prefix="rust-target-build-Linux-X64-abc-",
            marker=str(marker_path),
        )
        test_case.assertEqual(out, "should_save=true")

        # 3. Missing marker -> should_save=true.
        out, _ = run_eval(
            matched_key="rust-target-build-Linux-X64-abc-2026-12-26",
            key_prefix="rust-target-build-Linux-X64-abc-",
            marker=str(tmp_path / "missing-marker.json"),
        )
        test_case.assertEqual(out, "should_save=true")

        # 4. Rebuilt artifact newer than build_start -> should_save=true.
        now_ts = time.time()
        os.utime(artifact, (now_ts, now_ts))
        out, _ = run_eval(
            matched_key="rust-target-build-Linux-X64-abc-2026-12-26",
            key_prefix="rust-target-build-Linux-X64-abc-",
            marker=str(marker_path),
        )
        test_case.assertEqual(out, "should_save=true")
