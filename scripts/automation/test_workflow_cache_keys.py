import re
import unittest
from dataclasses import dataclass
from pathlib import Path

try:
    from scripts.automation.harness_helpers import (
        extract_indented_block,
        extract_workflow_job_body,
        strip_yaml_scalar,
    )
    from scripts.automation.workflow_cache_keys_support import (
        EXPECTED_ACTIONS_CACHE_SHA,
        EXPECTED_ACTIONS_CACHE_VERSION,
        assert_action_deps_cache_contract,
        assert_download_artifact_merge_multiple_requires_pattern,
        assert_macos_job_caches_cargo_nextest_dual_paths_main_only,
        assert_mtime_restore_contract,
        assert_release_and_nightly_restore_shared_rust_caches_readonly,
        assert_secondary_jobs_restore_cargo_nextest_cache,
        assert_sign_action_hashes_pqvcs_sign_closure_and_checks_local_stamp,
        assert_target_cache_encodes_aws_lc_prefix_state,
        assert_target_cache_strip_state_contract,
        assert_verify_proof_source_hash_closure_and_pruning,
        assert_visual_tools_cache_and_ci_tools_contract,
    )
    from scripts.automation.workflow_cache_pruner_test_support import (
        assert_all_workflows_guard_live_cache_pruner_jobs,
        assert_cache_pruner_validator_rejects_unguarded_live_jobs,
    )
    from scripts.automation.workflow_linker_hash_support import assert_target_cache_encodes_linker_rustflags_hash
except ModuleNotFoundError:
    from harness_helpers import extract_indented_block, extract_workflow_job_body, strip_yaml_scalar
    from workflow_cache_keys_support import (
        EXPECTED_ACTIONS_CACHE_SHA,
        EXPECTED_ACTIONS_CACHE_VERSION,
        assert_action_deps_cache_contract,
        assert_download_artifact_merge_multiple_requires_pattern,
        assert_macos_job_caches_cargo_nextest_dual_paths_main_only,
        assert_mtime_restore_contract,
        assert_release_and_nightly_restore_shared_rust_caches_readonly,
        assert_secondary_jobs_restore_cargo_nextest_cache,
        assert_sign_action_hashes_pqvcs_sign_closure_and_checks_local_stamp,
        assert_target_cache_encodes_aws_lc_prefix_state,
        assert_target_cache_strip_state_contract,
        assert_verify_proof_source_hash_closure_and_pruning,
        assert_visual_tools_cache_and_ci_tools_contract,
    )
    from workflow_cache_pruner_test_support import (
        assert_all_workflows_guard_live_cache_pruner_jobs,
        assert_cache_pruner_validator_rejects_unguarded_live_jobs,
    )
    from workflow_linker_hash_support import assert_target_cache_encodes_linker_rustflags_hash

ROOT = Path(__file__).resolve().parents[2]
SCAN_DIRS = (
    ROOT / ".github" / "workflows",
    ROOT / ".github" / "actions",
    ROOT / "actions",
)

CANONICAL_PACKED_REGISTRY_KEY = "${{ inputs.key-prefix }}-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles(inputs.lockfile) }}-v2"
CANONICAL_PACKED_REGISTRY_RESTORE_KEYS = (
    "${{ inputs.key-prefix }}-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles(inputs.lockfile) }}\n"
    "${{ inputs.key-prefix }}-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-\n"
    "${{ inputs.key-prefix }}-${{ runner.os }}-${{ runner.arch }}-"
)
WINDOWS_PACKED_REGISTRY_KEY = (
    "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-"
    "${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}-v2"
)
WINDOWS_PACKED_REGISTRY_RESTORE_KEYS = (
    "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock') }}\n"
    "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-\n"
    "cargo-registry-packed-${{ runner.os }}-${{ runner.arch }}-"
)
CARGO_REGISTRY_CACHE_ACTION = "./actions/cargo-registry-cache"
CARGO_REGISTRY_CACHE_ACTION_FILE = "actions/cargo-registry-cache/action.yml"

SECONDARY_READONLY_RUST_CACHE_FILES = (
    ".github/workflows/bencher.yml",
    ".github/workflows/nightly.yml",
    ".github/workflows/release.yml",
    ".github/workflows/repro.yml",
    ".github/workflows/codeql.yml",
    "actions/compare-repro-records/action.yml",
)


@dataclass(frozen=True)
class StepInfo:
    line_no: int
    name: str | None
    uses_raw: str | None
    with_inputs: dict[str, str]
    run: str | None
    if_expr: str | None = None


def iter_workflow_and_action_files(dirs: tuple[Path, ...] = SCAN_DIRS) -> list[Path]:
    files: list[Path] = []
    for base in dirs:
        if not base.is_dir():
            continue
        for pattern in ("*.yml", "*.yaml"):
            files.extend(p for p in base.rglob(pattern) if p.is_file())
    return sorted(set(files))


def extract_steps(text: str) -> list[StepInfo]:
    """Extract step blocks under every `steps:` sequence in a workflow or action YAML."""
    lines = text.splitlines()
    steps: list[StepInfo] = []

    idx = 0
    while idx < len(lines):
        line = lines[idx]
        steps_match = re.match(r"^(?P<indent> *)steps:\s*(?:#.*)?$", line)
        if not steps_match:
            idx += 1
            continue

        steps_indent = len(steps_match.group("indent"))
        block_lines = extract_indented_block(lines, idx, steps_indent)
        block_start_line = idx + 2  # 1-indexed line number of block_lines[0]

        # Determine indentation of `- ` list items directly under this `steps:` key.
        item_indent: int | None = None
        for b_line in block_lines:
            stripped = b_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            item_indent = len(b_line) - len(b_line.lstrip(" "))
            break

        if item_indent is None:
            idx += 1
            continue

        item_prefix = " " * item_indent + "- "
        b_idx = 0
        while b_idx < len(block_lines):
            b_line = block_lines[b_idx]
            if not b_line.startswith(item_prefix):
                b_idx += 1
                continue

            step_start_line = block_start_line + b_idx
            step_lines = [b_line]
            b_idx += 1
            while b_idx < len(block_lines):
                nxt = block_lines[b_idx]
                stripped = nxt.strip()
                if stripped and not stripped.startswith("#"):
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt_indent <= item_indent:
                        break
                step_lines.append(nxt)
                b_idx += 1

            steps.append(_parse_step(step_lines, step_start_line, item_indent))

        idx += 1 + len(block_lines)

    return steps


def _parse_step(step_lines: list[str], start_line: int, item_indent: int) -> StepInfo:
    field_indent = item_indent + 2
    normalized: list[str] = []
    for i, raw in enumerate(step_lines):
        if i == 0:
            # Replace leading `- ` with two spaces so all top-level step keys align.
            normalized.append(" " * field_indent + raw[field_indent:])
        else:
            normalized.append(raw)

    name: str | None = None
    uses_raw: str | None = None
    with_inputs: dict[str, str] = {}
    run_val: str | None = None
    if_expr: str | None = None

    i = 0
    while i < len(normalized):
        line = normalized[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent != field_indent:
            i += 1
            continue

        key_match = re.match(r"^ *(?P<key>[A-Za-z0-9_-]+):(?P<rest>.*)$", line)
        if not key_match:
            i += 1
            continue

        key = key_match.group("key")
        rest = key_match.group("rest").strip()
        if key == "name":
            name = strip_yaml_scalar(rest)
        elif key == "if":
            if_expr = strip_yaml_scalar(rest)
        elif key == "uses":
            uses_raw = rest
        elif key == "run":
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                run_block = extract_indented_block(normalized, i, field_indent)
                run_val = "\n".join(line.strip() for line in run_block if line.strip())
                i += 1 + len(run_block)
                continue
            run_val = strip_yaml_scalar(rest)
        elif key == "with":
            with_block = extract_indented_block(normalized, i, field_indent)
            w_idx = 0
            while w_idx < len(with_block):
                w_line = with_block[w_idx]
                w_stripped = w_line.strip()
                if not w_stripped or w_stripped.startswith("#"):
                    w_idx += 1
                    continue
                w_indent = len(w_line) - len(w_line.lstrip(" "))
                w_match = re.match(r"^ *(?P<wkey>[A-Za-z0-9_-]+):(?P<wrest>.*)$", w_line)
                if w_match:
                    wkey = w_match.group("wkey")
                    wrest = w_match.group("wrest").strip()
                    if wrest in ("|", "|-", "|+", ">", ">-", ">+"):
                        sub_block = extract_indented_block(with_block, w_idx, w_indent)
                        with_inputs[wkey] = "\n".join(
                            s.strip() for s in sub_block if s.strip()
                        )
                        w_idx += 1 + len(sub_block)
                        continue
                    with_inputs[wkey] = strip_yaml_scalar(wrest)
                w_idx += 1
            i += 1 + len(with_block)
            continue

        i += 1

    return StepInfo(
        line_no=start_line,
        name=name,
        uses_raw=uses_raw,
        with_inputs=with_inputs,
        run=run_val,
        if_expr=if_expr,
    )


def validate_cache_steps(rel_path: str, text: str) -> list[str]:
    """Return a list of cache key / pin contract violations for a YAML file."""
    violations: list[str] = []
    for step in extract_steps(text):
        if not step.uses_raw:
            continue
        uses_ref = strip_yaml_scalar(step.uses_raw)
        label = f"{rel_path}:{step.line_no}" + (f" ({step.name})" if step.name else "")

        if uses_ref.startswith("Swatinem/rust-cache"):
            violations.append(
                f"{label}: direct Swatinem/rust-cache usage is disallowed; "
                f"use {CARGO_REGISTRY_CACHE_ACTION} instead"
            )

        if uses_ref == CARGO_REGISTRY_CACHE_ACTION:
            if rel_path in SECONDARY_READONLY_RUST_CACHE_FILES:
                save_input = step.with_inputs.get("save")
                if save_input is not None and save_input != "false":
                    violations.append(
                        f"{label}: secondary workflow {CARGO_REGISTRY_CACHE_ACTION} must stay "
                        f"read-only (omit save or set save: false), got {save_input!r}"
                    )

        if re.match(r"^actions/cache(?:/(?:restore|save))?@", uses_ref):
            pin_sha = uses_ref.split("@", 1)[1]
            if pin_sha != EXPECTED_ACTIONS_CACHE_SHA:
                violations.append(
                    f"{label}: actions/cache must pin {EXPECTED_ACTIONS_CACHE_SHA} "
                    f"({EXPECTED_ACTIONS_CACHE_VERSION}), got {step.uses_raw!r}"
                )
            elif f"# {EXPECTED_ACTIONS_CACHE_VERSION}" not in step.uses_raw:
                violations.append(
                    f"{label}: actions/cache pin must include '# {EXPECTED_ACTIONS_CACHE_VERSION}' "
                    f"comment, got {step.uses_raw!r}"
                )

    return violations


def assert_cargo_registry_cache_contract(test_case: unittest.TestCase) -> None:
    """Verify actions/cargo-registry-cache/action.yml and all consumer call sites."""
    action_path = ROOT / "actions" / "cargo-registry-cache" / "action.yml"
    action_text = action_path.read_text(encoding="utf-8")

    test_case.assertIn("using: composite", action_text)
    test_case.assertRegex(
        action_text,
        r"(?m)^inputs:\n\s+save:\n(?:[^\n]*\n)*?\s+required:\s*false\n\s+default:\s*[\"']false[\"']",
    )
    test_case.assertRegex(
        action_text,
        r"(?m)^\s+lockfile:\n(?:[^\n]*\n)*?\s+required:\s*false\n\s+default:\s*[\"']Cargo\.lock[\"']",
    )
    test_case.assertRegex(
        action_text,
        r"(?m)^\s+key-prefix:\n(?:[^\n]*\n)*?\s+required:\s*false\n\s+default:\s*[\"']cargo-registry-packed[\"']",
    )
    test_case.assertNotIn("Swatinem/rust-cache", action_text)
    test_case.assertIn("if: runner.environment == 'github-hosted' && inputs.save == 'true'", action_text)
    test_case.assertIn("if: runner.environment == 'github-hosted' && inputs.save != 'true'", action_text)

    action_steps = extract_steps(action_text)
    test_case.assertEqual(len(action_steps), 2, "expected save and restore-only steps in cargo-registry-cache")
    expected_uses = [
        f"actions/cache@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
        f"actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}",
    ]
    for step, want_uses in zip(action_steps, expected_uses, strict=True):
        test_case.assertEqual(step.uses_raw, want_uses)
        cache_path = step.with_inputs.get("path", "")
        test_case.assertIn("~/.cargo/registry/cache", cache_path)
        test_case.assertIn("~/.cargo/registry/index", cache_path)
        test_case.assertIn("~/.cargo/git/db", cache_path)
        test_case.assertNotIn("~/.cargo/registry/src", cache_path)
        test_case.assertNotIn("~/.cargo/bin", cache_path)
        test_case.assertEqual(step.with_inputs.get("key"), CANONICAL_PACKED_REGISTRY_KEY)
        test_case.assertEqual(step.with_inputs.get("restore-keys"), CANONICAL_PACKED_REGISTRY_RESTORE_KEYS)
    test_case.assertEqual(CANONICAL_PACKED_REGISTRY_KEY.replace("${{ inputs.key-prefix }}", "cargo-registry-packed").replace("inputs.lockfile", "'Cargo.lock'"), WINDOWS_PACKED_REGISTRY_KEY)
    test_case.assertEqual(CANONICAL_PACKED_REGISTRY_RESTORE_KEYS.replace("${{ inputs.key-prefix }}", "cargo-registry-packed").replace("inputs.lockfile", "'Cargo.lock'"), WINDOWS_PACKED_REGISTRY_RESTORE_KEYS)

    shared_action_counts: dict[str, int] = {}
    texts_by_rel: dict[str, str] = {}
    for yaml_path in iter_workflow_and_action_files():
        rel = yaml_path.relative_to(ROOT).as_posix()
        text = yaml_path.read_text(encoding="utf-8")
        texts_by_rel[rel] = text
        test_case.assertNotIn(
            "Swatinem/rust-cache",
            text,
            f"{rel} bypasses {CARGO_REGISTRY_CACHE_ACTION} by calling Swatinem/rust-cache directly",
        )
        count = len(re.findall(r"uses:\s*\./actions/cargo-registry-cache\b", text))
        if count:
            shared_action_counts[rel] = count

    test_case.assertEqual(
        shared_action_counts,
        {
            ".github/workflows/check.yml": 23, ".github/workflows/linux-neovim-plugin.yml": 1,
            ".github/workflows/codeql.yml": 1,
            ".github/workflows/preview-release.yml": 4,
            ".github/workflows/release.yml": 2,
            ".github/workflows/nightly.yml": 2,
            ".github/workflows/bencher.yml": 1,
            ".github/workflows/spannercg-scip-index.yml": 1,
            "actions/compare-repro-records/action.yml": 1,
        },
    )

    check_text = texts_by_rel[".github/workflows/check.yml"]
    save_producers = {"linux_static", "macos_build"}
    readonly_consumers = {
        "linux_appliance_container",
        "linux_conformance_static",
        "linux_build",
        "linux_e5",
        "linux_cli_smoke",
        "linux_secondary",
        "linux_sign_action", "linux_verify_proof_action", "linux_verify_provenance_action",
        "linux_ord_tui", "linux_ord_mcp", "linux_vscode_extension",
        "windows_ord_tui", "windows_vscode_extension",
        "macos_clippy", "macos_pr_core_build", "macos_secondary",
        "macos_ord_tui", "macos_vscode_extension",
    }
    for job_name in sorted(save_producers | readonly_consumers):
        with test_case.subTest(check_job=job_name):
            job_match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                check_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            test_case.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
            assert job_match is not None
            step_match = re.search(
                r"      - name: Cache Cargo registry and tools\n(.*?)(?=      - |\Z)",
                job_match.group(1),
                flags=re.DOTALL,
            )
            test_case.assertIsNotNone(step_match, f"missing cargo-registry-cache step in {job_name}")
            assert step_match is not None
            step_body = step_match.group(1)
            test_case.assertIn(f"uses: {CARGO_REGISTRY_CACHE_ACTION}", step_body)
            if job_name in save_producers:
                test_case.assertIn(
                    "save: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}",
                    step_body,
                )
            else:
                test_case.assertNotIn("save:", step_body)

    compare_action = texts_by_rel["actions/compare-repro-records/action.yml"]
    test_case.assertIn(
        "    - name: Restore Cargo registry cache\n"
        "      if: steps.firewall_cache.outputs.cache-hit != 'true'\n"
        f"      uses: {CARGO_REGISTRY_CACHE_ACTION}",
        compare_action,
    )

    bencher_text = texts_by_rel[".github/workflows/bencher.yml"]
    test_case.assertEqual(
        bencher_text.count("'actions/cargo-registry-cache/**'"),
        2,
        ".github/workflows/bencher.yml must list 'actions/cargo-registry-cache/**' in both push.paths and pull_request.paths",
    )

    repro_text = texts_by_rel[".github/workflows/repro.yml"]
    test_case.assertEqual(
        repro_text.count("'actions/cargo-registry-cache/**'"),
        0,
        ".github/workflows/repro.yml must not list 'actions/cargo-registry-cache/**' after migrating to packed Windows registry cache",
    )


class WorkflowCacheKeysTest(unittest.TestCase):
    def test_cargo_registry_cache_action_and_consumer_contract(self) -> None:
        assert_cargo_registry_cache_contract(self)

    def test_all_workflows_and_actions_use_canonical_rust_cache_and_actions_cache_v6_1_0(
        self,
    ) -> None:
        yaml_files = iter_workflow_and_action_files()
        self.assertTrue(yaml_files, "expected workflow/action YAML files to scan")

        rust_cache_steps = 0
        cargo_registry_cache_steps = 0
        actions_cache_steps = 0
        all_violations: list[str] = []

        for path in yaml_files:
            rel_path = path.relative_to(ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            for step in extract_steps(text):
                if not step.uses_raw:
                    continue
                uses_ref = strip_yaml_scalar(step.uses_raw)
                if uses_ref.startswith("Swatinem/rust-cache"):
                    rust_cache_steps += 1
                if uses_ref == CARGO_REGISTRY_CACHE_ACTION:
                    cargo_registry_cache_steps += 1
                if re.match(r"^actions/cache(?:/(?:restore|save))?@", uses_ref):
                    actions_cache_steps += 1
            all_violations.extend(validate_cache_steps(rel_path, text))

        self.assertEqual(rust_cache_steps, 0, "expected no Swatinem/rust-cache steps across repo")
        self.assertGreaterEqual(
            cargo_registry_cache_steps,
            9,
            "expected ./actions/cargo-registry-cache steps across repo",
        )
        self.assertGreaterEqual(actions_cache_steps, 30, "expected actions/cache steps across repo")
        self.assertEqual(all_violations, [], "\n".join(all_violations))

    def test_windows_check_jobs_use_packed_cargo_registry_actions_cache(self) -> None:
        check_path = ROOT / ".github" / "workflows" / "check.yml"
        text = check_path.read_text(encoding="utf-8")

        for job_name in (
            "windows_build", "windows_static", "windows_e5", "windows_pr_core_build",
            "windows_secondary_fault_build", "windows_secondary_no_default_build",
        ):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)
                self.assertNotIn("Swatinem/rust-cache", job_body)
                self.assertNotIn(CARGO_REGISTRY_CACHE_ACTION, job_body)
                steps = extract_steps(job_body)
                restore_steps = [s for s in steps if s.name == "Restore packed Cargo registry cache"]
                self.assertEqual(len(restore_steps), 1, f"{job_name} missing packed registry restore step")
                restore_step = restore_steps[0]
                self.assertTrue(
                    restore_step.uses_raw and restore_step.uses_raw.startswith("actions/cache/restore@"),
                    f"{job_name} must use actions/cache/restore",
                )
                cache_path = restore_step.with_inputs.get("path", "")
                for expected_dir in ("~/.cargo/registry/cache", "~/.cargo/registry/index", "~/.cargo/git/db"):
                    self.assertIn(expected_dir, cache_path)
                self.assertNotIn("~/.cargo/registry/src", cache_path)
                self.assertEqual(restore_step.with_inputs.get("key"), WINDOWS_PACKED_REGISTRY_KEY)
                self.assertEqual(restore_step.with_inputs.get("restore-keys"), WINDOWS_PACKED_REGISTRY_RESTORE_KEYS)

                save_steps = [s for s in steps if s.name == "Save packed Cargo registry cache"]
                if job_name == "windows_static":
                    self.assertEqual(len(save_steps), 1, "windows_static must save packed registry cache on main")
                    save_path = save_steps[0].with_inputs.get("path", "")
                    for expected_dir in ("~/.cargo/registry/cache", "~/.cargo/registry/index", "~/.cargo/git/db"):
                        self.assertIn(expected_dir, save_path)
                    self.assertNotIn("~/.cargo/registry/src", save_path)
                    expected_main_miss_if = (
                        "runner.environment == 'github-hosted' && github.event_name == 'push' && "
                        "github.ref == 'refs/heads/main' && steps.cargo_registry_cache.outputs.cache-hit != 'true'"
                    )
                    fetch_steps = [s for s in steps if s.name == "Fetch locked Cargo registry dependencies"]
                    self.assertEqual(len(fetch_steps), 1, "windows_static must fetch locked Cargo registry deps on main miss")
                    self.assertLess(fetch_steps[0].line_no, save_steps[0].line_no)
                    self.assertEqual(fetch_steps[0].if_expr, expected_main_miss_if)
                    self.assertEqual(save_steps[0].if_expr, expected_main_miss_if)
                    self.assertIn("cargo fetch --locked", fetch_steps[0].run or "")
                    self.assertIn("cargo metadata --format-version 1 --locked --all-features --offline", fetch_steps[0].run or "")
                else:
                    self.assertEqual(save_steps, [], f"{job_name} must not save packed registry cache")

    def test_repro_workflow_uses_readonly_windows_packed_cargo_registry_cache(self) -> None:
        text = (ROOT / ".github" / "workflows" / "repro.yml").read_text(encoding="utf-8")
        for forbidden in ("Swatinem/rust-cache", CARGO_REGISTRY_CACHE_ACTION, "'actions/cargo-registry-cache/**'"):
            self.assertNotIn(forbidden, text)
        self.assertEqual((text.count("'scripts/repro-record.ps1'"), text.count("'.github/workflows/repro.yml'")), (2, 2))
        guard = (
            "github.event_name == 'push' && github.ref == 'refs/heads/main' && matrix.env == 'a' && "
            "((runner.os == 'Linux' && runner.arch == 'ARM64') || (runner.os == 'Windows' && runner.arch == 'ARM64'))"
        )
        steps = extract_steps(text)
        tc_steps = [s for s in steps if s.uses_raw and strip_yaml_scalar(s.uses_raw) == "./actions/setup-rust-toolchain"]
        self.assertEqual([s.with_inputs.get("save") for s in tc_steps], [f"${{{{ {guard} }}}}"])
        restore_steps = [s for s in steps if s.name == "Restore packed Cargo registry cache"]
        self.assertEqual(len(restore_steps), 1, "repro.yml missing packed registry restore step")
        restore_step = restore_steps[0]
        self.assertEqual(restore_step.uses_raw, f"actions/cache/restore@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}")
        self.assertEqual((restore_step.with_inputs.get("key"), restore_step.with_inputs.get("restore-keys")), (WINDOWS_PACKED_REGISTRY_KEY, WINDOWS_PACKED_REGISTRY_RESTORE_KEYS))
        save_steps = [s for s in steps if s.uses_raw and strip_yaml_scalar(s.uses_raw).startswith("actions/cache/save@")]
        self.assertEqual(len(save_steps), 1, "repro.yml must have exactly one guarded packed registry save step")
        save_step = save_steps[0]
        self.assertEqual((save_step.name, save_step.uses_raw), ("Save packed Cargo registry cache", f"actions/cache/save@{EXPECTED_ACTIONS_CACHE_SHA} # {EXPECTED_ACTIONS_CACHE_VERSION}"))
        self.assertEqual(save_step.if_expr, f"runner.environment == 'github-hosted' && {guard} && steps.cargo_registry_cache.outputs.cache-hit != 'true'")
        self.assertEqual(save_step.with_inputs.get("key"), "${{ steps.cargo_registry_cache.outputs.cache-primary-key }}")
        for step in (restore_step, save_step):
            path = step.with_inputs.get("path", "")
            self.assertTrue(all(d in path for d in ("~/.cargo/registry/cache", "~/.cargo/registry/index", "~/.cargo/git/db")))
            self.assertTrue(all(f not in path for f in ("~/.cargo/registry/src", "~/.cargo/bin", "target")))
        build_steps = [s for s in steps if s.name in ("Record build", "Record build (POSIX)")]
        self.assertEqual(len(build_steps), 2)
        self.assertTrue(all(b.line_no < save_step.line_no for b in build_steps))

    def test_secondary_and_windows_jobs_cache_nextest_precompute_list_and_gate_build_cache_save(
        self,
    ) -> None:
        check_path = ROOT / ".github" / "workflows" / "check.yml"
        workflow_text = check_path.read_text(encoding="utf-8")

        assert_secondary_jobs_restore_cargo_nextest_cache(self)
        assert_macos_job_caches_cargo_nextest_dual_paths_main_only(self)

        windows_static = extract_workflow_job_body(workflow_text, "windows_static")
        self.assertNotIn("cargo-nextest", windows_static)

        windows_build = extract_workflow_job_body(workflow_text, "windows_build")
        self.assertIn(
            '-TestListJson "$env:RUNNER_TEMP\\windows-nextest-list.json"',
            windows_build,
        )
        self.assertIn("format('{0}/windows-nextest-list.json', runner.temp)", windows_build)
        for guarded_job in ("linux_build", "windows_build", "macos_build", "windows_secondary_fault_build", "windows_secondary_no_default_build"):
            body = extract_workflow_job_body(workflow_text, guarded_job)
            self.assertIn("id: prune_target_cache", body)
            self.assertIn(
                "steps.prune_target_cache.outputs.should_save == 'true'",
                body,
            )

        windows_shard = extract_workflow_job_body(workflow_text, "windows_shard")
        self.assertIn(
            '-TestListJson "$env:RUNNER_TEMP\\windows-nextest-list.json"',
            windows_shard,
        )
        self.assertIn(
            '-JunitOutput "$env:RUNNER_TEMP\\windows-shard-${{ matrix.shard }}-junit.xml"',
            windows_shard,
        )
        self.assertIn(
            "name: windows-shard-junit-${{ matrix.shard }}",
            windows_shard,
        )
        self.assertIn(
            "if: always() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
            windows_shard,
        )

    def test_codeql_prunes_rust_target_cache_and_hashes_prune_script(self) -> None:
        codeql_path = ROOT / ".github" / "workflows" / "codeql.yml"
        text = codeql_path.read_text(encoding="utf-8")
        steps = extract_steps(text)

        bucket_idx = next((i for i, s in enumerate(steps) if s.name == "Compute UTC cache bucket"), None)
        restore_idx = next((i for i, s in enumerate(steps) if s.name == "Restore CodeQL Rust extraction target cache"), None)
        self.assertIsNotNone(bucket_idx, "codeql.yml missing Compute UTC cache bucket step")
        self.assertIsNotNone(restore_idx, "codeql.yml missing Restore CodeQL Rust extraction target cache step")
        assert bucket_idx is not None and restore_idx is not None
        self.assertLess(bucket_idx, restore_idx)
        self.assertIn('echo "date=$(date -u +%Y-%m-%d)" >> "$GITHUB_OUTPUT"', steps[bucket_idx].run or "")
        target_key = steps[restore_idx].with_inputs.get("key", "")
        self.assertIn("hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')", target_key)
        self.assertIn("-${{ steps.cache_bucket.outputs.date }}-r${{ github.run_id }}-${{ github.run_attempt }}", target_key)

        restore_mtimes_idx = next((i for i, s in enumerate(steps) if s.run and "scripts/prune-target-cache.py" in s.run and "--restore-mtimes" in s.run and "codeql-rust-target" in s.run and "--repo ." in s.run), None)
        prepare_idx = next((i for i, s in enumerate(steps) if s.run and "scripts/prune-target-cache.py" in s.run and "--prepare" in s.run and "codeql-rust-target" in s.run), None)
        analyze_idx = next((i for i, s in enumerate(steps) if s.uses_raw and strip_yaml_scalar(s.uses_raw).startswith("github/codeql-action/analyze@") and s.with_inputs.get("category") == "/language:rust"), None)
        check_duration_idx = next((
            i for i, s in enumerate(steps)
            if s.name == "Check CodeQL build duration" and s.run and "scripts/prune-target-cache.py" in s.run
            and "--check-duration" in s.run and "codeql-target-cache-marker.json" in s.run and "--min-duration-seconds 90" in s.run
        ), None)
        prune_idx = next((
            i for i, s in enumerate(steps)
            if s.run and "scripts/prune-target-cache.py" in s.run and "--restore-mtimes" not in s.run
            and "--prepare" not in s.run and "--check-duration" not in s.run and "codeql-rust-target" in s.run and "--repo ." in s.run
        ), None)
        save_idx = next((i for i, s in enumerate(steps) if s.name == "Save CodeQL Rust extraction target cache"), None)

        for idx, msg in (
            (restore_mtimes_idx, "codeql.yml missing --restore-mtimes step"), (prepare_idx, "codeql.yml missing --prepare step"),
            (analyze_idx, "codeql.yml missing Rust CodeQL analyze step"), (check_duration_idx, "codeql.yml missing Check CodeQL build duration step"),
            (prune_idx, "codeql.yml missing target cache prune step"), (save_idx, "codeql.yml missing Save CodeQL Rust extraction target cache step"),
        ):
            self.assertIsNotNone(idx, msg)
        assert restore_mtimes_idx is not None and prepare_idx is not None and analyze_idx is not None and check_duration_idx is not None and prune_idx is not None and save_idx is not None
        self.assertLess(restore_mtimes_idx, analyze_idx)
        self.assertLess(prepare_idx, analyze_idx)
        self.assertLess(analyze_idx, check_duration_idx)
        self.assertLess(check_duration_idx, prune_idx)
        self.assertLess(prune_idx, save_idx)
        self.assertIn("--refresh-threshold 15", steps[restore_mtimes_idx].run or "")
        self.assertEqual(steps[restore_mtimes_idx].if_expr, "steps.codeql_rust_target_cache.outputs.cache-matched-key != ''")
        self.assertEqual(steps[prepare_idx].if_expr, "github.event_name == 'push' && github.ref == 'refs/heads/main'")
        self.assertEqual(steps[check_duration_idx].if_expr, "github.event_name == 'push' && github.ref == 'refs/heads/main'")

        analyze_rust_body = extract_workflow_job_body(text, "analyze_rust")
        self.assertIn("- name: Compute UTC cache bucket\n        id: cache_bucket", analyze_rust_body)
        self.assertIn("- name: Restore source mtimes from target cache\n        id: restore_mtimes", analyze_rust_body)
        self.assertIn("- name: Check CodeQL build duration\n        id: check_build_duration", analyze_rust_body)
        self.assertNotIn("steps.codeql_rust_target_cache.outputs.cache-hit != 'true'", analyze_rust_body)
        expected_gate = (
            "(!startsWith(steps.codeql_rust_target_cache.outputs.cache-matched-key, "
            "format('codeql-rust-target-{0}-{1}-{2}-{3}-{4}-{5}-', runner.os, runner.arch, "
            "hashFiles('rust-toolchain.toml'), hashFiles('Cargo.lock', 'sidecars/sentry-telemetry/Cargo.lock'), "
            "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py'), "
            "steps.cache_bucket.outputs.date)) || steps.restore_mtimes.outputs.needs_refresh == 'true' "
            "|| steps.check_build_duration.outputs.duration_refresh == 'true')"
        )
        for step_name in ("Prune stale target artifacts", "Save CodeQL Rust extraction target cache"):
            step_match = re.search(rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)", analyze_rust_body, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(step_match, f"missing {step_name} step in analyze_rust")
            assert step_match is not None
            self.assertIn(expected_gate, step_match.group(1))
        self.assertIn("cache_saved: ${{ steps.save_target_cache.outcome == 'success' }}", analyze_rust_body)
        self.assertIn("- name: Save CodeQL Rust extraction target cache\n        id: save_target_cache", analyze_rust_body)
        prune_caches_body = extract_workflow_job_body(text, "prune_caches")
        self.assertIn(
            "if: always() && github.event_name == 'push' && github.ref == 'refs/heads/main' "
            "&& needs.analyze_rust.result != 'skipped' && needs.analyze_rust.outputs.cache_saved == 'true'",
            prune_caches_body,
        )

    def test_validator_catches_drifted_rust_cache_and_old_actions_cache_pins(self) -> None:
        drifted_yaml = (
            "jobs:\n"
            "  demo:\n"
            "    steps:\n"
            "      - name: Bad rust-cache\n"
            "        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n"
            "        with:\n"
            "          shared-key: cargo-registry-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}\n"
            "          workspaces: |\n"
            "            .\n"
            "            sidecars/sentry-telemetry\n"
            "          save-if: true\n"
            "      - name: Bad shared action save\n"
            "        uses: ./actions/cargo-registry-cache\n"
            "        with:\n"
            "          save: true\n"
            "      - name: Old actions/cache\n"
            "        uses: actions/cache/restore@caa296126883cff596d87d8935842f9db880ef25 # v5.1.0\n"
            "        with:\n"
            "          path: target\n"
            "          key: demo\n"
        )
        violations = validate_cache_steps(".github/workflows/bencher.yml", drifted_yaml)
        joined = "\n".join(violations)
        self.assertIn("direct Swatinem/rust-cache usage is disallowed", joined)
        self.assertIn("must stay read-only", joined)
        self.assertIn(EXPECTED_ACTIONS_CACHE_SHA, joined)

    def _assert_ord_cli_action_cache_contract(self, rel_path: str, prefix: str) -> None:
        by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
        helper_text = (ROOT / "actions" / "resolve-source-build-cache-keys.sh").read_text(encoding="utf-8")
        for token in (
            "local-bin-hit=", "deps-env-hash=$deps_env_hash",
            'build_stamp="${build_profile}:${toolchain_hash}:${cargo_lock_hash}:${source_hash}:${deps_env_hash}"',
            "-path 'crates/*/tests'", "-path 'crates/*/benches'", "-path 'crates/*/examples'", "-prune -o",
        ):
            self.assertIn(token, helper_text)
        target_dir = f"{prefix}-target"
        text = by_rel[rel_path].read_text(encoding="utf-8")
        assert_verify_proof_source_hash_closure_and_pruning(self, text, action_label=rel_path)
        for token in (
            '"$GITHUB_ACTION_PATH/../resolve-source-build-cache-keys.sh"',
            f'--target-dir "$RUNNER_TEMP/{target_dir}"', "--binary ord", "--resolve-toolchain",
            "steps.cache_keys.outputs.local-bin-hit != 'true'", "ord.cache-stamp",
            f"key: {prefix}-build-${{{{ runner.os }}}}-${{{{ runner.arch }}}}-${{{{ steps.cache_keys.outputs.build-profile }}}}-${{{{ steps.cache_keys.outputs.toolchain-hash }}}}-${{{{ steps.cache_keys.outputs.deps-env-hash }}}}-${{{{ steps.cache_keys.outputs.cargo-lock-hash }}}}-${{{{ steps.cache_keys.outputs.source-hash }}}}",
        ):
            self.assertIn(token, text)
        expected_bin_path = f"${{{{ runner.temp }}}}/{target_dir}/${{{{ steps.cache_keys.outputs.build-profile }}}}/${{{{ steps.cache_keys.outputs.bin-name }}}}"
        for forbidden in ("~/.cargo/registry/index", "~/.cargo/registry/cache", "~/.cargo/git/db"):
            self.assertNotIn(forbidden, text)
        restore_step = re.search(r"    - name: Restore pqvcs-cli build cache\n(.*?)(?=    - name:|\Z)", text, flags=re.DOTALL)
        self.assertIsNotNone(restore_step)
        assert restore_step is not None
        self.assertIn(f"path: {expected_bin_path}", restore_step.group(1))
        self.assertNotIn(f"{target_dir}/release-dist/ord", restore_step.group(1))
        self.assertNotIn("restore-keys:", restore_step.group(1))
        assert_action_deps_cache_contract(
            self, text, restore_name="Restore pqvcs-cli dependency cache", save_name="Save pqvcs-cli dependency cache",
            target_dir=target_dir, key_prefix=f"{prefix}-deps", include_deps_env_hash=True,
        )
        save_step = re.search(r"    - name: Save pqvcs-cli build cache\n(.*?)(?=    - name:|\Z)", text, flags=re.DOTALL)
        self.assertIsNotNone(save_step)
        assert save_step is not None
        self.assertIn(f"path: {expected_bin_path}", save_step.group(1))
        self.assertNotIn(f"{target_dir}/release-dist/ord", save_step.group(1))
        self.assertIn("(github.repository != 'Ordinality-Labs/ordinality' || (github.event_name == 'push' && github.ref == 'refs/heads/main'))", save_step.group(1))

    def test_verify_proof_action_hashes_pqvcs_cli_closure_and_checks_local_stamp(self) -> None:
        self._assert_ord_cli_action_cache_contract("actions/verify-proof/action.yml", "ord-verify-proof")

    def test_verify_provenance_action_hashes_pqvcs_cli_closure_and_checks_local_stamp(self) -> None:
        self._assert_ord_cli_action_cache_contract("actions/verify-provenance/action.yml", "ord-verify-provenance")

    def test_sign_action_hashes_pqvcs_sign_closure_and_checks_local_stamp(self) -> None:
        by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
        text = by_rel["actions/sign/action.yml"].read_text(encoding="utf-8")
        assert_sign_action_hashes_pqvcs_sign_closure_and_checks_local_stamp(self, text)

    def test_verify_proof_action_resolves_windows_ord_exe_cache_path(self) -> None:
        try:
            from scripts.automation.action_cache_keys_contract_support import assert_action_windows_exe_cache_path_contract
        except ImportError:
            from action_cache_keys_contract_support import assert_action_windows_exe_cache_path_contract
        for action_name, target_dir in (("verify-proof", "ord-verify-proof-target"), ("verify-provenance", "ord-verify-provenance-target")):
            with self.subTest(action=action_name):
                assert_action_windows_exe_cache_path_contract(
                    self, action_name=action_name, cache_keys_step_name="Resolve cache keys and toolchain path",
                    restore_step_name="Restore pqvcs-cli build cache", save_step_name="Save pqvcs-cli build cache",
                    build_step_name="Build ord (pqvcs-cli, from source)", target_dir=target_dir, binary_name="ord", resolve_toolchain=True,
                )

    def test_action_smoke_jobs_configure_caches_mold_and_opt_in_sign_cache(self) -> None:
        by_rel = {p.relative_to(ROOT).as_posix(): p for p in iter_workflow_and_action_files()}
        check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        for job_name in ("linux_sign_action", "linux_verify_proof_action", "linux_verify_provenance_action"):
            match = re.search(rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", check_text, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            body = match.group(1)
            for token in (
                "CARGO_INCREMENTAL: 0", "CARGO_PROFILE_DEV_DEBUG: 0", f"uses: {CARGO_REGISTRY_CACHE_ACTION}",
                "uses: ./actions/setup-ci-tools",
                "uses: ./actions/export-gha-cache-env", "run: scripts/sccache-probe.sh", "run: sccache --show-stats",
                "uses: ./actions/restore-aws-lc-prefix", 'build-from-source: "true"',
            ):
                self.assertIn(token, body)
            for forbidden in (
                "Swatinem/rust-cache", "cargo run ", "cargo build ", "$PWD/target/debug/ord",
                "Restore target cache", "key: rust-target-build-${{ runner.os }}-${{ runner.arch }}-",
                "python3 scripts/prune-target-cache.py --restore-mtimes --target target",
                "- name: Configure mold",
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-C link-arg=-fuse-ld=mold",
            ):
                self.assertNotIn(forbidden, body)
            if job_name == "linux_sign_action":
                for sign_tok in ("CARGO_PROFILE_TEST_DEBUG: 0", "CARGO_PROFILE_DEV_STRIP: symbols", "CARGO_PROFILE_TEST_STRIP: symbols", 'cache: "true"', "path: ${{ runner.temp }}/pqvcs-sign-target", "pqvcs-sign-target-${{ runner.os }}-${{ runner.arch }}-release-", "hashFiles('.cargo/config.toml')", "hashFiles('Cargo.toml')", '--restore-mtimes --target "${RUNNER_TEMP}/pqvcs-sign-target" --repo .', '--prepare --target "${RUNNER_TEMP}/pqvcs-sign-target" --marker "${RUNNER_TEMP}/pqvcs-sign-target-cache-marker.json"', 'cargo test --locked --target-dir "${RUNNER_TEMP}/pqvcs-sign-target" -p pqvcs-sign --features https-transport --lib --test integration', '--target "${RUNNER_TEMP}/pqvcs-sign-target" --repo . --marker "${RUNNER_TEMP}/pqvcs-sign-target-cache-marker.json"'): self.assertIn(sign_tok, body)
                for sign_forbid in ("pqvcs-sign-test-target",): self.assertNotIn(sign_forbid, body)
                next_step = "- name: Run actions/sign"
            else:
                slug, cache_id = ("verify-proof", "verify_proof_target_cache") if job_name == "linux_verify_proof_action" else ("verify-provenance", "verify_provenance_target_cache")
                self.assertEqual(body.count('cache: "false"'), 3); self.assertIn("needs.scope.outputs.cache_bucket", body); self.assertNotIn("${{ github.sha }}", body)
                for tok in ("- name: Compute ord binary cache key", "python3 scripts/ci-scope-graph.py --repo-root . --binary-closure-hash pqvcs-cli", "- name: Restore ord binary cache", "key: ord-replay-${{ runner.os }}-${{ runner.arch }}-${{ steps.ord_cache_key.outputs.hash }}"): self.assertIn(tok, body)
                self.assertLess(body.index("- name: Compute ord binary cache key"), body.index("- name: Restore ord binary cache")); self.assertLess(body.index("- name: Restore ord binary cache"), body.index("- name: Verify downloaded ord binary")); self.assertLess(body.index("- name: Verify downloaded ord binary"), body.index("- name: Setup pinned Rust toolchain"))
                for hook in (f'--restore-mtimes --target "${{RUNNER_TEMP}}/ord-{slug}-target" --repo .', f'--prepare --target "${{RUNNER_TEMP}}/ord-{slug}-target" --marker "${{RUNNER_TEMP}}/{slug}-target-cache-marker.json"', f'--target "${{RUNNER_TEMP}}/ord-{slug}-target" --repo . --marker "${{RUNNER_TEMP}}/{slug}-target-cache-marker.json"'): self.assertIn(f"python3 scripts/prune-target-cache.py {hook}", body)
                save_if = f"if: needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true' && runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.aws_lc_prefix.outputs.valid == 'true' && steps.{cache_id}.outputs.cache-hit != 'true'"
                self.assertEqual(body.count(save_if), 3)
                for step_name in ("Setup pinned Rust toolchain", "Setup CI tools", "Cache Cargo registry and tools", "Export GitHub Actions cache env", "Configure sccache", "Restore AWS-LC static prefix", f"Restore {slug} target cache"):
                    m = re.search(rf"^      - name: {re.escape(step_name)}\n(.*?)(?=^      - |\Z)", body, flags=re.MULTILINE | re.DOTALL)
                    self.assertTrue(m is not None and "needs.scope.outputs.linux_rust != 'true' && steps.ord_cache.outputs.cache-hit != 'true'" in m.group(1), f"{step_name} must be gated on linux_rust != 'true' && ord_cache cache-hit != 'true'")
                next_step = "- name: Prepare bootstrap placeholder for source-build"
                self.assertLess(body.index(f"- name: Restore {slug} target cache"), body.index(f"- name: Restore source mtimes from {slug} target cache"))
                self.assertLess(body.index(f"- name: Restore source mtimes from {slug} target cache"), body.index(f"- name: Prepare {slug} target cache pruning"))
                self.assertLess(body.index(f"- name: Prepare {slug} target cache pruning"), body.index(next_step))
                self.assertLess(body.index(f"- name: Prune stale {slug} target artifacts"), body.index(f"- name: Save {slug} target cache"))
            self.assertLess(body.index("- name: Restore AWS-LC static prefix"), body.index(next_step))
            self.assertLess(body.index("- name: Configure sccache"), body.index(next_step))

        sign_action_text = by_rel["actions/sign/action.yml"].read_text(encoding="utf-8")
        cache_block = re.search(r"  cache:\n(?:    .*\n)+", sign_action_text)
        self.assertIsNotNone(cache_block)
        assert cache_block is not None
        self.assertIn('default: "false"', cache_block.group(0))
        profile_block = re.search(r"  build-profile:\n(?:    .*\n)+", sign_action_text)
        self.assertIsNotNone(profile_block)
        assert profile_block is not None
        self.assertIn('default: "release"', profile_block.group(0))
        for token in (
            "crates/pqvcs-sign", "crates/pqvcs-kernel", "crates/pqvcs-keystore", "crates/pqvcs-path-guard",
            "path: ${{ runner.temp }}/pqvcs-sign-target/${{ steps.cache_keys.outputs.build-profile }}/${{ steps.cache_keys.outputs.bin-name }}",
            "${{ runner.temp }}/pqvcs-sign-target/${{ steps.cache_keys.outputs.build-profile }}/deps",
            "${{ runner.temp }}/pqvcs-sign-target/${{ steps.cache_keys.outputs.build-profile }}/build",
            "${{ runner.temp }}/pqvcs-sign-target/${{ steps.cache_keys.outputs.build-profile }}/.fingerprint",
            "(github.repository != 'Ordinality-Labs/ordinality' || (github.event_name == 'push' && github.ref == 'refs/heads/main'))",
        ):
            self.assertIn(token, sign_action_text)
        for forbidden in ("find Cargo.toml crates ", "~/.cargo/registry/"):
            self.assertNotIn(forbidden, sign_action_text)

    def test_mtime_restore_steps_gated_on_cache_match_and_windows_cmd(self) -> None:
        assert_mtime_restore_contract(self)

    def test_target_cache_keys_and_saves_enforce_aws_lc_prefix_state(self) -> None:
        assert_target_cache_encodes_aws_lc_prefix_state(self)

    def test_target_cache_strip_state_keys_and_lane_parity(self) -> None:
        assert_target_cache_strip_state_contract(self)

    def test_target_cache_keys_encode_linker_rustflags_hash(self) -> None:
        assert_target_cache_encodes_linker_rustflags_hash(self)

    def test_sentry_sidecar_jobs_use_packed_registry_aws_lc_sccache_and_main_saves(
        self,
    ) -> None:
        check_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        main_save = "${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}"
        awslc_seg = "${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}"
        for job_name in ("linux_sentry_sidecar", "windows_sentry_sidecar"):
            with self.subTest(job=job_name):
                match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    check_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
                assert match is not None
                body = match.group(1)
                steps = extract_steps(body)

                reg_steps = [s for s in steps if s.uses_raw and strip_yaml_scalar(s.uses_raw) == CARGO_REGISTRY_CACHE_ACTION]
                self.assertEqual(len(reg_steps), 1)
                self.assertEqual(reg_steps[0].with_inputs.get("lockfile"), "sidecars/sentry-telemetry/Cargo.lock")
                self.assertEqual(reg_steps[0].with_inputs.get("key-prefix"), "sentry-sidecar-cargo-registry-packed")
                self.assertEqual(reg_steps[0].with_inputs.get("save"), main_save)
                self.assertNotIn("~/.cargo/registry/src", body)

                prefix_steps = [
                    s for s in steps if s.uses_raw and strip_yaml_scalar(s.uses_raw) == "./actions/restore-aws-lc-prefix"
                ]
                self.assertEqual(len(prefix_steps), 1)
                self.assertEqual(prefix_steps[0].with_inputs.get("prefix-path"), "~/.cache/aws-lc-prefix")
                self.assertEqual(prefix_steps[0].with_inputs.get("retry-on-miss"), main_save)
                self.assertEqual(prefix_steps[0].with_inputs.get("cargo-lock"), "sidecars/sentry-telemetry/Cargo.lock")
                self.assertEqual(prefix_steps[0].with_inputs.get("cargo-toml"), "sidecars/sentry-telemetry/Cargo.toml")
                self.assertEqual(prefix_steps[0].with_inputs.get("cargo-config"), ".cargo/config.toml")
                self.assertNotIn("aws-lc-prefix-sidecar", body)
                self.assertIn("key: ${{ steps.aws_lc_prefix.outputs.key }}", body)
                self.assertIn("--repo-root sidecars/sentry-telemetry", body)
                self.assertIn("uses: ./actions/export-gha-cache-env", body)
                self.assertIn("run: sccache --show-stats", body)
                self.assertLess(body.index("- name: Restore sidecar target cache"), body.index("- name: Export GitHub Actions cache env"))
                self.assertLess(body.index("- name: Export GitHub Actions cache env"), body.index("- name: Configure sccache"))
                self.assertIn("if: runner.environment == 'github-hosted' && steps.sidecar_target_cache.outputs.cache-matched-key == ''", body)
                self.assertIn("if: runner.environment != 'github-hosted' || steps.sidecar_target_cache.outputs.cache-matched-key == ''", body)
                tgt_restore = [s for s in steps if s.name == "Restore sidecar target cache"]
                tgt_save = [s for s in steps if s.name == "Save sidecar target cache"]
                self.assertEqual(len(tgt_restore), 1)
                self.assertEqual(len(tgt_save), 1)
                self.assertTrue(tgt_restore[0].uses_raw and tgt_restore[0].uses_raw.startswith("actions/cache/restore@"))
                self.assertTrue(tgt_save[0].uses_raw and tgt_save[0].uses_raw.startswith("actions/cache/save@"))
                tgt_key = tgt_restore[0].with_inputs.get("key", "")
                for token in (awslc_seg, "hashFiles('.cargo/config.toml')", "hashFiles('scripts/prune-target-cache.py', 'scripts/prune_target_cache_units.py')", "hashFiles('sidecars/sentry-telemetry/Cargo.toml')", "needs.scope.outputs.cache_bucket"):
                    self.assertIn(token, tgt_key)
                restore_key_lines = tgt_restore[0].with_inputs.get("restore-keys", "").splitlines()
                self.assertEqual(len(restore_key_lines), 6)
                state_rks = restore_key_lines[:3]
                fallback_rks = restore_key_lines[3:]
                for rk in state_rks:
                    self.assertIn(awslc_seg, rk)
                    self.assertIn("hashFiles('.cargo/config.toml')", rk)
                self.assertEqual(
                    fallback_rks,
                    [rk.replace(awslc_seg, "awslc1") for rk in state_rks],
                )
                self.assertNotIn("src/**/*.rs", tgt_key)
                self.assertEqual(tgt_save[0].with_inputs.get("key"), "${{ steps.sidecar_target_cache.outputs.cache-primary-key }}")
                self.assertIn(
                    "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.aws_lc_prefix.outputs.valid == 'true' && steps.sidecar_target_cache.outputs.cache-hit != 'true'",
                    body,
                )

                for tok in ("if: steps.sidecar_target_cache.outputs.cache-matched-key != ''", "if: (github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.sidecar_target_cache.outputs.cache-hit != 'true') || (github.event_name == 'pull_request' && needs.scope.outputs.cache_pruning == 'true')", "--restore-mtimes --target sidecars/sentry-telemetry/target --repo .", "--prepare --skip-atime-rewind --target sidecars/sentry-telemetry/target --marker", "--active-units", "--strip-test-artifacts"):
                    self.assertIn(tok, body)
                if job_name == "windows_sentry_sidecar":
                    self.assertEqual(steps[0].name, "Disable Defender real-time scanning")
                    self.assertIn("--max-age-days 1", body)
                    self.assertIn("shell: cmd", body)
                else:
                    self.assertNotIn("--max-age-days 1", body)

    def test_release_and_nightly_restore_shared_rust_caches_readonly(self) -> None:
        assert_release_and_nightly_restore_shared_rust_caches_readonly(self, iter_workflow_and_action_files, extract_steps, strip_yaml_scalar, CARGO_REGISTRY_CACHE_ACTION)

    def test_visual_tools_jobs_wire_setup_ci_tools_mold_readonly_target_and_ord_tui_cache(self) -> None:
        assert_visual_tools_cache_and_ci_tools_contract(self, extract_steps)

    def test_download_artifact_merge_multiple_requires_pattern(self) -> None:
        assert_download_artifact_merge_multiple_requires_pattern(self, iter_workflow_and_action_files, extract_steps, strip_yaml_scalar)

    def test_all_workflows_guard_live_cache_pruner_jobs(self) -> None:
        assert_all_workflows_guard_live_cache_pruner_jobs(self, ROOT)

    def test_cache_pruner_validator_rejects_unguarded_live_jobs_and_allows_dry_run(self) -> None:
        assert_cache_pruner_validator_rejects_unguarded_live_jobs(self)


if __name__ == "__main__":
    unittest.main()
