import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from scripts.automation.harness_helpers import copy_check_sh, read_check_ps1_text, read_check_sh_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CONVENTIONS_MD = ROOT / "docs" / "agent-context" / "conventions.md"
CONTRIBUTING_MD = ROOT / "CONTRIBUTING.md"


def _extract_block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


class CheckStaticWorkersContractMixin:
    def test_check_sh_ci_static_omits_duplicate_automation_tests_and_pairs_steps(self) -> None:
        text = read_check_sh_text(CHECK_SH)
        ci_static_block = _extract_block(
            text,
            'if [[ -n "$ci_static" ]]; then',
            'if [[ -n "$ci_lane" ]]; then',
        )

        # Duplicate automation and M8 lab unittest discovery are owned by check (linux automation).
        self.assertNotIn("automation_tests", ci_static_block)
        self.assertNotIn("discover -s scripts/automation", ci_static_block)
        self.assertNotIn("m8_lab", ci_static_block)
        self.assertNotIn("discover -s scripts/m8_lab", ci_static_block)

        # Snapshot drift check must remain in --ci-static.
        self.assertIn("$static_tmp/snapshot_drift", ci_static_block)
        self.assertIn("scripts/automation/stitch_snapshot.py check", ci_static_block)

        # Prototype audits must run alongside doc honesty and CLI coverage.
        self.assertIn("$static_tmp/prototype_audit", ci_static_block)
        self.assertIn("docs/prototypes/prototype_audit.py", ci_static_block)

        # Parallel Python worker pool must disable .pyc writes to avoid races.
        self.assertIn("export PYTHONDONTWRITEBYTECODE=1", ci_static_block)
        # Worker A runs unified parity mode and Worker B receives metadata + receipt env vars.
        self.assertIn("--verify-parity --parity-receipt", ci_static_block)
        for token in (
            'export ORD_CARGO_METADATA_PATH="$static_metadata_json"',
            'export ORD_FMT_PARITY_RECEIPT="$static_fmt_receipt"',
            'export ORD_FMT_PARITY_RC_PATH="$static_tmp/fmt.rc"',
            'export ORD_WILDCARD_REEXPORTS_RECEIPT="$static_wildcard_receipt"',
            'export ORD_WILDCARD_REEXPORTS_RC_PATH="$static_tmp/wildcard_reexports.rc"',
            'export ORD_PYTHON_IMPORTS_RECEIPT="$static_python_imports_receipt"',
            'export ORD_PYTHON_IMPORTS_RC_PATH="$static_tmp/python_imports.rc"',
            'export ORD_PROTOTYPE_AUDIT_RECEIPT="$static_prototype_audit_receipt"',
            'export ORD_PROTOTYPE_AUDIT_RC_PATH="$static_tmp/prototype_audit_tests.rc"',
            'BG_POOL_CAP_UNTIL_FILE="$clippy_pass1_done"',
            'BG_POOL_CAP_JOBS="${ORD_WORKER_B_CLIPPY_JOBS:-2}"',
            '[[ -n "$clippy_pass1_done" ]] && : > "$clippy_pass1_done"',
            'scripts/check-wildcard-reexports.py --receipt-path "$static_wildcard_receipt"',
            'scripts/check-python-imports.py --receipt-path "$static_python_imports_receipt"',
        ):
            self.assertIn(token, ci_static_block)

        launched = re.findall(
            r'(?:run_bg_step|bg_pool_launch\s+"[^"]+")\s+"\$static_tmp/([a-z0-9_]+)"',
            ci_static_block,
        )
        flushed = re.findall(
            r'flush_bg_step\s+"[^"]+"\s+"\$static_tmp/([a-z0-9_]+)"',
            ci_static_block,
        )
        self.assertTrue(launched, "expected background steps in --ci-static")
        self.assertEqual(
            len(launched),
            len(set(launched)),
            f"duplicate launched step prefixes in --ci-static: {launched}",
        )
        self.assertEqual(
            len(flushed),
            len(set(flushed)),
            f"duplicate flushed step prefixes in --ci-static: {flushed}",
        )
        self.assertEqual(
            set(launched),
            set(flushed),
            "every launched --ci-static step must be paired with a flush_bg_step",
        )
        worker_b_launched = re.findall(
            r'bg_pool_launch\s+"\$worker_b_jobs"\s+"\$static_tmp/([a-z0-9_]+)"',
            ci_static_block,
        )
        self.assertEqual(
            worker_b_launched[:4],
            ["prototype_audit_tests", "visibility_ratchet", "python_imports", "wildcard_reexports"],
            f"Worker B must launch heavy non-blocking suites and receipt producers first: {worker_b_launched[:8]}",
        )
        for producer in ("prototype_audit_tests", "visibility_ratchet", "python_imports", "wildcard_reexports"):
            for consumer in ("prototype_audit", "static_guard_tests", "check_fmt_tests"):
                self.assertLess(
                    worker_b_launched.index(producer),
                    worker_b_launched.index(consumer),
                    f"Worker B must launch {producer} before receipt consumer {consumer}: {worker_b_launched}",
                )
        self.assertEqual(
            worker_b_launched[-3:],
            ["prototype_audit", "static_guard_tests", "check_fmt_tests"],
            f"Worker B must defer receipt consumers to the tail: {worker_b_launched[-5:]}",
        )

    def test_check_sh_local_path_retains_automation_tests_and_pairs_steps(self) -> None:
        text = read_check_sh_text(CHECK_SH)
        local_tail_block = _extract_block(
            text,
            'local_tmp="$(mktemp -d "${local_tmp_base%/}/ord-local-tail-XXXXXX")"',
            'printf \'\\033[32mAll checks passed.\\033[0m\\n\'',
        )

        self.assertIn(
            'bg_pool_launch "$local_tail_jobs" "$local_tmp/automation_tests" "$python" scripts/automation/run_tests.py -j "$local_tail_jobs"',
            local_tail_block,
        )
        self.assertIn(
            'flush_bg_step "automation and snapshot contract tests" "$local_tmp/automation_tests"',
            local_tail_block,
        )
        self.assertIn(
            'bg_pool_launch "$local_tail_jobs" "$local_tmp/m8_lab" "$python" -m unittest discover -s scripts/m8_lab -p \'test_*.py\'',
            local_tail_block,
        )
        self.assertIn(
            'flush_bg_step "M8 lab harness unit tests" "$local_tmp/m8_lab"',
            local_tail_block,
        )

        launched = re.findall(
            r'bg_pool_launch\s+"[^"]+"\s+"\$local_tmp/([a-z0-9_]+)"',
            local_tail_block,
        )
        flushed = re.findall(
            r'flush_bg_step\s+"[^"]+"\s+"\$local_tmp/([a-z0-9_]+)"',
            local_tail_block,
        )
        self.assertEqual(len(launched), len(set(launched)))
        self.assertEqual(len(flushed), len(set(flushed)))
        self.assertEqual(set(launched), set(flushed))

    def test_check_ps1_ci_static_delegates_os_independent_checks_and_scopes_clippy(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        ci_static_block = _extract_block(
            text,
            "    if ($CiStatic) {\n",
            "    if ($Worker) {\n",
        )

        # OS-independent formatting, cargo-deny, firewall graph check, and Python suites are owned by linux_static.
        for removed_token in (
            "check_fmt.py",
            "cargo deny",
            "--metadata-path",
            "CreateRunspacePool",
            "Start-Job",
            "scripts/m8_lab",
            "scripts/naming-guard.py",
            "docs/m9",
        ):
            self.assertNotIn(removed_token, ci_static_block)

        self.assertIn('$ciStaticClippyFault = ($ScopeFault -ne "false")', ci_static_block)
        self.assertIn('$ciStaticClippyNoDefault = ($ScopeNoDefault -ne "false")', ci_static_block)
        self.assertIn('$ciStaticClippySignHttps = ($ScopeSignHttps -ne "false")', ci_static_block)
        self.assertIn('$ciStaticClippyFirewallProvenance = ($ScopeFirewallProvenance -ne "false")', ci_static_block)
        self.assertIn('$ciStaticClippyPkgArgs = @("--workspace")', ci_static_block)
        self.assertIn('$ciStaticAdapterPackages = @("pqvcs-e5-test-adapter", "pqvcs-feature-qualification-adapter")', ci_static_block)
        self.assertIn("@ciStaticClippyPkgArgs", ci_static_block)
        self.assertIn("Invoke-AdapterLibTests -Packages $ciStaticAdapterPackages", ci_static_block)
        self.assertIn("Invoke-FirewallProvenanceTests", ci_static_block)
        self.assertIn("(skipped; outside clippy closure)", ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy"', ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy (fault-injection)"', ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy (no default features)"', ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy (pqvcs-sign https-transport)"', ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy (pqvcs-build-firewall provenance)"', ci_static_block)
        self.assertIn("(skipped; outside sign_https closure)", ci_static_block)
        self.assertIn("(skipped; outside firewall_provenance closure)", ci_static_block)
        self.assertIn('[string]$ScopeSignHttps = "true"', text)
        self.assertIn('[string]$ScopeFirewallProvenance = "true"', text)
        self.assertIn('[string]$ScopeClippyPackages = "workspace"', text)
        self.assertIn('-ScopeFault, -ScopeNoDefault, -ScopeSignHttps, -ScopeFirewallProvenance, and -ScopeClippyPackages require -CiStatic.', text)

    def test_check_scripts_omit_hosted_client_and_reuse_default_workspace_e5_evidence(self) -> None:
        sh_text = read_check_sh_text(CHECK_SH)
        ps1_text = read_check_ps1_text(CHECK_PS1)
        for token in ("-p pqvcs-hosted-client --lib", "run_hosted_client_lib_tests_rc"):
            self.assertNotIn(token, sh_text)
        for token in ("-p pqvcs-hosted-client --lib", "HostedClientTests", "Invoke-HostedClientLibTests"):
            self.assertNotIn(token, ps1_text)
        self.assertIn("PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR=", sh_text)
        self.assertIn('pqvcs-e5-test-adapter -- --from-evidence "$e5_evidence_dir/default-workspace-list.json" "$e5_evidence_dir/default-workspace-execution.jsonl"', sh_text)
        self.assertIn("$env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR", ps1_text)
        self.assertIn("pqvcs-e5-test-adapter -- --from-evidence $e5ListPath $e5ExecutionPath", ps1_text)

    def test_check_sh_compile_only_fault_injection_scopes_to_pqvcs_cli_fault_integration(self) -> None:
        text = read_check_sh_text(CHECK_SH)
        nextest_line = next(
            (
                line.strip()
                for line in text.splitlines()
                if 'step "cargo nextest run (compile only, fault-injection)"' in line
            ),
            "",
        )
        cargo_test_line = next(
            (
                line.strip()
                for line in text.splitlines()
                if 'step "cargo test --no-run (fault-injection)"' in line
            ),
            "",
        )
        self.assertTrue(nextest_line, "expected nextest compile-only fault-injection step in scripts/check.sh")
        self.assertTrue(cargo_test_line, "expected cargo test --no-run fault-injection step in scripts/check.sh")
        for line in (nextest_line, cargo_test_line):
            self.assertNotIn("-p pqvcs-cli-core", line)
            self.assertNotIn("--lib", line)
            self.assertIn("-p pqvcs-cli --features fault-injection --test fault_integration", line)

    def test_check_sh_local_python_static_checks_run_in_parallel_and_pair_flushes(self) -> None:
        block = _extract_block(
            read_check_sh_text(CHECK_SH),
            'local_static_tmp="$(mktemp -d "${local_static_tmp_base%/}/ord-local-static-XXXXXX")"',
            'if [[ "$local_fg_rc" -ne 0 ]]; then',
        )
        launched = re.findall(r'bg_pool_launch\s+"[^"]+"\s+"\$local_static_tmp/([a-z0-9_]+)"', block)
        flushed = re.findall(r'flush_bg_step\s+"[^"]+"\s+"\$local_static_tmp/([a-z0-9_]+)"', block)
        self.assertEqual(set(launched), set(flushed))
        self.assertTrue({"fmt", "legacy_names", "no_path_attrs", "file_size_ratchet", "wildcard_reexports"}.issubset(launched))
        self.assertEqual(launched[0], "visibility_ratchet", f"local default pool must launch visibility_ratchet first: {launched}")
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", block)
        self.assertIn('--verify-parity --parity-receipt "$local_static_fmt_receipt"', block)

    def test_check_ps1_record_cargo_json_units_and_local_overlap_contracts(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)

        record_block = _extract_block(
            text,
            "    function Record-CargoJsonUnits(",
            "    $isDeferred8WayArchiveShard =",
        )
        self.assertNotIn("ForEach-Object", record_block)
        self.assertIn("[IO.File]::AppendAllLines($ActiveUnitsFile", record_block)

        local_block = _extract_block(
            text,
            '    $runFormat = Test-StepEnabled "Format"',
            "    function Invoke-BinaryConformanceSuites {",
        )
        self.assertIn("Invoke-StaticCargoMetadata $localStaticMetadataPath", local_block)
        self.assertIn("CreateRunspacePool", local_block)
        self.assertIn('"scripts/check_fmt.py", "--metadata-path", $localStaticMetadataPath', local_block)
        self.assertIn('Args = @("--metadata-path", $localStaticMetadataPath, ".")', local_block)
        self.assertIn('"--metadata-path", $metadataPath, "--locked", "--all-features", "check"', local_block)
        self.assertNotIn('if (Test-StepEnabled "CargoDeny") {', text)

    def test_check_scripts_invoke_worker_plan_once_without_inline_reimport(self) -> None:
        for text in (read_check_sh_text(CHECK_SH), read_check_ps1_text(CHECK_PS1)):
            self.assertIn("scripts/ci-scope-graph.py --repo-root . --worker-plan", text)
            self.assertNotIn('spec_from_file_location("ci_scope_graph"', text)

    def test_check_scripts_do_not_inject_ord_build_commit_for_clippy_invocations(self) -> None:
        sh_lines = [
            line
            for line in read_check_sh_text(CHECK_SH).splitlines()
            if "cargo clippy " in line and "printf " not in line and not line.lstrip().startswith("#")
        ]
        self.assertEqual(len(sh_lines), 15, sh_lines)
        for line in sh_lines:
            self.assertNotIn("ORD_BUILD_COMMIT", line)
            self.assertIn('env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy ', line)

        ps1_text = read_check_ps1_text(CHECK_PS1)
        wrapper_block = _extract_block(
            ps1_text,
            "    function Invoke-WithoutRustcWrapper([scriptblock]$cmd) {",
            "    function Record-CargoJsonUnits(",
        )
        self.assertNotIn("ORD_BUILD_COMMIT", wrapper_block)
        self.assertIn('$env:RUSTC_WRAPPER = ""; $env:CARGO_BUILD_RUSTC_WRAPPER = ""', wrapper_block)

    def test_local_full_modes_have_automation_and_static_guard_unit_test_parity(self) -> None:
        sh_text = read_check_sh_text(CHECK_SH)
        sh_pre_clippy = _extract_block(
            sh_text,
            'local_static_tmp="$(mktemp -d "${local_static_tmp_base%/}/ord-local-static-XXXXXX")"',
            'if [[ "$local_fg_rc" -ne 0 ]]; then',
        )
        sh_local_tail = _extract_block(
            sh_text,
            'local_tmp="$(mktemp -d "${local_tmp_base%/}/ord-local-tail-XXXXXX")"',
            'printf \'\\033[32mAll checks passed.\\033[0m\\n\'',
        )

        for token in (
            'scripts/check-python-imports.py --receipt-path "$local_static_python_imports_receipt"',
            'scripts/check-wildcard-reexports.py --receipt-path "$local_static_wildcard_receipt"',
        ):
            self.assertIn(token, sh_pre_clippy)

        for token in (
            "export PYTHONDONTWRITEBYTECODE=1",
            'scripts/automation/run_tests.py -j "$local_tail_jobs"',
            'ORD_PYTHON_IMPORTS_RECEIPT="$local_static_python_imports_receipt"',
            'ORD_WILDCARD_REEXPORTS_RECEIPT="$local_static_wildcard_receipt"',
            "scripts/test_check_python_imports.py scripts/test_check_wildcard_reexports.py",
            'flush_bg_step "static guardrail unit tests" "$local_tmp/static_guard_tests"',
        ):
            self.assertIn(token, sh_local_tail)

        ps1_text = read_check_ps1_text(CHECK_PS1)
        ps1_gating = _extract_block(
            ps1_text,
            "    $ciStepOwner = @{",
            "    function Resolve-PythonCommand(",
        )
        self.assertIn('FeatureParity = "static"', ps1_gating)
        self.assertIn('StaticGuardTests = "static"', ps1_gating)
        self.assertIn('$name -eq "StaticGuardTests"', ps1_gating)

        ps1_pre_clippy = _extract_block(
            ps1_text,
            "    $localStaticMetadataPath = $null",
            "    function Invoke-BinaryConformanceSuites {",
        )
        for token in (
            '"scripts/check-wildcard-reexports.py", "--receipt-path", $localStaticWildcardReceiptPath',
            '"scripts/check-python-imports.py", "--receipt-path", $localStaticPythonImportsReceiptPath',
            '"scripts/check-feature-parity.py", "--metadata-path", $localStaticMetadataPath',
        ):
            self.assertIn(token, ps1_pre_clippy)

        ps1_local_static = _extract_block(
            ps1_text,
            "    $localBgTmpDir = $null; $localStaticSteps = [System.Collections.Generic.List[object]]::new();",
            "    $hasNextest = [bool](Get-Command cargo-nextest",
        )
        self.assertNotIn("test_stitch_snapshot.py", ps1_local_static)
        for token in (
            "Get-BoundedBgJobLimit",
            '"scripts/automation/run_tests.py", "-j", $automationJobs',
            'if (Test-StepEnabled "StaticGuardTests") {',
            '"scripts/test_check_python_imports.py", "scripts/test_check_wildcard_reexports.py", "scripts/test_check_feature_parity.py"',
            "$env:ORD_WILDCARD_REEXPORTS_RECEIPT = $localStaticWildcardReceiptPath",
            "$env:ORD_PYTHON_IMPORTS_RECEIPT = $localStaticPythonImportsReceiptPath",
            '$env:PYTHONDONTWRITEBYTECODE = "1"',
        ):
            self.assertIn(token, ps1_local_static)

        sh_local_guards = set(
            re.findall(r'"\$python"\s+(scripts/[a-zA-Z0-9_-]+\.py)\b', sh_pre_clippy)
        )
        ps1_local_guards = set(
            re.findall(
                r'Exe\s*=\s*\$localPreClippyPython;\s*Args\s*=\s*@\(\s*"(scripts/[a-zA-Z0-9_-]+\.py)"',
                ps1_pre_clippy,
            )
        )
        self.assertTrue(sh_local_guards, "expected local Python static guard scripts in scripts/check.sh")
        self.assertEqual(
            sh_local_guards,
            ps1_local_guards,
            "scripts/check.sh and scripts/check.ps1 must run the exact same local Python static guard scripts",
        )
        self.assertIn("scripts/check-feature-parity.py", sh_local_guards)

        sh_static_guard_line = next(
            (
                line
                for line in sh_local_tail.splitlines()
                if '"$local_tmp/static_guard_tests"' in line and "-m unittest" in line
            ),
            "",
        )
        sh_ci_static_block = _extract_block(
            sh_text,
            'if [[ -n "$ci_static" ]]; then',
            'if [[ -n "$ci_lane" ]]; then',
        )
        sh_ci_static_guard_line = next(
            (
                line
                for line in sh_ci_static_block.splitlines()
                if '"$static_tmp/static_guard_tests"' in line and "-m unittest" in line
            ),
            "",
        )
        ps1_static_guard_line = next(
            (
                line
                for line in ps1_local_static.splitlines()
                if 'Key = "static_guard_tests"' in line
            ),
            "",
        )
        sh_static_guard_tests = set(
            re.findall(r"\b(scripts/test_[a-zA-Z0-9_]+\.py)\b", sh_static_guard_line)
        )
        sh_ci_static_guard_tests = set(
            re.findall(r"\b(scripts/test_[a-zA-Z0-9_]+\.py)\b", sh_ci_static_guard_line)
        )
        ps1_static_guard_tests = set(
            re.findall(r'"(scripts/test_[a-zA-Z0-9_]+\.py)"', ps1_static_guard_line)
        )
        self.assertTrue(sh_static_guard_tests, "expected static guard unit test files in scripts/check.sh")
        self.assertEqual(
            sh_static_guard_tests,
            sh_ci_static_guard_tests,
            "scripts/check.sh local and --ci-static modes must run the exact same static guard unit tests",
        )
        self.assertEqual(
            sh_static_guard_tests,
            ps1_static_guard_tests,
            "scripts/check.sh and scripts/check.ps1 must run the exact same static guard unit tests",
        )
        self.assertIn("scripts/test_check_feature_parity.py", sh_static_guard_tests)

        # scripts/check_fmt.py is an internal parallel rustfmt wrapper documented as `cargo fmt --all -- --check`.
        documented_guards = sorted(sh_local_guards - {"scripts/check_fmt.py"})
        conventions_text = CONVENTIONS_MD.read_text(encoding="utf-8")
        conventions_checks_block = _extract_block(
            conventions_text,
            "## Individual check commands",
            "## CI parity and lane gating",
        )
        contributing_text = CONTRIBUTING_MD.read_text(encoding="utf-8")
        contributing_checks_block = _extract_block(
            contributing_text,
            "### Individual guardrails",
            "### Standalone `ord-tui`, `ord-mcp`, and VS Code extension checks",
        )
        for guard_script in documented_guards:
            self.assertIn(
                f"python3 {guard_script}",
                conventions_checks_block,
                f"docs/agent-context/conventions.md must document `{guard_script}`",
            )
            self.assertIn(
                f"python3 {guard_script}",
                contributing_checks_block,
                f"CONTRIBUTING.md must document `{guard_script}`",
            )
        for test_script in sorted(sh_static_guard_tests):
            self.assertIn(
                test_script,
                conventions_text,
                f"docs/agent-context/conventions.md must document static guard unit test `{test_script}`",
            )

    def test_worker_modes_have_static_guard_parity_and_pair_steps(self) -> None:
        sh_text = read_check_sh_text(CHECK_SH)
        sh_worker_block = _extract_block(
            sh_text,
            "if (( ${#worker_tests[@]} )); then",
            'local_static_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"',
        )
        ps1_text = read_check_ps1_text(CHECK_PS1)
        ps1_worker_block = _extract_block(
            ps1_text,
            "    if ($Worker) {\n",
            '    $runFormat = Test-StepEnabled "Format"',
        )

        sh_worker_guards = set(
            re.findall(
                r'bg_pool_launch\s+"[^"]+"\s+"\$worker_tmp/[a-z0-9_]+"\s+"\$python"\s+(scripts/[a-zA-Z0-9_-]+\.py)\b',
                sh_worker_block,
            )
        )
        ps1_worker_guards = set(
            re.findall(
                r'Exe\s*=\s*\$pythonCommand;\s*Args\s*=\s*\(?@\(\s*"(scripts/[a-zA-Z0-9_-]+\.py)"',
                ps1_worker_block,
            )
        )
        self.assertTrue(sh_worker_guards, "expected Python static guard scripts in POSIX --worker")
        self.assertEqual(
            sh_worker_guards,
            ps1_worker_guards,
            "POSIX --worker and Windows -Worker must run the exact same Python static guard scripts",
        )
        self.assertIn("scripts/check-feature-parity.py", sh_worker_guards)

        forwarding_launch_line = next(
            (
                line.strip()
                for line in sh_worker_block.splitlines()
                if "$worker_tmp/internal_feature_forwarding" in line and "bg_pool_launch" in line
            ),
            "",
        )
        self.assertTrue(
            forwarding_launch_line,
            "expected internal_feature_forwarding bg_pool_launch in POSIX --worker",
        )
        self.assertIn("scripts/check-feature-parity.py --internal-forwarding-only", forwarding_launch_line)
        self.assertNotIn("worker_static_args", forwarding_launch_line)
        self.assertIn('--metadata-path "$worker_metadata_json"', sh_worker_block)
        self.assertIn(
            '"scripts/check-feature-parity.py", "--internal-forwarding-only"',
            ps1_worker_block,
        )

        launched = re.findall(
            r'(?:run_bg_step(?:\s+--direct)?|bg_pool_launch\s+"[^"]+")\s+"\$worker_tmp/([a-z0-9_]+)"',
            sh_worker_block,
        )
        flushed = re.findall(
            r'flush_bg_step\s+"[^"]+"\s+"\$worker_tmp/([a-z0-9_]+)"',
            sh_worker_block,
        )
        self.assertTrue(launched, "expected background steps in POSIX --worker")
        self.assertEqual(
            len(launched),
            len(set(launched)),
            f"duplicate launched step prefixes in POSIX --worker: {launched}",
        )
        self.assertEqual(
            len(flushed),
            len(set(flushed)),
            f"duplicate flushed step prefixes in POSIX --worker: {flushed}",
        )
        self.assertEqual(
            set(launched),
            set(flushed),
            "every launched $worker_tmp/ step in POSIX --worker must be paired with a flush_bg_step",
        )
        self.assertIn("internal_feature_forwarding", launched)

    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_check_sh_ci_shard_1_runs_production_refusals_with_extracted_archive_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp_root = Path(tmp_name)
            repo = tmp_root / "repo"
            (repo / "scripts").mkdir(parents=True)
            (repo / ".config").mkdir(parents=True)
            check_sh_copy = repo / "scripts" / "check.sh"
            copy_check_sh(CHECK_SH, check_sh_copy)
            check_sh_copy.chmod(0o755)
            (repo / "scripts" / "cargo-env.sh").write_text("", encoding="utf-8")
            (repo / ".config" / "linux-shard-weights.json").write_text("{}\n", encoding="utf-8")

            bin_dir = tmp_root / "bin"
            bin_dir.mkdir()
            for stub_name in ("cargo-nextest", "cargo"):
                stub = bin_dir / stub_name
                stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                stub.chmod(0o755)

            log_path = tmp_root / "adapter-calls.jsonl"
            adapter_bin = tmp_root / "pqvcs-feature-qualification-adapter"
            adapter_bin.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "with open(os.environ['TEST_ADAPTER_LOG'], 'a', encoding='utf-8') as fh:\n"
                "    fh.write(json.dumps(sys.argv[1:]) + '\\n')\n",
                encoding="utf-8",
            )
            adapter_bin.chmod(0o755)

            archive_file = tmp_root / "linux-nextest-archive.tar.zst"
            archive_file.write_bytes(b"archive")
            test_list_json = tmp_root / "linux-nextest-list.json"
            test_list_json.write_text("{}\n", encoding="utf-8")
            firewall_graph_json = tmp_root / "linux-firewall-graph.json"
            firewall_graph_json.write_text("{}\n", encoding="utf-8")
            evidence_dir = tmp_root / "evidence"
            evidence_dir.mkdir()

            def run_shard(extra_args: list[str]) -> list[list[str]]:
                log_path.unlink(missing_ok=True)
                env = os.environ.copy()
                env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
                env["PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN"] = str(adapter_bin)
                env["TEST_ADAPTER_LOG"] = str(log_path)
                env.pop("EVIDENCE_GATE_ARTIFACTS", None)
                proc = subprocess.run(
                    ["bash", str(check_sh_copy), *extra_args],
                    cwd=repo,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]

            shard1_archive_calls = run_shard([
                "--ci-shard", "1",
                "--archive-file", str(archive_file),
                "--test-list-json", str(test_list_json),
                "--firewall-graph-json", str(firewall_graph_json),
                "--evidence-dir", str(evidence_dir),
            ])
            self.assertEqual(len(shard1_archive_calls), 2, shard1_archive_calls)
            dw_args, pr_args = shard1_archive_calls
            self.assertEqual(dw_args[:2], ["--lane", "DefaultWorkspace"])
            self.assertIn("--extract-to", dw_args)
            extract_dir = dw_args[dw_args.index("--extract-to") + 1]
            self.assertEqual(
                pr_args,
                [
                    "--lane", "ProductionRefusals",
                    "--extracted-archive-dir", extract_dir,
                    "--test-list-json", str(test_list_json),
                    "--write-evidence", str(evidence_dir),
                ],
            )

            shard1_local_calls = run_shard([
                "--ci-shard", "1",
                "--evidence-dir", str(evidence_dir),
            ])
            self.assertEqual(len(shard1_local_calls), 2, shard1_local_calls)
            self.assertEqual(
                shard1_local_calls[1],
                ["--lane", "ProductionRefusals", "--write-evidence", str(evidence_dir)],
            )

            shard2_calls = run_shard([
                "--ci-shard", "2",
                "--archive-file", str(archive_file),
                "--test-list-json", str(test_list_json),
                "--firewall-graph-json", str(firewall_graph_json),
                "--evidence-dir", str(evidence_dir),
            ])
            self.assertEqual(len(shard2_calls), 1, shard2_calls)
            self.assertEqual(shard2_calls[0][:2], ["--lane", "DefaultWorkspace"])
            self.assertIn("weighted:2/4", shard2_calls[0])