import re
from pathlib import Path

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
        text = CHECK_SH.read_text(encoding="utf-8")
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
            'scripts/check-wildcard-reexports.py --check-slack --receipt-path "$static_wildcard_receipt"',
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
            worker_b_launched[:5],
            ["visibility_ratchet", "check_fmt_tests", "static_guard_tests", "python_imports", "wildcard_reexports"],
            f"Worker B must launch slowest Python suites first (LPT): {worker_b_launched[:8]}",
        )

    def test_check_sh_local_path_retains_automation_tests_and_pairs_steps(self) -> None:
        text = CHECK_SH.read_text(encoding="utf-8")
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
        text = CHECK_PS1.read_text(encoding="utf-8")
        ci_static_block = _extract_block(
            text,
            "    if ($CiStatic) {\n",
            "    if ($Worker) {\n",
        )

        # OS-independent formatting, cargo-deny, firewall, and Python suites are owned by linux_static.
        for removed_token in (
            "check_fmt.py",
            "cargo deny",
            "pqvcs-build-firewall",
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
        self.assertIn('$ciStaticClippyPkgArgs = @("--workspace")', ci_static_block)
        self.assertIn("@ciStaticClippyPkgArgs", ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy"', ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy (fault-injection)"', ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy (no default features)"', ci_static_block)
        self.assertIn('Record-CargoJsonUnits "cargo clippy (pqvcs-sign https-transport)"', ci_static_block)
        self.assertIn("(skipped; outside sign_https closure)", ci_static_block)
        self.assertIn('[string]$ScopeSignHttps = "true"', text)
        self.assertIn('[string]$ScopeClippyPackages = "workspace"', text)
        self.assertIn('-ScopeFault, -ScopeNoDefault, -ScopeSignHttps, and -ScopeClippyPackages require -CiStatic.', text)

    def test_check_scripts_omit_hosted_client_and_reuse_default_workspace_e5_evidence(self) -> None:
        sh_text = CHECK_SH.read_text(encoding="utf-8")
        ps1_text = CHECK_PS1.read_text(encoding="utf-8")
        for token in ("-p pqvcs-hosted-client --lib", "run_hosted_client_lib_tests_rc"):
            self.assertNotIn(token, sh_text)
        for token in ("-p pqvcs-hosted-client --lib", "HostedClientTests", "Invoke-HostedClientLibTests"):
            self.assertNotIn(token, ps1_text)
        self.assertIn("PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR=", sh_text)
        self.assertIn('pqvcs-e5-test-adapter -- --from-evidence "$e5_evidence_dir/default-workspace-list.json" "$e5_evidence_dir/default-workspace-execution.jsonl"', sh_text)
        self.assertIn("$env:PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR", ps1_text)
        self.assertIn("pqvcs-e5-test-adapter -- --from-evidence $e5ListPath $e5ExecutionPath", ps1_text)

    def test_check_sh_compile_only_fault_injection_scopes_to_pqvcs_cli_fault_integration(self) -> None:
        text = CHECK_SH.read_text(encoding="utf-8")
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
            CHECK_SH.read_text(encoding="utf-8"),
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
        text = CHECK_PS1.read_text(encoding="utf-8")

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
        for script_path in (CHECK_SH, CHECK_PS1):
            text = script_path.read_text(encoding="utf-8")
            self.assertIn("scripts/ci-scope-graph.py --repo-root . --worker-plan", text)
            self.assertNotIn('spec_from_file_location("ci_scope_graph"', text)

    def test_check_scripts_do_not_inject_ord_build_commit_for_clippy_invocations(self) -> None:
        sh_lines = [
            line
            for line in CHECK_SH.read_text(encoding="utf-8").splitlines()
            if "cargo clippy " in line and "printf " not in line and not line.lstrip().startswith("#")
        ]
        self.assertEqual(len(sh_lines), 15, sh_lines)
        for line in sh_lines:
            self.assertNotIn("ORD_BUILD_COMMIT", line)
            self.assertIn('env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy ', line)

        ps1_text = CHECK_PS1.read_text(encoding="utf-8")
        wrapper_block = _extract_block(
            ps1_text,
            "    function Invoke-WithoutRustcWrapper([scriptblock]$cmd) {",
            "    function Record-CargoJsonUnits(",
        )
        self.assertNotIn("ORD_BUILD_COMMIT", wrapper_block)
        self.assertIn('$env:RUSTC_WRAPPER = ""; $env:CARGO_BUILD_RUSTC_WRAPPER = ""', wrapper_block)

    def test_local_full_modes_have_automation_and_static_guard_unit_test_parity(self) -> None:
        sh_text = CHECK_SH.read_text(encoding="utf-8")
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
            'scripts/check-wildcard-reexports.py --check-slack --receipt-path "$local_static_wildcard_receipt"',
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

        ps1_text = CHECK_PS1.read_text(encoding="utf-8")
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
            '"scripts/check-wildcard-reexports.py", "--check-slack", "--receipt-path", $localStaticWildcardReceiptPath',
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
            "### Standalone `ord-tui` and VS Code extension checks",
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
