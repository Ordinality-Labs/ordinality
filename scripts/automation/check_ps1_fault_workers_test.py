import json
import os
import shutil
import subprocess
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import write_stub_binary as _write_stub_binary, read_check_ps1_text
except ModuleNotFoundError:
    from harness_helpers import write_stub_binary as _write_stub_binary, read_check_ps1_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckPs1FaultWorkersMixin:
    def test_check_ps1_fault_and_shard_worker_policy_preserves_overrides(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn("function Resolve-OrdTestWorkers", text)
        self.assertIn(
            '$faultTestWorkers = Resolve-OrdTestWorkers -DefaultWorkers "2" -CurrentValue $originalOrdTestWorkers',
            text,
        )
        self.assertIn(
            '$shardTestWorkers = Resolve-OrdTestWorkers -DefaultWorkers "1" -CurrentValue $originalOrdTestWorkers',
            text,
        )
        self.assertNotIn('$env:ORD_TEST_WORKERS = "1"', text)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_fault_lane_defaults_to_two_workers_and_preserves_caller_override(self) -> None:
        bin_dir = self.tmp_root / "fault-bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "fault-env.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({
                    "args": args,
                    "ord_test_workers": os.environ.get("ORD_TEST_WORKERS"),
                }) + "\\n")
            if len(args) >= 2 and args[0] == "nextest" and args[1] == "run":
                print("Summary [ 0.010s] 1 test run: 1 passed, 0 skipped")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        def run_fault(override: str | None) -> list[dict[str, object]]:
            if log_path.exists():
                log_path.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_CARGO_LOG"] = str(log_path)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            if override is None:
                env.pop("ORD_TEST_WORKERS", None)
            else:
                env["ORD_TEST_WORKERS"] = override
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), "-CiLane", "FaultTests"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            return [
                json.loads(line)
                for line in log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]

        default_runs = [
            rec for rec in run_fault(None) if rec["args"][:2] == ["nextest", "run"]
        ]
        self.assertEqual(len(default_runs), 1, default_runs)
        self.assertEqual(default_runs[0]["ord_test_workers"], "2")

        override_runs = [
            rec for rec in run_fault("4") if rec["args"][:2] == ["nextest", "run"]
        ]
        self.assertEqual(len(override_runs), 1, override_runs)
        self.assertEqual(override_runs[0]["ord_test_workers"], "4")

    def test_check_ps1_no_fsync_policy_defaults_pr_core_and_no_default_and_clears_fault(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)

        pr_core_start = text.index("} elseif ($CiPrCore) {")
        ci_lane_start = text.index('} elseif ($CiLane -ne "") {', pr_core_start)
        no_default_start = text.index('if (Test-StepEnabled "NoDefaultTests") {', ci_lane_start)
        fault_start = text.index('if (Test-StepEnabled "FaultTests") {', no_default_start)
        ci_shard_start = text.index("} elseif ($CiShard -ne 0) {", fault_start)

        pr_core_block = text[pr_core_start:ci_lane_start]
        no_default_block = text[no_default_start:fault_start]
        fault_block = text[fault_start:ci_shard_start]

        for label, block in (("CiPrCore", pr_core_block), ("NoDefaultTests", no_default_block)):
            self.assertIn("$hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC", block, label)
            self.assertIn("$originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC", block, label)
            self.assertIn('if (-not $hadOrdTestNoFsync) { $env:ORD_TEST_NO_FSYNC = "1" }', block, label)
            self.assertIn("finally {", block, label)
            self.assertIn("$env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync", block, label)
            self.assertIn("Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue", block, label)

        self.assertIn("$hadOrdTestNoFsync = Test-Path Env:ORD_TEST_NO_FSYNC", fault_block)
        self.assertIn("$originalOrdTestNoFsync = $env:ORD_TEST_NO_FSYNC", fault_block)
        self.assertIn("Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue", fault_block)
        self.assertIn("$env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsync", fault_block)
        self.assertNotIn('$env:ORD_TEST_NO_FSYNC = "1"', fault_block)

    @unittest.skipUnless(
        shutil.which("pwsh"),
        "pwsh is required to execute scripts/check.ps1",
    )
    def test_no_fsync_defaults_and_overrides_across_pr_core_no_default_and_fault_lanes(self) -> None:
        bin_dir = self.tmp_root / "no-fsync-bin"
        bin_dir.mkdir()
        log_path = self.tmp_root / "no-fsync-env.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path

            args = sys.argv[1:]
            log_file = Path(os.environ["STUB_CARGO_LOG"])
            with log_file.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({
                    "args": args,
                    "ord_test_no_fsync": os.environ.get("ORD_TEST_NO_FSYNC"),
                }) + "\\n")
            if len(args) >= 2 and args[0] == "nextest" and args[1] == "run":
                print("Summary [ 0.010s] 1 test run: 1 passed, 0 skipped")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        _write_stub_binary(bin_dir, "cargo-nextest", "raise SystemExit(0)\n")

        def run_mode(ps1_args: list[str], no_fsync_env: str | None) -> list[dict[str, object]]:
            if log_path.exists():
                log_path.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_CARGO_LOG"] = str(log_path)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            if no_fsync_env is None:
                env.pop("ORD_TEST_NO_FSYNC", None)
            else:
                env["ORD_TEST_NO_FSYNC"] = no_fsync_env
            proc = subprocess.run(
                ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), *ps1_args],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            return [
                rec
                for rec in (
                    json.loads(line)
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                )
                if rec["args"][:2] == ["nextest", "run"]
            ]

        pr_core_default = run_mode(["-CiPrCore"], None)
        self.assertEqual(len(pr_core_default), 1, pr_core_default)
        self.assertEqual(pr_core_default[0]["ord_test_no_fsync"], "1")

        pr_core_override = run_mode(["-CiPrCore"], "0")
        self.assertEqual(len(pr_core_override), 1, pr_core_override)
        self.assertEqual(pr_core_override[0]["ord_test_no_fsync"], "0")

        no_default_default = run_mode(["-CiLane", "NoDefaultTests"], None)
        self.assertEqual(len(no_default_default), 2, no_default_default)
        self.assertEqual([r["ord_test_no_fsync"] for r in no_default_default], ["1", "1"])

        no_default_override = run_mode(["-CiLane", "NoDefaultTests"], "0")
        self.assertEqual(len(no_default_override), 2, no_default_override)
        self.assertEqual([r["ord_test_no_fsync"] for r in no_default_override], ["0", "0"])

        fault_inherited = run_mode(["-CiLane", "FaultTests"], "1")
        self.assertEqual(len(fault_inherited), 1, fault_inherited)
        self.assertIsNone(fault_inherited[0]["ord_test_no_fsync"])

    def test_check_ps1_wires_static_prototype_checks(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn('CliContractAudit = "static"', text)
        self.assertIn('PrototypeAudit = "static"', text)
        self.assertIn('PrototypeAuditTests = "static"', text)
        self.assertIn('PrototypeCssAuditTests = "static"', text)
        self.assertIn('PrototypeJsonEnvelopeAuditTests = "static"', text)

        # Local static steps entries (OS-independent Python checks run on Linux in CI)
        self.assertIn('if (Test-StepEnabled "CliContractAudit") {', text)
        self.assertIn('if (Test-StepEnabled "PrototypeAuditTests") {', text)
        self.assertIn('if (Test-StepEnabled "PrototypeCssAuditTests") {', text)
        self.assertIn('if (Test-StepEnabled "PrototypeJsonEnvelopeAuditTests") {', text)
        self.assertIn(
            '$localStaticSteps.Add(@{ Name = "CLI contract audit"; Key = "cli_contract_audit"; Weight = 1; Args = @("scripts/cli_contract_audit.py") })',
            text,
        )
        self.assertIn(
            '$localStaticSteps.Add(@{ Name = "prototype suite audit"; Key = "prototype_audit"; Weight = 1; Args = @("docs/prototypes/prototype_audit.py", "--json") })',
            text,
        )
        self.assertIn(
            '$localStaticSteps.Add(@{ Name = "prototype audit unit tests"; Key = "prototype_audit_tests"; Weight = 6; Args = @("-m", "unittest", "docs/prototypes/test_prototype_audit.py") })',
            text,
        )
        self.assertIn(
            '$localStaticSteps.Add(@{ Name = "prototype CSS audit unit tests"; Key = "prototype_css_audit_tests"; Weight = 8; Args = @("-m", "unittest", "docs/prototypes/test_prototype_css_audit.py") })',
            text,
        )
        self.assertIn(
            '$localStaticSteps.Add(@{ Name = "prototype JSON envelope audit unit tests"; Key = "prototype_json_envelope_audit_tests"; Weight = 2; Args = @("-m", "unittest", "docs/prototypes/test_prototype_json_envelope_audit.py") })',
            text,
        )
