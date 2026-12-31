"""Tests for scripts/update-third-party-notice.py --check wiring in scripts/check.ps1."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import (
        read_check_ps1_text,
        write_stub_binary as _write_stub_binary,
    )
except ModuleNotFoundError:
    from harness_helpers import (
        read_check_ps1_text,
        write_stub_binary as _write_stub_binary,
    )

ROOT = Path(__file__).resolve().parents[2]
CHECK_PS1 = ROOT / "scripts" / "check.ps1"


class CheckPs1NoticeParityMixin:
    def test_check_ps1_wires_third_party_notice_check_in_ci_static_and_local_full(self) -> None:
        text = read_check_ps1_text(CHECK_PS1)
        self.assertIn('ThirdPartyNotice = "static"', text)

        ci_static_start = text.index("if ($CiStatic) {\n")
        ci_static_end = text.index("if ($Worker) {\n", ci_static_start)
        ci_static_block = text[ci_static_start:ci_static_end]
        self.assertIn('Test-StepEnabled "ThirdPartyNotice"', ci_static_block)
        self.assertIn("scripts/update-third-party-notice.py --check", ci_static_block)

        local_start = text.index('$runFormat = Test-StepEnabled "Format"')
        local_end = text.index("function Invoke-BinaryConformanceSuites {", local_start)
        local_block = text[local_start:local_end]
        self.assertIn('$runThirdPartyNotice = Test-StepEnabled "ThirdPartyNotice"', local_block)
        self.assertIn('"third-party NOTICE freshness"', local_block)
        self.assertIn('"scripts/update-third-party-notice.py", "--check"', local_block)

    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute scripts/check.ps1")
    def test_ci_static_executes_and_fails_on_stale_third_party_notice(self) -> None:
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        py_log = self.tmp_root / "notice-py-invocations.jsonl"
        cargo_stub = textwrap.dedent(
            """\
            import sys
            if sys.argv[1:2] == ["test"]:
                print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "cargo", cargo_stub)
        python_stub = textwrap.dedent(
            """\
            import json, os, sys
            from pathlib import Path
            args = sys.argv[1:]
            with Path(os.environ["STUB_PY_LOG"]).open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(args) + "\\n")
            if os.environ.get("STUB_FAIL_NOTICE") == "1" and "scripts/update-third-party-notice.py" in args:
                print("NOTICE is stale; run scripts/update-third-party-notice.py", file=sys.stderr)
                raise SystemExit(1)
            print("NOTICE is up to date")
            raise SystemExit(0)
            """
        )
        _write_stub_binary(bin_dir, "python3", python_stub)
        _write_stub_binary(bin_dir, "python", python_stub)

        def run_ci_static(fail_notice: bool) -> subprocess.CompletedProcess[str]:
            if py_log.exists():
                py_log.unlink()
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
            env["STUB_CARGO_LOG"] = str(self.tmp_root / "notice-cargo.jsonl")
            env["STUB_PY_LOG"] = str(py_log)
            env["RUSTC_WRAPPER"] = ""
            env.pop("CI", None)
            if fail_notice:
                env["STUB_FAIL_NOTICE"] = "1"
            else:
                env.pop("STUB_FAIL_NOTICE", None)
            return subprocess.run(
                ["pwsh", "-NoProfile", "-File", str(CHECK_PS1), "-CiStatic"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
            )

        ok_proc = run_ci_static(fail_notice=False)
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertIn("third-party NOTICE freshness", ok_proc.stdout)
        py_calls = [json.loads(line) for line in py_log.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(py_calls, [["scripts/update-third-party-notice.py", "--check"]])

        fail_proc = run_ci_static(fail_notice=True)
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("FAILED: third-party NOTICE freshness", fail_proc.stdout + fail_proc.stderr)
