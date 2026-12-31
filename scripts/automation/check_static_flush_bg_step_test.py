"""Regression tests for flush_bg_step builtin log and rc reading in scripts/check.sh."""

from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path
from scripts.automation.harness_helpers import read_check_sh_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"


def _extract_flush_bg_step() -> str:
    text = read_check_sh_text(CHECK_SH)
    match = re.search(r"(?ms)^flush_bg_step\(\)\s*\{.*?^\}", text)
    if match is None:
        raise AssertionError("flush_bg_step() definition not found in scripts/check.sh")
    return match.group(0)


class CheckShFlushBgStepMixin:
    @unittest.skipIf(os.name == "nt", "scripts/check.sh requires POSIX bash")
    def test_flush_bg_step_reads_logs_and_rc_with_bash_builtins(self) -> None:
        fn_src = _extract_flush_bg_step()
        self.assertNotIn("cat ", fn_src, f"flush_bg_step must not fork cat:\n{fn_src}")

        cases: list[tuple[str, str | None, str | None, int, str]] = [
            ("missing-log", None, "0\n", 0, ""),
            ("empty-log", "", "0\n", 0, ""),
            (
                "spaces-and-backslashes",
                "  leading spaces  \n\t\\n\\t\\\\raw\\path\n",
                "0\n",
                0,
                "  leading spaces  \n\t\\n\\t\\\\raw\\path\n",
            ),
            ("trailing-blank-lines", "first\n\n\n", "0\n", 0, "first\n\n\n"),
            ("only-newline", "\n", "0\n", 0, "\n"),
            ("single-line-no-newline", "no-trailing-newline", "0\n", 0, "no-trailing-newline"),
            (
                "multi-line-no-newline",
                "  line 1 \\\\ keep\n  line 2 no nl",
                "0\n",
                0,
                "  line 1 \\\\ keep\n  line 2 no nl",
            ),
            ("missing-rc", "some output\n", None, 1, "some output\n"),
            ("empty-rc", "empty rc log\n", "", 1, "empty rc log\n"),
            ("malformed-rc", "bad rc log\n", "not-a-number\n", 1, "bad rc log\n"),
            ("nonzero-rc", "failure detail\n", "42\n", 42, "failure detail\n"),
            ("nonzero-rc-no-newline", "detail without nl", "7", 7, "detail without nl"),
        ]

        work_dir = self.tmp_root / "flush-bg-step"
        work_dir.mkdir(parents=True, exist_ok=True)
        harness = f"set -euo pipefail\n{fn_src}\nPATH=''\nflush_bg_step \"$1\" \"$2\"\n"

        for label, log_content, rc_content, expected_rc, expected_body in cases:
            with self.subTest(case=label):
                prefix = work_dir / label
                if log_content is not None:
                    Path(f"{prefix}.log").write_text(log_content, encoding="utf-8", newline="")
                if rc_content is not None:
                    Path(f"{prefix}.rc").write_text(rc_content, encoding="utf-8", newline="")

                proc = subprocess.run(
                    ["bash", "-c", harness, "--", f"step-{label}", str(prefix)],
                    cwd=work_dir,
                    capture_output=True,
                    text=True,
                )
                expected_stdout = f"\033[36m==> step-{label}\033[0m\n{expected_body}"
                if expected_rc != 0:
                    expected_stdout += f"\033[31mFAILED: step-{label}\033[0m\n"

                self.assertEqual(proc.returncode, expected_rc, proc.stdout + proc.stderr)
                self.assertEqual(proc.stdout, expected_stdout)
                self.assertEqual(proc.stderr, "")
