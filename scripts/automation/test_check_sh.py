"""Contract tests for scripts/check.sh --ci-static and local full-suite parity."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"


def _extract_ci_static_block(text: str) -> str:
    start = text.index('if [[ -n "$ci_static" ]]; then')
    end = text.index('if [[ -n "$ci_lane" ]]; then', start)
    return text[start:end]


def _extract_local_tail_block(text: str) -> str:
    start = text.index('local_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"')
    return text[start:]


def _strip_shell_comments(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )


class CheckShStaticContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sh_text = CHECK_SH.read_text(encoding="utf-8")
        self.ci_static = _extract_ci_static_block(self.sh_text)
        self.ci_static_code = _strip_shell_comments(self.ci_static)
        self.local_tail = _extract_local_tail_block(self.sh_text)

    def test_ci_static_prebuilds_m4_boundary_before_launching_workers(self) -> None:
        prebuild = (
            'step "cargo build (aws_lc_primitive_boundary)" '
            'cargo build --locked -q -p pqvcs-server-sim --example aws_lc_primitive_boundary'
        )
        self.assertIn(prebuild, self.ci_static_code)
        prebuild_pos = self.ci_static_code.index(prebuild)
        worker_a_pos = self.ci_static_code.index("pid_a=$!")
        worker_b_pos = self.ci_static_code.index("pid_b=$!")
        m4_pos = self.ci_static_code.index('"$static_tmp/conformance_m4"')
        self.assertLess(prebuild_pos, worker_a_pos)
        self.assertLess(prebuild_pos, worker_b_pos)
        self.assertLess(prebuild_pos, m4_pos)

    def test_ci_static_scopes_automation_to_snapshot_and_skips_duplicate_m8_lab(self) -> None:
        self.assertIn(
            '"$python" -m unittest discover -s scripts/automation -p \'test_stitch_snapshot.py\'',
            self.ci_static_code,
        )
        self.assertIn(
            '"$python" scripts/automation/stitch_snapshot.py check',
            self.ci_static_code,
        )
        # Must not duplicate full scripts/automation discovery or scripts/m8-lab in --ci-static.
        self.assertNotRegex(
            self.ci_static_code,
            r'unittest\s+discover\s+-s\s+scripts/automation(?:\s|$)(?!-p\s+\'test_stitch_snapshot\.py\')',
        )
        self.assertNotIn("scripts/m8-lab", self.ci_static_code)
        self.assertNotIn("m8_lab", self.ci_static_code)

    def test_local_full_suite_retains_full_automation_and_m8_lab(self) -> None:
        self.assertIn(
            '"$python" -m unittest discover -s scripts/automation',
            self.local_tail,
        )
        self.assertIn(
            '"$python" -m unittest discover -s scripts/m8-lab -p \'test_*.py\'',
            self.local_tail,
        )
        self.assertIn('flush_bg_step "M8 lab harness unit tests" "$local_tmp/m8_lab"', self.local_tail)
        self.assertIn(
            'flush_bg_step "automation and snapshot contract tests" "$local_tmp/automation_tests"',
            self.local_tail,
        )

    def test_ci_static_worker_b_prefixes_match_flush_steps_and_cleanup(self) -> None:
        launched = set(
            re.findall(r'bg_pool_launch\s+"\$worker_b_jobs"\s+"\$static_tmp/([^"]+)"', self.ci_static_code)
        )
        flushed = set(
            re.findall(r'flush_bg_step\s+"[^"]+"\s+"\$static_tmp/([^"]+)"', self.ci_static_code)
        )
        expected_worker_a_and_onramp = {"fmt", "deny", "onramp_default", "onramp_strict"}
        self.assertEqual(flushed - expected_worker_a_and_onramp, launched)

        # Independent Python suites must run via bounded bg_pool_launch.
        for suite in (
            "conformance_m4",
            "conformance_m5",
            "conformance_m6",
            "conformance_m7",
            "conformance_m8_static",
            "m9_corpus",
            "check_fmt_tests",
            "snapshot_tests",
        ):
            self.assertIn(suite, launched)

        self.assertIn("trap cleanup_ci_static EXIT INT TERM", self.ci_static_code)
        self.assertIn("trap bg_pool_cleanup EXIT INT TERM", self.ci_static_code)


if __name__ == "__main__":
    unittest.main()
