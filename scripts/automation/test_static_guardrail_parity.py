"""Parity guardrails ensuring --ci-static Python checks stay aligned locally and in docs."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

try:
    from scripts.automation.harness_helpers import read_check_ps1_text, read_check_sh_text
except ModuleNotFoundError:
    from harness_helpers import read_check_ps1_text, read_check_sh_text

ROOT = Path(__file__).resolve().parents[2]
CHECK_SH = ROOT / "scripts" / "check.sh"
CHECK_PS1 = ROOT / "scripts" / "check.ps1"
CONVENTIONS_MD = ROOT / "docs" / "agent-context" / "conventions.md"
CONTRIBUTING_MD = ROOT / "CONTRIBUTING.md"

# scripts/check_fmt.py is an internal parallel rustfmt wrapper documented as
# `cargo fmt --all -- --check` in contributor docs.
INTERNAL_WRAPPER_SCRIPTS = frozenset({"scripts/check_fmt.py"})


def _extract_block(text: str, start_marker: str, end_marker: str) -> str:
    start = text.index(start_marker)
    end = text.index(end_marker, start)
    return text[start:end]


def _extract_ci_static_python_guardrails(ci_static_block: str) -> tuple[set[str], set[str]]:
    """Extract direct Python guardrail scripts and unittest targets from --ci-static."""
    direct_scripts = set(
        re.findall(r'"\$python"\s+((?:scripts|docs)/[A-Za-z0-9_./-]+\.py)\b', ci_static_block)
    )

    unittest_targets: set[str] = set()
    for match in re.finditer(r'"\$python"\s+-m\s+unittest\s+([^\n;]+)', ci_static_block):
        segment = match.group(1)
        discover_match = re.search(
            r"discover\s+-s\s+([A-Za-z0-9_./-]+)\s+-p\s+['\"]([^'\"]+)['\"]",
            segment,
        )
        if discover_match:
            suite_dir, pattern = discover_match.group(1), discover_match.group(2)
            if not any(ch in pattern for ch in "*?["):
                unittest_targets.add(f"{suite_dir}/{pattern}")
            continue
        for token in segment.split():
            cleaned = token.strip("'\"")
            if cleaned.endswith(".py") and ("/" in cleaned):
                unittest_targets.add(cleaned)

    return direct_scripts, unittest_targets


class StaticGuardrailParityTest(unittest.TestCase):
    def test_ci_static_python_guardrails_have_local_windows_and_doc_parity(self) -> None:
        sh_text = read_check_sh_text(CHECK_SH)
        ps1_text = read_check_ps1_text(CHECK_PS1)
        conventions_text = CONVENTIONS_MD.read_text(encoding="utf-8")
        contributing_text = CONTRIBUTING_MD.read_text(encoding="utf-8")

        ci_static_block = _extract_block(
            sh_text,
            'if [[ -n "$ci_static" ]]; then',
            'if [[ -n "$ci_lane" ]]; then',
        )
        sh_local_pre_clippy = _extract_block(
            sh_text,
            'local_static_tmp="$(mktemp -d "${local_static_tmp_base%/}/ord-local-static-XXXXXX")"',
            'if [[ "$local_fg_rc" -ne 0 ]]; then',
        )
        sh_local_tail = _extract_block(
            sh_text,
            'local_tmp="$(mktemp -d "${local_tmp_base%/}/ord-local-tail-XXXXXX")"',
            'printf \'\\033[32mAll checks passed.\\033[0m\\n\'',
        )
        sh_local_full = sh_local_pre_clippy + "\n" + sh_local_tail

        ps1_ci_static = _extract_block(
            ps1_text,
            "if ($CiStatic) {\n",
            "if ($Worker) {\n",
        )
        ps1_local_pre_clippy = _extract_block(
            ps1_text,
            '$runFormat = Test-StepEnabled "Format"',
            "function Invoke-BinaryConformanceSuites {",
        )
        ps1_local_tail = _extract_block(
            ps1_text,
            "$localBgTmpDir = $null; $localStaticSteps = [System.Collections.Generic.List[object]]::new();",
            "$hasNextest = [bool](Get-Command cargo-nextest",
        )
        ps1_local_full = ps1_local_pre_clippy + "\n" + ps1_local_tail

        direct_scripts, unittest_targets = _extract_ci_static_python_guardrails(ci_static_block)
        self.assertIn("scripts/update-third-party-notice.py", direct_scripts)
        self.assertIn("scripts/check-python-imports.py", direct_scripts)
        self.assertIn("scripts/test_check_fmt.py", unittest_targets)
        self.assertIn("scripts/test_artifact_schemas.py", unittest_targets)
        self.assertIn("scripts/test_artifact_schemas_batch.py", unittest_targets)

        # Every direct Python guardrail script in --ci-static must be wired into local
        # check.sh, local check.ps1, conventions.md, and CONTRIBUTING.md.
        for script in sorted(direct_scripts):
            with self.subTest(guardrail_script=script):
                self.assertIn(
                    script,
                    sh_local_full,
                    f"scripts/check.sh local full mode is missing --ci-static guardrail `{script}`",
                )
                self.assertIn(
                    script,
                    ps1_local_full,
                    f"scripts/check.ps1 local full mode is missing --ci-static guardrail `{script}`",
                )
                if script in INTERNAL_WRAPPER_SCRIPTS:
                    self.assertIn("cargo fmt --all -- --check", conventions_text)
                    self.assertIn("cargo fmt --all -- --check", contributing_text)
                else:
                    self.assertIn(
                        f"python3 {script}",
                        conventions_text,
                        f"docs/agent-context/conventions.md is missing `python3 {script}`",
                    )
                    self.assertIn(
                        f"python3 {script}",
                        contributing_text,
                        f"CONTRIBUTING.md is missing `python3 {script}`",
                    )

        # Every direct unittest target in --ci-static must be wired into local check.sh,
        # local check.ps1, conventions.md, and CONTRIBUTING.md.
        for test_target in sorted(unittest_targets):
            with self.subTest(unittest_target=test_target):
                if test_target == "scripts/test_doc_honesty.py":
                    self.assertIn("test_doc_honesty.py", sh_local_full)
                    self.assertIn("test_doc_honesty.py", ps1_local_full)
                    self.assertIn("test_doc_honesty.py", conventions_text)
                    self.assertIn("test_doc_honesty.py", contributing_text)
                else:
                    self.assertIn(
                        test_target,
                        sh_local_full,
                        f"scripts/check.sh local full mode is missing --ci-static test `{test_target}`",
                    )
                    self.assertIn(
                        test_target,
                        ps1_local_full,
                        f"scripts/check.ps1 local full mode is missing --ci-static test `{test_target}`",
                    )
                    self.assertIn(
                        test_target,
                        conventions_text,
                        f"docs/agent-context/conventions.md is missing `{test_target}`",
                    )
                    self.assertIn(
                        test_target,
                        contributing_text,
                        f"CONTRIBUTING.md is missing `{test_target}`",
                    )

        # Third-party NOTICE freshness is OS-independent and owned by linux_static;
        # Windows -CiStatic omits it while local check.ps1 still enforces it above.
        self.assertNotIn('Test-StepEnabled "ThirdPartyNotice"', ps1_ci_static)
        self.assertNotIn("scripts/update-third-party-notice.py --check", ps1_ci_static)

        # Conventions and CONTRIBUTING docs must list the notice, artifact schema, and format-helper checks.
        for required_cmd in (
            "python3 scripts/update-third-party-notice.py --check",
            "python3 -m unittest scripts/test_artifact_schemas.py scripts/test_artifact_schemas_batch.py",
            "python3 -m unittest scripts/test_check_fmt.py",
        ):
            with self.subTest(doc_cmd=required_cmd):
                self.assertIn(required_cmd, conventions_text)
                self.assertIn(required_cmd, contributing_text)


if __name__ == "__main__":
    unittest.main()
