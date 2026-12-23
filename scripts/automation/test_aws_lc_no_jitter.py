"""Tests for AWS_LC_SYS_NO_JITTER_ENTROPY defaults in cargo-env.sh and CI."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def shell_path(path: Path) -> str:
    return str(path).replace("\\", "/")


class AwsLcNoJitterConfigTest(unittest.TestCase):
    @unittest.skipUnless(
        shutil.which("sh"),
        "cargo-env regression tests need sh",
    )
    def test_cargo_env_exports_aws_lc_no_jitter_default_and_respects_overrides(self) -> None:
        sh = shutil.which("sh")
        assert sh is not None
        cargo_env = ROOT / "scripts" / "cargo-env.sh"
        cmd = (
            "set -eu\n"
            f'. "{shell_path(cargo_env)}"\n'
            'printf "JITTER=%s\\n" "${AWS_LC_SYS_NO_JITTER_ENTROPY-<unset>}"\n'
            "if command -v _cargo_env_mold_link_works >/dev/null 2>&1; then\n"
            "  printf 'LEAKED_FN=_cargo_env_mold_link_works\\n'\n"
            "fi\n"
            "printf '===VARS===\\n'\n"
            "set\n"
        )

        def run_case(preset: str | None) -> str | None:
            env = os.environ.copy()
            if preset is None:
                env.pop("AWS_LC_SYS_NO_JITTER_ENTROPY", None)
            else:
                env["AWS_LC_SYS_NO_JITTER_ENTROPY"] = preset
            res = subprocess.run(
                [sh, "-c", cmd],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            header, _, vars_dump = res.stdout.partition("===VARS===\n")
            jitter = None
            for line in header.splitlines():
                if line.startswith("JITTER="):
                    jitter = line.split("=", 1)[1]
                self.assertFalse(
                    line.startswith("LEAKED_FN="),
                    f"leaked helper function: {line}",
                )
            leaked_vars = [
                line.split("=", 1)[0]
                for line in vars_dump.splitlines()
                if line.startswith("_cargo_env_")
            ]
            self.assertEqual(leaked_vars, [], f"leaked temporary variables: {leaked_vars}")
            return jitter

        self.assertEqual(run_case(None), "1")
        self.assertEqual(run_case(""), "1")
        self.assertEqual(run_case("0"), "0")
        self.assertEqual(run_case("false"), "false")

    def test_check_workflow_sets_aws_lc_no_jitter_only_in_workspace_compile_jobs(self) -> None:
        workflow_text = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        compile_jobs = (
            "linux_build",
            "linux_static",
            "linux_secondary",
            "windows_build",
            "windows_static",
            "windows_secondary",
            "macos",
        )
        for job_name in compile_jobs:
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                env_match = re.search(
                    r"^    env:\n((?:      [^\n]*\n)*)",
                    job_match.group(1),
                    flags=re.MULTILINE,
                )
                self.assertIsNotNone(env_match, f"missing env block in job {job_name}")
                assert env_match is not None
                env_lines = {line.strip() for line in env_match.group(1).splitlines()}
                self.assertIn('AWS_LC_SYS_NO_JITTER_ENTROPY: "1"', env_lines)

        sign_action_match = re.search(
            r"^  linux_sign_action:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(sign_action_match, "missing linux_sign_action in check.yml")
        assert sign_action_match is not None
        self.assertNotIn("AWS_LC_SYS_NO_JITTER_ENTROPY", sign_action_match.group(1))


if __name__ == "__main__":
    unittest.main()
