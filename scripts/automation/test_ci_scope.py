import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CODEQL_WORKFLOW = ROOT / ".github" / "workflows" / "codeql.yml"
CODEQL_CONFIG = ROOT / ".github" / "codeql" / "codeql-config.yml"
ZERO_OID = "0" * 40


def write_executable(path: Path, content: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmp_root = Path(self.tmp.name)

    def run_classify_stdin(
        self,
        paths: str,
        mode: str | None = None,
        include_metadata: bool = False,
    ) -> dict[str, str]:
        cmd = ["bash", str(SCRIPT)]
        if mode is not None:
            cmd.extend(["--mode", mode])
        cmd.append("--classify-stdin")
        result = subprocess.run(
            cmd,
            input=paths,
            capture_output=True,
            text=True,
            check=True,
        )
        parsed = parse_kv(result.stdout)
        if include_metadata:
            return parsed
        return {
            key: value
            for key, value in parsed.items()
            if key in {"rust", "linux_rust", "windows_rust", "deps", "actions", "action_pins", "automation"}
        }

    def run_gha_mode(
        self,
        cwd: Path,
        env_overrides: dict[str, str],
        mode: str = "codeql",
        include_metadata: bool = False,
    ) -> dict[str, str]:
        output_file = self.tmp_root / f"github_output_{len(list(self.tmp_root.iterdir()))}.txt"
        output_file.write_text("", encoding="utf-8")
        env = os.environ.copy()
        env["GITHUB_OUTPUT"] = str(output_file)
        env.update(env_overrides)
        result = subprocess.run(
            ["bash", str(SCRIPT), "--mode", mode],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        parsed = parse_kv(output_file.read_text(encoding="utf-8"))
        if include_metadata:
            return parsed
        return {
            key: value
            for key, value in parsed.items()
            if key in {"rust", "linux_rust", "windows_rust", "deps", "actions", "action_pins", "automation"}
        }

    def test_classify_stdin_emits_tier_and_affected_crates(self) -> None:
        scoped_crate = self.run_classify_stdin(
            "crates/pqvcs-cli/src/main.rs\n", mode="check", include_metadata=True
        )
        self.assertEqual(scoped_crate["tier"], "crate-local")
        self.assertEqual(scoped_crate["affected_crates"], "pqvcs-cli")

        high_risk_crate = self.run_classify_stdin(
            "crates/pqvcs-kernel/src/lib.rs\n", mode="check", include_metadata=True
        )
        self.assertEqual(high_risk_crate["tier"], "high-risk-core")
        self.assertEqual(high_risk_crate["affected_crates"], "pqvcs-kernel")

        docs = self.run_classify_stdin(
            "README.md\n", mode="check", include_metadata=True
        )
        self.assertEqual(docs["tier"], "docs")
        self.assertEqual(docs["affected_crates"], "")

    def init_repo(self) -> tuple[Path, str]:
        repo = self.tmp_root / "repo"
        repo.mkdir()
        git(repo, "init")
        git(repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(repo, "config", "user.name", "Scope Test")
        git(repo, "config", "user.email", "scope-test@example.invalid")
        git(repo, "config", "commit.gpgsign", "false")
        (repo / "README.md").write_text("init\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "initial")
        return repo, git(repo, "rev-parse", "HEAD")

    def test_classify_stdin_empty_diff_fails_open(self) -> None:
        expected = {
            "rust": "true",
            "linux_rust": "true",
            "windows_rust": "true",
            "deps": "true",
            "actions": "true",
            "action_pins": "true",
            "automation": "true",
        }
        for mode in ("check", "codeql"):
            with self.subTest(mode=mode):
                self.assertEqual(self.run_classify_stdin("", mode=mode), expected)
                self.assertEqual(self.run_classify_stdin("\n  \n", mode=mode), expected)

    def test_classify_stdin_codeql_workflow_edit_fails_open(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/codeql.yml\n", mode="codeql"),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "deps": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "true",
            },
        )

    def test_classify_stdin_codeql_config_triggers_rust(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/codeql/codeql-config.yml\n", mode="codeql"),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "true",
            },
        )

    def test_classify_stdin_scripts_in_codeql_and_check_modes(self) -> None:
        for path, expected_check_rust, expected_linux, expected_windows, expected_automation in (
            ("scripts/check.ps1", "true", "false", "true", "false"),
            ("scripts/check.sh", "true", "true", "false", "false"),
            ("scripts/ci-scope.sh", "false", "false", "false", "true"),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": expected_check_rust,
                        "linux_rust": expected_linux,
                        "windows_rust": expected_windows,
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                    },
                )

        for rust_script_path in (
            "scripts/helper.rs",
            "scripts/nested/tool.rs",
        ):
            with self.subTest(path=rust_script_path):
                self.assertEqual(
                    self.run_classify_stdin(f"{rust_script_path}\n", mode="codeql"),
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                    },
                )

    def test_classify_stdin_non_rust_workflow_and_docs(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="codeql"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "true",
                "actions": "true",
                "action_pins": "true",
                "automation": "true",
            },
        )
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check"),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "deps": "true",
                "actions": "true",
                "action_pins": "true",
                "automation": "true",
            },
        )
        self.assertEqual(
            self.run_classify_stdin("actions/sign/action.yml\n", mode="codeql"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "false",
            },
        )
        self.assertEqual(
            self.run_classify_stdin("docs/architecture.md\nREADME.md\n", mode="codeql"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
            },
        )

    def test_classify_stdin_action_pins_and_automation_paths(self) -> None:
        for path, expected_automation in (
            (".github/workflows/privacy-guard.yml", "true"),
            ("actions/sign/action.yml", "false"),
            ("actions/custom/action.yaml", "false"),
            ("scripts/check-action-pins.py", "true"),
        ):
            with self.subTest(action_pin_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["action_pins"], "true")
                self.assertEqual(out["automation"], expected_automation)

        for path in (
            "scripts/automation/test_githooks.py",
            ".githooks/pre-commit",
            ".githooks/pre-push",
            "scripts/ci-scope.sh",
        ):
            with self.subTest(automation_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["action_pins"], "false")
                self.assertEqual(out["automation"], "true")

        for path, expected_check_rust in (
            ("scripts/prune-gha-target-caches.py", "false"),
            ("scripts/prune-target-cache.py", "true"),
            ("scripts/restore-git-mtime.py", "false"),
        ):
            with self.subTest(cache_or_mtime_script=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": expected_check_rust,
                        "linux_rust": expected_check_rust,
                        "windows_rust": expected_check_rust,
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "true",
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "true",
                    },
                )

        self.assertEqual(
            self.run_classify_stdin(
                "scripts/restore-git-mtime.py\nREADME.md\n", mode="check"
            ),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "true",
            },
        )

        workflow_only = self.run_classify_stdin(
            ".github/workflows/privacy-guard.yml\n", mode="check"
        )
        self.assertEqual(workflow_only["rust"], "false")
        self.assertEqual(workflow_only["linux_rust"], "false")
        self.assertEqual(workflow_only["windows_rust"], "false")
        self.assertEqual(workflow_only["deps"], "false")

        automation_only = self.run_classify_stdin(
            "scripts/automation/test_githooks.py\n", mode="check"
        )
        self.assertEqual(automation_only["rust"], "false")
        self.assertEqual(automation_only["linux_rust"], "false")
        self.assertEqual(automation_only["windows_rust"], "false")
        self.assertEqual(automation_only["deps"], "false")

        for path in (
            "scripts/m8-lab/m8_lab.py",
            "scripts/m8-lab/test_m8_lab.py",
        ):
            for mode in ("check", "codeql"):
                with self.subTest(m8_lab_path=path, mode=mode):
                    self.assertEqual(
                        self.run_classify_stdin(f"{path}\n", mode=mode),
                        {
                            "rust": "false",
                            "linux_rust": "false",
                            "windows_rust": "false",
                            "deps": "false",
                            "actions": "false",
                            "action_pins": "false",
                            "automation": "true",
                        },
                    )

        for path in (
            "scripts/ci-runner/Containerfile",
            "scripts/ci-runner/entrypoint.sh",
            "scripts/ci-runner/run.sh",
            "scripts/ci-runner/runner_staleness.py",
            "scripts/ci-runner/warm-cache.sh",
        ):
            for mode in ("check", "codeql"):
                with self.subTest(ci_runner_path=path, mode=mode):
                    self.assertEqual(
                        self.run_classify_stdin(f"{path}\n", mode=mode),
                        {
                            "rust": "false",
                            "linux_rust": "false",
                            "windows_rust": "false",
                            "deps": "false",
                            "actions": "false",
                            "action_pins": "false",
                            "automation": "true",
                        },
                    )

    def test_classify_stdin_newly_classified_automation_paths(self) -> None:
        cases = (
            (
                "scripts/diff-pe-summary.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
            ),
            (
                ".mergify.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
            ),
            (
                ".github/workflows/check.yml",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "true",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "true",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
            ),
            (
                ".github/workflows/gitleaks.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
            ),
            (
                ".github/workflows/privacy-guard.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
            ),
            (
                ".github/workflows/codeql.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
            ),
            (
                "scripts/cargo-env.sh",
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
            ),
            (
                "scripts/check-action-pins.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "true",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "true",
                    "automation": "true",
                },
            ),
            (
                ".github/workflows/ruleset-drift.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                },
            ),
            (
                ".github/codeql/codeql-config.yml",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                },
            ),
        )

        for path, expected_check, expected_codeql in cases:
            with self.subTest(path=path, mode="check"):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    expected_check,
                )
            with self.subTest(path=path, mode="codeql"):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    expected_codeql,
                )

        # Unrelated workflows must remain outside the automation allowlist.
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/sample.yml\n", mode="check"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "true",
                "action_pins": "true",
                "automation": "false",
            },
        )

    def test_classify_stdin_excluded_non_rust_paths_in_check_mode(self) -> None:
        excluded_cases = (
            (".githooks/pre-commit", "false", "false", "true"),
            (".githooks/pre-push", "false", "false", "true"),
            (".github/dependabot.yml", "false", "false", "false"),
            (".github/hooks/example.sh", "false", "false", "false"),
            (".github/codeql/codeql-config.yml", "false", "false", "true"),
            (".gitleaks.toml", "false", "false", "false"),
            ("sidecars/sentry-telemetry/src/main.rs", "false", "false", "false"),
            ("sidecars/sentry-telemetry/Cargo.toml", "true", "false", "false"),
            ("scripts/check-action-pins.py", "false", "true", "true"),
            ("scripts/diff-pe-summary.py", "false", "false", "true"),
            ("scripts/install-hooks.ps1", "false", "false", "false"),
            ("scripts/install-hooks.sh", "false", "false", "false"),
            ("scripts/privacy-guard.py", "false", "false", "true"),
            ("scripts/prune-gha-target-caches.py", "false", "false", "true"),
            ("scripts/restore-git-mtime.py", "false", "false", "true"),
            ("scripts/update-third-party-notice.py", "false", "false", "false"),
        )
        for path, expected_deps, expected_pins, expected_automation in excluded_cases:
            with self.subTest(path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": expected_deps,
                        "actions": "false",
                        "action_pins": expected_pins,
                        "automation": expected_automation,
                    },
                )

        # CodeQL mode must continue analyzing sidecar and CodeQL config paths.
        for path in (
            "sidecars/sentry-telemetry/src/main.rs",
            ".github/codeql/codeql-config.yml",
        ):
            with self.subTest(codeql_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="codeql")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["linux_rust"], "true")
                self.assertEqual(out["windows_rust"], "true")

    def test_classify_stdin_os_scoped_scripts_and_mixed_diffs(self) -> None:
        linux_only_paths = (
            ("scripts/check.sh", "false"),
            ("scripts/cargo-env.sh", "true"),
            ("scripts/sccache-probe.sh", "false"),
        )
        for path, expected_automation in linux_only_paths:
            with self.subTest(linux_only=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                    },
                )

        self.assertEqual(
            self.run_classify_stdin("scripts/check.ps1\n", mode="check"),
            {
                "rust": "true",
                "linux_rust": "false",
                "windows_rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
            },
        )

        # Mixed Linux + Windows diff sets both OS flags and rust=true.
        self.assertEqual(
            self.run_classify_stdin(
                "scripts/check.sh\nscripts/check.ps1\n", mode="check"
            ),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
            },
        )

        # Shared runtime scripts and unknown files fail open to both OSes.
        for path, expected_automation in (
            ("scripts/prune-target-cache.py", "true"),
            ("scripts/unclassified-new-helper.sh", "false"),
        ):
            with self.subTest(both_os=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": expected_automation,
                    },
                )

    def test_classify_stdin_check_mode_tightened_exclusions_and_policy_scope(self) -> None:
        excluded_automation_paths = (
            ".githooks/pre-commit",
            ".githooks/pre-push",
            "scripts/ci-scope.sh",
            "scripts/privacy-guard.py",
            "scripts/check-action-pins.py",
            ".github/codeql/codeql-config.yml",
        )
        for path in excluded_automation_paths:
            with self.subTest(excluded_automation_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["windows_rust"], "false")
                self.assertEqual(out["deps"], "false")
                self.assertEqual(out["automation"], "true")

        excluded_non_rust_paths = (
            "scripts/install-hooks.sh",
            "scripts/install-hooks.ps1",
            "scripts/install-ord.sh",
            "scripts/m5-demo-contract.sh",
            "scripts/m5-handoff.ps1",
            "scripts/m6-local-baseline.sh",
            "scripts/m7-qualify.py",
            "scripts/m7_incident_contract.py",
            "scripts/m8-check.py",
            "scripts/m8_matrix.py",
            "scripts/qualify_common.py",
            "scripts/experiment-2.sh",
            "scripts/experiment-2/selftest.sh",
            "scripts/evidence-gate.sh",
            "scripts/final-unresolved-items-register.ps1",
            "scripts/independent-acceptance.sh",
            "scripts/onramp-action-test.sh",
            "scripts/public-release-gate.sh",
            "scripts/repro-record.ps1",
            "scripts/update-third-party-notice.py",
            "scripts/verifier-admission-checkpoint.sh",
            ".github/dependabot.yml",
            ".github/hooks/entire.json",
            ".gitleaks.toml",
            "actions/sign/action.yml",
            "actions/sign/run.sh",
        )
        for path in excluded_non_rust_paths:
            with self.subTest(excluded_non_rust_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["windows_rust"], "false")
                self.assertEqual(out["deps"], "false")

        for policy_path in ("deny.toml", "supply-chain/approved-graph.toml"):
            with self.subTest(policy_path=policy_path):
                self.assertEqual(
                    self.run_classify_stdin(f"{policy_path}\n", mode="check"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "true",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                    },
                )

        required_rust_paths = (
            "scripts/check.sh",
            "scripts/check.ps1",
            "scripts/cargo-env.sh",
            "scripts/sccache-probe.sh",
            "scripts/prune-target-cache.py",
            ".github/workflows/check.yml",
            "actions/setup-rust-toolchain/action.yml",
            ".cargo/config.toml",
            ".config/nextest.toml",
            ".gitattributes",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "artifacts/m5-handoff/m5-handoff-packet.schema.json",
            "crates/pqvcs-kernel/src/lib.rs",
            "new-top-level/file.txt",
        )
        for path in required_rust_paths:
            with self.subTest(required_rust_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["rust"], "true")

    def _extract_referenced_repo_paths(self, test_file: Path) -> set[str]:
        tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
        root_names: set[str] = {"ROOT"}
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and "Path(__file__).resolve().parents[2]" in ast.unparse(node.value)
            ):
                root_names.add(node.targets[0].id)

        def eval_root_div(
            node: ast.AST,
            loop_vars: dict[str, list[str]],
        ) -> list[str] | None:
            if isinstance(node, ast.Name) and node.id in root_names:
                return [""]
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                left = eval_root_div(node.left, loop_vars)
                if left is None:
                    return None
                if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
                    rights = [node.right.value]
                elif isinstance(node.right, ast.Name) and node.right.id in loop_vars:
                    rights = loop_vars[node.right.id]
                else:
                    return None
                return [
                    f"{prefix}/{part}" if prefix else part
                    for prefix in left
                    for part in rights
                ]
            return None

        discovered: set[str] = set()

        def visit(node: ast.AST, loop_vars: dict[str, list[str]]) -> None:
            if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                if isinstance(node.iter, (ast.Tuple, ast.List, ast.Set)) and all(
                    isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    for elt in node.iter.elts
                ):
                    next_vars = dict(loop_vars)
                    next_vars[node.target.id] = [
                        elt.value
                        for elt in node.iter.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
                    for child in node.body:
                        visit(child, next_vars)
                    for child in node.orelse:
                        visit(child, loop_vars)
                    return

            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                paths = eval_root_div(node, loop_vars)
                if paths is not None:
                    for rel in paths:
                        normalized = rel.strip("/")
                        if normalized:
                            discovered.add(normalized)
                    return

            for child in ast.iter_child_nodes(node):
                visit(child, loop_vars)

        visit(tree, {})
        return discovered

    def test_automation_suite_referenced_non_rust_paths_classify_as_automation(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        referenced: set[str] = set()
        for test_file in sorted(automation_dir.glob("test_*.py")):
            for rel_path in self._extract_referenced_repo_paths(test_file):
                if rel_path.startswith("crates/") or rel_path.endswith(".rs"):
                    continue
                if (ROOT / rel_path).is_file():
                    referenced.add(rel_path)

        self.assertTrue(referenced, "expected scripts/automation tests to reference repo files")
        for rel_path in sorted(referenced):
            with self.subTest(referenced_path=rel_path):
                out = self.run_classify_stdin(f"{rel_path}\n", mode="check")
                self.assertEqual(
                    out["automation"],
                    "true",
                    f"{rel_path} is referenced by scripts/automation tests but classified automation=false",
                )

    def test_classify_stdin_rust_and_sidecar_paths(self) -> None:
        for path in (
            "crates/pqvcs-kernel/src/lib.rs",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "sidecars/sentry-telemetry/src/main.rs",
            "sidecars/sentry-telemetry/Cargo.lock",
        ):
            with self.subTest(path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="codeql")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["actions"], "false")

    def test_classify_stdin_codeql_ignored_paths_skip_rust_but_keep_check_mode(self) -> None:
        ignored_paths = (
            "crates/pqvcs-cli/tests/integration.rs",
            "crates/pqvcs-kernel/tests/nested/case.rs",
            "crates/pqvcs-server-sim/src/lib.rs",
            "crates/pqvcs-bench/benches/perf.rs",
            "crates/pqvcs-e5-test-adapter/src/main.rs",
            "crates/pqvcs-feature-qualification-adapter/src/main.rs",
            "crates/pqvcs-nextest-adapter-common/src/lib.rs",
            "crates/pqvcs-evidence-gate-adapter/src/main.rs",
        )
        for path in ignored_paths:
            with self.subTest(path=path):
                codeql_out = self.run_classify_stdin(f"{path}\n", mode="codeql")
                self.assertEqual(codeql_out["rust"], "false")
                self.assertEqual(codeql_out["actions"], "false")

                check_out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(check_out["rust"], "true")
                self.assertEqual(check_out["actions"], "false")

    def test_classify_stdin_codeql_nested_src_tests_and_mixed_diffs_trigger_rust(self) -> None:
        for paths in (
            "crates/pqvcs-cli/src/tests/example.rs\n",
            "crates/pqvcs-cli/tests/integration.rs\ncrates/pqvcs-kernel/src/lib.rs\n",
            "crates/pqvcs-evidence-gate-adapter/src/main.rs\nsidecars/sentry-telemetry/src/main.rs\n",
            "crates/pqvcs-nextest-adapter-common/src/lib.rs\ncrates/pqvcs-cli/src/tests/example.rs\n",
        ):
            with self.subTest(paths=paths):
                out = self.run_classify_stdin(paths, mode="codeql")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["actions"], "false")

    def test_schedule_and_workflow_dispatch_fail_open(self) -> None:
        repo, head = self.init_repo()
        for mode in ("check", "codeql"):
            for event in ("schedule", "workflow_dispatch"):
                with self.subTest(mode=mode, event=event):
                    out = self.run_gha_mode(
                        repo,
                        {
                            "EVENT_NAME": event,
                            "BASE_SHA": head,
                            "HEAD_SHA": head,
                        },
                        mode=mode,
                    )
                    self.assertEqual(
                        out,
                        {
                            "rust": "true",
                            "linux_rust": "true",
                            "windows_rust": "true",
                            "actions": "true",
                        },
                    )

    def test_push_zero_before_sha_and_force_push_fail_open(self) -> None:
        repo, base = self.init_repo()
        (repo / "README.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs")
        head = git(repo, "rev-parse", "HEAD")

        # Normal docs push skips both rust and actions.
        normal = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            normal,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "false",
            },
        )

        # All-zero before SHA fails open.
        zero_before = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": ZERO_OID,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            zero_before,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

        # Force push fails open even when diff looks docs-only.
        forced = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "true",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            forced,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

        # Empty diff (base == head) fails open.
        empty = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": head,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            empty,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

    def test_push_workflow_edit_runs_actions_only(self) -> None:
        repo, base = self.init_repo()
        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit check workflow")
        head = git(repo, "rev-parse", "HEAD")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
        )
        self.assertEqual(
            out,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "true",
            },
        )

    def test_gh_api_fallback_and_300_file_ceiling(self) -> None:
        repo, head = self.init_repo()
        bin_dir = self.tmp_root / "bin"
        bin_dir.mkdir()
        stub_output = self.tmp_root / "gh_stub.txt"
        write_executable(
            bin_dir / "gh",
            "#!/bin/sh\ncat \"$GH_STUB_OUTPUT\"\n",
        )
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "EVENT_NAME": "push",
            "EVENT_FORCED": "false",
            "BASE_SHA": "a" * 40,
            "HEAD_SHA": head,
            "GH_REPO": "danielrwhitaker/ordinality",
            "GH_STUB_OUTPUT": str(stub_output),
        }

        # Under 300 files: classifies API response.
        stub_output.write_text(".github/workflows/check.yml\t\n", encoding="utf-8")
        under = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            under,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "true",
            },
        )

        # Rename from Rust file to docs via previous_filename still triggers rust=true.
        stub_output.write_text("docs/moved.md\tcrates/pqvcs-kernel/src/lib.rs\n", encoding="utf-8")
        renamed = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            renamed,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "false",
            },
        )

        # Exactly 300 files hits compare ceiling and fails open.
        stub_output.write_text(
            "".join(f"docs/file-{i}.md\t\n" for i in range(300)),
            encoding="utf-8",
        )
        ceiling = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            ceiling,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

    def test_check_mode_push_docs_only_and_fail_open(self) -> None:
        repo, base = self.init_repo()
        docs_dir = repo / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "guide.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "docs/guide.md")
        git(repo, "commit", "-m", "docs")
        head = git(repo, "rev-parse", "HEAD")

        # Docs-only push skips Rust checks in check mode.
        docs_only = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(
            docs_only,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "false",
            },
        )

        # Force push fails open in check mode even for docs-only diffs.
        forced = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "true",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(
            forced,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

        # All-zero BASE_SHA fails open in check mode.
        zero_base = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": ZERO_OID,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(
            zero_base,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

    def test_check_mode_push_rust_and_check_workflow_edits(self) -> None:
        repo, base = self.init_repo()
        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_head = git(repo, "rev-parse", "HEAD")

        rust_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": rust_head,
            },
            mode="check",
        )
        self.assertEqual(
            rust_out,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "false",
            },
        )

        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit check workflow")
        wf_head = git(repo, "rev-parse", "HEAD")

        wf_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": rust_head,
                "HEAD_SHA": wf_head,
            },
            mode="check",
        )
        self.assertEqual(
            wf_out,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

    def test_check_mode_gha_os_scoped_and_excluded_paths(self) -> None:
        repo, base = self.init_repo()

        # Excluded non-Rust file skips both OS Rust matrices.
        (repo / ".gitleaks.toml").write_text("title = 'test'\n", encoding="utf-8")
        git(repo, "add", ".gitleaks.toml")
        git(repo, "commit", "-m", "edit gitleaks config")
        non_rust_head = git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": base,
                    "HEAD_SHA": non_rust_head,
                },
                mode="check",
            ),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "false",
            },
        )

        # Windows-only script triggers only windows_rust.
        scripts_dir = repo / "scripts"
        scripts_dir.mkdir(parents=True)
        (scripts_dir / "check.ps1").write_text("Write-Host ok\n", encoding="utf-8")
        git(repo, "add", "scripts/check.ps1")
        git(repo, "commit", "-m", "edit windows check script")
        win_head = git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": non_rust_head,
                    "HEAD_SHA": win_head,
                },
                mode="check",
            ),
            {
                "rust": "true",
                "linux_rust": "false",
                "windows_rust": "true",
                "actions": "false",
            },
        )

        # Linux-only script triggers only linux_rust.
        (scripts_dir / "check.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        git(repo, "add", "scripts/check.sh")
        git(repo, "commit", "-m", "edit linux check script")
        linux_head = git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": win_head,
                    "HEAD_SHA": linux_head,
                },
                mode="check",
            ),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "false",
                "actions": "false",
            },
        )

        # Cumulative diff across both scripts sets both OS flags.
        self.assertEqual(
            self.run_gha_mode(
                repo,
                {
                    "EVENT_NAME": "pull_request",
                    "BASE_SHA": non_rust_head,
                    "HEAD_SHA": linux_head,
                },
                mode="check",
            ),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "false",
            },
        )

    def test_check_mode_gha_policy_only_changes_trigger_rust_for_linux_static(self) -> None:
        repo, base = self.init_repo()
        (repo / "deny.toml").write_text("[graph]\nall-features = true\n", encoding="utf-8")
        git(repo, "add", "deny.toml")
        git(repo, "commit", "-m", "update deny policy")
        deny_head = git(repo, "rev-parse", "HEAD")

        sc_dir = repo / "supply-chain"
        sc_dir.mkdir(parents=True)
        (sc_dir / "approved-graph.toml").write_text("version = 1\n", encoding="utf-8")
        git(repo, "add", "supply-chain/approved-graph.toml")
        git(repo, "commit", "-m", "update approved graph")
        graph_head = git(repo, "rev-parse", "HEAD")

        for event in ("pull_request", "push"):
            for label, old_sha, new_sha in (
                ("deny.toml", base, deny_head),
                ("supply-chain/approved-graph.toml", deny_head, graph_head),
            ):
                with self.subTest(event=event, path=label):
                    out = self.run_gha_mode(
                        repo,
                        {
                            "EVENT_NAME": event,
                            "EVENT_FORCED": "false",
                            "BASE_SHA": old_sha,
                            "HEAD_SHA": new_sha,
                        },
                        mode="check",
                    )
                    self.assertEqual(
                        out,
                        {
                            "rust": "true",
                            "linux_rust": "true",
                            "windows_rust": "true",
                            "actions": "false",
                        },
                    )

    def install_gh_json_stub(self) -> tuple[Path, Path, Path]:
        bin_dir = self.tmp_root / f"gh_bin_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir()
        config_path = bin_dir / "config.json"
        log_path = bin_dir / "calls.log"
        stub_py = bin_dir / "gh_stub.py"
        stub_py.write_text(
            """import json
import os
import shutil
import subprocess
import sys

args = sys.argv[1:]
if len(args) < 2 or args[0] != "api":
    sys.exit(2)

endpoint = args[1]
jq_expr = None
i = 2
while i < len(args):
    if args[i] == "--jq" and i + 1 < len(args):
        jq_expr = args[i + 1]
        i += 2
    else:
        i += 1

log_path = os.environ.get("GH_API_LOG")
if log_path:
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(endpoint + "\\n")

with open(os.environ["GH_API_CONFIG"], "r", encoding="utf-8") as handle:
    config = json.load(handle)

entry = None
for key, value in config.items():
    if endpoint.startswith(key):
        entry = value
        break

if entry is None:
    sys.exit(1)

exit_code = entry.get("exit_code", 0)
if exit_code != 0:
    sys.exit(exit_code)

payload = entry.get("json", {})
jq_bin = shutil.which("jq")
if jq_expr is not None and jq_bin:
    proc = subprocess.run(
        [jq_bin, "-r", jq_expr],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
    )
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    sys.exit(proc.returncode)

if "workflow_runs" in payload:
    run_id = os.environ.get("CURRENT_RUN_ID", "")
    selected = ""
    for run in payload.get("workflow_runs") or []:
        if (
            run.get("conclusion") == "success"
            and run.get("event") != "pull_request"
            and str(run.get("id", "")) != run_id
            and run.get("head_sha")
        ):
            selected = run["head_sha"]
            break
    sys.stdout.write(selected + "\\n")
elif "files" in payload:
    if endpoint.startswith("repos/") and "/compare/" in endpoint:
        if os.environ.get("EVENT_NAME") == "push" and payload.get("status") != "ahead":
            sys.exit(0)
        for item in payload.get("files") or []:
            sys.stdout.write(
                f"{item.get('filename') or ''}\\t{item.get('previous_filename') or ''}\\n"
            )
""",
            encoding="utf-8",
        )
        write_executable(
            bin_dir / "gh",
            f'#!/bin/sh\nexec "{sys.executable}" "{stub_py}" "$@"\n',
        )
        return bin_dir, config_path, log_path

    def test_main_push_cumulative_diff_after_cancelled_rust_run(self) -> None:
        repo, green_sha = self.init_repo()

        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn v1() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_sha = git(repo, "rev-parse", "HEAD")

        docs_dir = repo / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "guide.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "docs/guide.md")
        git(repo, "commit", "-m", "docs change")
        docs_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        runs_payload = {
            "workflow_runs": [
                # Current run ID must be excluded even if marked success.
                {
                    "id": 200,
                    "event": "push",
                    "conclusion": "success",
                    "head_sha": docs_sha,
                },
                # Cancelled in-progress run for rust_sha must be skipped.
                {
                    "id": 199,
                    "event": "push",
                    "conclusion": "cancelled",
                    "head_sha": rust_sha,
                },
                # pull_request run must be excluded.
                {
                    "id": 198,
                    "event": "pull_request",
                    "conclusion": "success",
                    "head_sha": rust_sha,
                },
                # Last verified green main run.
                {
                    "id": 197,
                    "event": "push",
                    "conclusion": "success",
                    "head_sha": green_sha,
                },
            ]
        }

        for mode, workflow_file in (("check", "check.yml"), ("codeql", "codeql.yml")):
            with self.subTest(mode=mode):
                log_path.write_text("", encoding="utf-8")
                config_path.write_text(
                    json.dumps(
                        {
                            f"repos/danielrwhitaker/ordinality/actions/workflows/{workflow_file}/runs": {
                                "json": runs_payload
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                out = self.run_gha_mode(
                    repo,
                    {
                        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                        "GH_API_CONFIG": str(config_path),
                        "GH_API_LOG": str(log_path),
                        "EVENT_NAME": "push",
                        "EVENT_FORCED": "false",
                        "BASE_SHA": rust_sha,
                        "HEAD_SHA": docs_sha,
                        "GH_REPO": "danielrwhitaker/ordinality",
                        "WORKFLOW_FILE": workflow_file,
                        "REF_NAME": "main",
                        "CURRENT_RUN_ID": "200",
                    },
                    mode=mode,
                )
                self.assertEqual(
                    out,
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "actions": "false",
                    },
                )
                logged = log_path.read_text(encoding="utf-8").strip().splitlines()
                self.assertEqual(len(logged), 1)
                self.assertIn(
                    f"repos/danielrwhitaker/ordinality/actions/workflows/{workflow_file}/runs?",
                    logged[0],
                )
                self.assertIn("branch=main", logged[0])
                self.assertIn("status=completed", logged[0])

    def test_main_push_cumulative_diff_rust_after_cancelled_workflow_edit_in_codeql(
        self,
    ) -> None:
        repo, green_sha = self.init_repo()

        wf_dir = repo / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "check.yml").write_text("name: check\n", encoding="utf-8")
        git(repo, "add", ".github/workflows/check.yml")
        git(repo, "commit", "-m", "edit workflow")
        wf_sha = git(repo, "rev-parse", "HEAD")

        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn v1() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/codeql.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 301,
                                    "event": "push",
                                    "conclusion": "cancelled",
                                    "head_sha": wf_sha,
                                },
                                {
                                    "id": 300,
                                    "event": "schedule",
                                    "conclusion": "success",
                                    "head_sha": green_sha,
                                },
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": wf_sha,
                "HEAD_SHA": rust_sha,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "codeql.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "302",
            },
            mode="codeql",
        )
        self.assertEqual(
            out,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "true",
            },
        )

    def test_main_push_cumulative_diff_skips_failed_run_and_allows_clean_docs_skip(
        self,
    ) -> None:
        repo, green_sha = self.init_repo()

        rust_dir = repo / "crates" / "pqvcs-kernel" / "src"
        rust_dir.mkdir(parents=True)
        (rust_dir / "lib.rs").write_text("pub fn v1() {}\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-kernel/src/lib.rs")
        git(repo, "commit", "-m", "rust change")
        rust_sha = git(repo, "rev-parse", "HEAD")

        docs_dir = repo / "docs"
        docs_dir.mkdir(parents=True)
        (docs_dir / "notes.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "docs/notes.md")
        git(repo, "commit", "-m", "docs change")
        docs_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()

        # Failed run on rust_sha is skipped; falls back to green_sha and runs Rust.
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 401,
                                    "event": "push",
                                    "conclusion": "failure",
                                    "head_sha": rust_sha,
                                },
                                {
                                    "id": 400,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": green_sha,
                                },
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        after_failure = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": rust_sha,
                "HEAD_SHA": docs_sha,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "402",
            },
            mode="check",
        )
        self.assertEqual(
            after_failure,
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "actions": "false",
            },
        )

        # Successful run on rust_sha allows docs-only push to skip heavy jobs.
        for mode, workflow_file in (("check", "check.yml"), ("codeql", "codeql.yml")):
            with self.subTest(clean_skip_mode=mode):
                config_path.write_text(
                    json.dumps(
                        {
                            f"repos/danielrwhitaker/ordinality/actions/workflows/{workflow_file}/runs": {
                                "json": {
                                    "workflow_runs": [
                                        {
                                            "id": 410,
                                            "event": "push",
                                            "conclusion": "success",
                                            "head_sha": rust_sha,
                                        }
                                    ]
                                }
                            }
                        }
                    ),
                    encoding="utf-8",
                )
                clean_docs = self.run_gha_mode(
                    repo,
                    {
                        "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                        "GH_API_CONFIG": str(config_path),
                        "EVENT_NAME": "push",
                        "EVENT_FORCED": "false",
                        "BASE_SHA": rust_sha,
                        "HEAD_SHA": docs_sha,
                        "GH_REPO": "danielrwhitaker/ordinality",
                        "WORKFLOW_FILE": workflow_file,
                        "REF_NAME": "main",
                        "CURRENT_RUN_ID": "411",
                    },
                    mode=mode,
                )
                self.assertEqual(
                    clean_docs,
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "actions": "false",
                    },
                )

    def test_main_push_cumulative_diff_fail_open_conditions(self) -> None:
        repo, base_sha = self.init_repo()

        # Create a side branch commit that is NOT an ancestor of main's HEAD.
        git(repo, "checkout", "-b", "unrelated")
        (repo / "README.md").write_text("unrelated\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "unrelated")
        non_ancestor_sha = git(repo, "rev-parse", "HEAD")

        git(repo, "checkout", "main")
        (repo / "README.md").write_text("docs change\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "docs")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, _ = self.install_gh_json_stub()
        base_env = {
            "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "GH_API_CONFIG": str(config_path),
            "EVENT_NAME": "push",
            "EVENT_FORCED": "false",
            "BASE_SHA": base_sha,
            "HEAD_SHA": head_sha,
            "GH_REPO": "danielrwhitaker/ordinality",
            "WORKFLOW_FILE": "check.yml",
            "REF_NAME": "main",
            "CURRENT_RUN_ID": "500",
        }
        runs_key = "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs"
        remote_sha = "b" * 40

        cases = [
            ("api_failure", {runs_key: {"exit_code": 1}}),
            ("no_successful_run", {runs_key: {"json": {"workflow_runs": [
                {"id": 499, "event": "push", "conclusion": "failure", "head_sha": base_sha},
                {"id": 498, "event": "push", "conclusion": "cancelled", "head_sha": base_sha},
            ]}}}),
            ("empty_runs", {runs_key: {"json": {"workflow_runs": []}}}),
            ("zero_sha", {runs_key: {"json": {"workflow_runs": [
                {"id": 497, "event": "push", "conclusion": "success", "head_sha": ZERO_OID},
            ]}}}),
            ("local_non_ancestor", {runs_key: {"json": {"workflow_runs": [
                {"id": 496, "event": "push", "conclusion": "success", "head_sha": non_ancestor_sha},
            ]}}}),
            ("api_diverged_non_ancestor", {
                runs_key: {"json": {"workflow_runs": [
                    {"id": 495, "event": "push", "conclusion": "success", "head_sha": remote_sha},
                ]}},
                f"repos/danielrwhitaker/ordinality/compare/{remote_sha}...{head_sha}": {
                    "json": {
                        "status": "diverged",
                        "files": [{"filename": "README.md"}],
                    }
                },
            }),
            ("api_300_file_ceiling", {
                runs_key: {"json": {"workflow_runs": [
                    {"id": 494, "event": "push", "conclusion": "success", "head_sha": remote_sha},
                ]}},
                f"repos/danielrwhitaker/ordinality/compare/{remote_sha}...{head_sha}": {
                    "json": {
                        "status": "ahead",
                        "files": [{"filename": f"docs/f-{i}.md"} for i in range(300)],
                    }
                },
            }),
        ]

        for label, cfg in cases:
            with self.subTest(case=label):
                config_path.write_text(json.dumps(cfg), encoding="utf-8")
                out = self.run_gha_mode(repo, base_env, mode="check")
                self.assertEqual(
                    out,
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "actions": "true",
                    },
                )

        # Shallow checkout where compare API reports status == "ahead" with docs-only files skips.
        config_path.write_text(
            json.dumps(
                {
                    runs_key: {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 493,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": remote_sha,
                                }
                            ]
                        }
                    },
                    f"repos/danielrwhitaker/ordinality/compare/{remote_sha}...{head_sha}": {
                        "json": {
                            "status": "ahead",
                            "files": [{"filename": "docs/guide.md"}],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        ahead_docs = self.run_gha_mode(repo, base_env, mode="check")
        self.assertEqual(
            ahead_docs,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "false",
            },
        )

    def test_pull_request_event_ignores_workflow_runs_api(self) -> None:
        repo, base_sha = self.init_repo()
        (repo / "README.md").write_text("pr docs\n", encoding="utf-8")
        git(repo, "add", "README.md")
        git(repo, "commit", "-m", "pr docs")
        head_sha = git(repo, "rev-parse", "HEAD")

        bin_dir, config_path, log_path = self.install_gh_json_stub()
        config_path.write_text(json.dumps({}), encoding="utf-8")
        log_path.write_text("", encoding="utf-8")

        out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "GH_API_LOG": str(log_path),
                "EVENT_NAME": "pull_request",
                "EVENT_FORCED": "false",
                "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "600",
            },
            mode="check",
        )
        self.assertEqual(
            out,
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "actions": "false",
            },
        )
        self.assertEqual(log_path.read_text(encoding="utf-8").strip(), "")

    def test_windows_check_ps1_passes_active_units_file_as_named_parameter(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("@extraArgs", workflow_text)
        self.assertNotIn('"-ActiveUnitsFile"', workflow_text)

        invocations = re.findall(
            r"run: \./scripts/check\.ps1 .+$",
            workflow_text,
            flags=re.MULTILINE,
        )
        self.assertGreaterEqual(len(invocations), 4, invocations)

        named = [line.strip() for line in invocations if "-ActiveUnitsFile" in line]
        self.assertEqual(
            len(named),
            4,
            f"expected four Windows compile jobs to pass -ActiveUnitsFile, got: {invocations}",
        )
        for line in named:
            self.assertIn(
                '-ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
                line,
                f"Windows check.ps1 invocation must pass -ActiveUnitsFile as a named parameter: {line}",
            )

        compile_jobs = (
            "windows_build",
            "windows_fault_build",
            "windows_static",
            "windows_secondary",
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
                self.assertIn(
                    '-ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
                    job_match.group(1),
                    f"{job_name} must pass -ActiveUnitsFile as a named parameter",
                )

    def test_check_workflow_scope_jobs_pass_push_env_inputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        top_permissions_match = re.search(
            r"^permissions:\n(.*?)(?=^[A-Za-z0-9_-]+:|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(top_permissions_match, "missing top-level permissions in check.yml")
        assert top_permissions_match is not None
        top_perm_lines = {
            line.strip()
            for line in top_permissions_match.group(1).splitlines()
            if line.strip()
        }
        self.assertEqual(top_perm_lines, {"contents: read"})

        expected_lines = (
            "EVENT_NAME: ${{ github.event_name }}",
            "EVENT_FORCED: ${{ github.event.forced }}",
            "BASE_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event.before }}",
            "HEAD_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}",
            "GH_REPO: ${{ github.repository }}",
            "GITHUB_TOKEN: ${{ github.token }}",
            "WORKFLOW_FILE: check.yml",
            "REF_NAME: ${{ github.ref_name }}",
            "CURRENT_RUN_ID: ${{ github.run_id }}",
            "run: scripts/ci-scope.sh",
        )

        for job_name in ("linux_scope", "windows_scope"):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                perm_match = re.search(
                    r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(perm_match, f"missing permissions in {job_name}")
                assert perm_match is not None
                perm_lines = {
                    line.strip()
                    for line in perm_match.group(1).splitlines()
                    if line.strip()
                }
                self.assertEqual(perm_lines, {"actions: read", "contents: read"})

                step_match = re.search(
                    r"^      - name: Classify changed paths\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(
                    step_match,
                    f"missing Classify changed paths step in {job_name}",
                )
                assert step_match is not None
                step_lines = {line.strip() for line in step_match.group(1).splitlines()}
                for expected in expected_lines:
                    self.assertIn(
                        expected,
                        step_lines,
                        f"{job_name} Classify changed paths step missing: {expected}",
                    )

    def test_check_workflow_gates_on_os_scoped_rust_outputs(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def job_block(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        self.assertIn(
            "linux_rust: ${{ steps.scope.outputs.linux_rust }}",
            job_block("linux_scope"),
        )
        self.assertIn(
            "windows_rust: ${{ steps.scope.outputs.windows_rust }}",
            job_block("windows_scope"),
        )

        for job_name in ("linux_build", "linux_static", "linux_secondary", "linux_shard"):
            with self.subTest(linux_job=job_name):
                self.assertIn(
                    "if: needs.linux_scope.outputs.skip != 'true' && needs.linux_scope.outputs.linux_rust == 'true'",
                    job_block(job_name),
                )

        for job_name in (
            "windows_build",
            "windows_fault_build",
            "windows_static",
            "windows_secondary",
            "windows_fault",
            "windows_shard",
        ):
            with self.subTest(windows_job=job_name):
                self.assertIn(
                    "if: needs.windows_scope.outputs.skip != 'true' && needs.windows_scope.outputs.windows_rust == 'true'",
                    job_block(job_name),
                )

        linux_gate = job_block("linux")
        self.assertIn(
            "LINUX_SCOPE_LINUX_RUST: ${{ needs.linux_scope.outputs.linux_rust }}",
            linux_gate,
        )
        self.assertNotIn("needs.linux_scope.outputs.rust", linux_gate)

        windows_gate = job_block("windows")
        self.assertIn(
            "WINDOWS_SCOPE_WINDOWS_RUST: ${{ needs.windows_scope.outputs.windows_rust }}",
            windows_gate,
        )
        self.assertNotIn("needs.windows_scope.outputs.rust", windows_gate)

    def test_check_workflow_runs_linux_automation_in_parallel_with_linux_scope(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        scope_body = job_body("linux_scope")
        for omitted_step in (
            "Test worker helpers",
            "Test M8 lab harness",
            "Check M4 review risks",
        ):
            self.assertNotIn(
                omitted_step,
                scope_body,
                f"linux_scope must not run {omitted_step!r}",
            )
        self.assertIn("fetch-depth: 1", scope_body)
        self.assertNotIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            scope_body,
        )

        auto_body = job_body("linux_automation")
        auto_lines = {line.strip() for line in auto_body.splitlines()}
        self.assertIn("name: check (linux automation)", auto_lines)
        self.assertIn("runs-on: ubuntu-latest", auto_lines)
        self.assertIn("timeout-minutes: 5", auto_lines)
        self.assertIn(
            "if: github.event_name != 'pull_request' || github.event.pull_request.draft != true",
            auto_lines,
        )
        self.assertIsNone(
            re.search(r"^    needs:", auto_body, flags=re.MULTILINE),
            "linux_automation must not declare needs so it runs in parallel with linux_scope",
        )
        self.assertIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            auto_lines,
        )
        self.assertIn("- name: Test worker helpers", auto_lines)
        self.assertIn("run: python3 -m unittest discover -s scripts/automation", auto_lines)
        self.assertIn("- name: Test M8 lab harness", auto_lines)
        self.assertIn(
            "run: python3 -m unittest discover -s scripts/m8-lab -p 'test_*.py'",
            auto_lines,
        )

        review_step = re.search(
            r"^      - name: Check M4 review risks\n(.*?)(?=^      - |\Z)",
            auto_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(review_step, "missing Check M4 review risks step in linux_automation")
        assert review_step is not None
        review_lines = {line.strip() for line in review_step.group(1).splitlines()}
        self.assertIn("if: github.event_name == 'pull_request'", review_lines)
        self.assertIn(
            'python3 scripts/automation/review_check.py --base HEAD^1 --head HEAD >> "$GITHUB_STEP_SUMMARY"',
            review_lines,
        )

        linux_body = job_body("linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("linux_automation", needs_jobs)
        self.assertIn(
            "LINUX_AUTOMATION_RESULT: ${{ needs.linux_automation.result }}",
            {line.strip() for line in linux_body.splitlines()},
        )

        gate_run_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            linux_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_run_match, "missing Require Linux checks to pass run script")
        assert gate_run_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_run_match.group(1).splitlines()
        )

        cases = [
            # (label, env_overrides, expected_rc, expected_verify)
            (
                "draft_pr_skips_automation_and_rust",
                {
                    "LINUX_SCOPE_RESULT": "success",
                    "LINUX_SCOPE_SKIP": "true",
                    "LINUX_SCOPE_LINUX_RUST": "",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_ready_pr_passes_when_automation_succeeds",
                {
                    "LINUX_SCOPE_RESULT": "success",
                    "LINUX_SCOPE_SKIP": "false",
                    "LINUX_SCOPE_LINUX_RUST": "false",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_ready_pr_fails_when_automation_fails",
                {
                    "LINUX_SCOPE_RESULT": "success",
                    "LINUX_SCOPE_SKIP": "false",
                    "LINUX_SCOPE_LINUX_RUST": "false",
                    "LINUX_AUTOMATION_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_cancelled",
                {
                    "LINUX_SCOPE_RESULT": "success",
                    "LINUX_SCOPE_SKIP": "false",
                    "LINUX_SCOPE_LINUX_RUST": "false",
                    "LINUX_AUTOMATION_RESULT": "cancelled",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_skipped",
                {
                    "LINUX_SCOPE_RESULT": "success",
                    "LINUX_SCOPE_SKIP": "false",
                    "LINUX_SCOPE_LINUX_RUST": "false",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "rust_ready_pr_passes_when_all_succeed",
                {
                    "LINUX_SCOPE_RESULT": "success",
                    "LINUX_SCOPE_SKIP": "false",
                    "LINUX_SCOPE_LINUX_RUST": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                },
                0,
                "verify=true",
            ),
            (
                "rust_ready_pr_fails_when_automation_fails",
                {
                    "LINUX_SCOPE_RESULT": "success",
                    "LINUX_SCOPE_SKIP": "false",
                    "LINUX_SCOPE_LINUX_RUST": "true",
                    "LINUX_AUTOMATION_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                },
                1,
                None,
            ),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            for label, env_overrides, expected_rc, expected_verify in cases:
                with self.subTest(case=label):
                    gh_output = Path(tmp) / f"{label}.out"
                    gh_output.write_text("", encoding="utf-8")
                    env = os.environ.copy()
                    env.update(env_overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        ["bash", "-e", "-c", gate_script],
                        env=env,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        proc.returncode,
                        expected_rc,
                        f"{label}: stdout={proc.stdout!r} stderr={proc.stderr!r}",
                    )
                    output_text = gh_output.read_text(encoding="utf-8").strip()
                    if expected_verify is None:
                        self.assertEqual(output_text, "")
                    else:
                        self.assertEqual(output_text, expected_verify)

    def test_codeql_workflow_scope_job_passes_push_env_inputs(self) -> None:
        workflow_text = CODEQL_WORKFLOW.read_text(encoding="utf-8")
        job_match = re.search(
            r"^  codeql_scope:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(job_match, "missing job codeql_scope in codeql.yml")
        assert job_match is not None
        job_body = job_match.group(1)

        perm_match = re.search(
            r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            job_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(perm_match, "missing permissions in codeql_scope")
        assert perm_match is not None
        perm_lines = {
            line.strip()
            for line in perm_match.group(1).splitlines()
            if line.strip()
        }
        self.assertEqual(perm_lines, {"actions: read", "contents: read"})

        step_match = re.search(
            r"^      - name: Classify changed paths\n(.*?)(?=^      - |\Z)",
            job_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            step_match,
            "missing Classify changed paths step in codeql_scope",
        )
        assert step_match is not None
        step_lines = {line.strip() for line in step_match.group(1).splitlines()}
        expected_lines = (
            "EVENT_NAME: ${{ github.event_name }}",
            "EVENT_FORCED: ${{ github.event.forced }}",
            "BASE_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || github.event.before }}",
            "HEAD_SHA: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}",
            "GH_REPO: ${{ github.repository }}",
            "GITHUB_TOKEN: ${{ github.token }}",
            "WORKFLOW_FILE: codeql.yml",
            "REF_NAME: ${{ github.ref_name }}",
            "CURRENT_RUN_ID: ${{ github.run_id }}",
            "run: scripts/ci-scope.sh --mode codeql",
        )
        for expected in expected_lines:
            self.assertIn(
                expected,
                step_lines,
                f"codeql_scope Classify changed paths step missing: {expected}",
            )

    def test_codeql_workflow_rust_target_cache_key_is_toolchain_scoped(self) -> None:
        workflow_text = CODEQL_WORKFLOW.read_text(encoding="utf-8")
        step_match = re.search(
            r"^      - name: Restore CodeQL Rust extraction target cache\n(.*?)(?=^      - |\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            step_match,
            "missing Restore CodeQL Rust extraction target cache step in codeql.yml",
        )
        assert step_match is not None
        step_lines = [line.strip() for line in step_match.group(1).splitlines()]
        self.assertIn(
            "key: codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-${{ hashFiles('Cargo.lock', 'sidecars/sentry-telemetry/Cargo.lock') }}",
            step_lines,
        )
        self.assertIn(
            "codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}-",
            step_lines,
        )
        self.assertNotIn(
            "codeql-rust-target-${{ runner.os }}-${{ runner.arch }}-",
            step_lines,
        )

    def test_codeql_config_excludes_non_production_ci_adapter_crates(self) -> None:
        config_lines = [
            line.strip()
            for line in CODEQL_CONFIG.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        for expected in (
            "- crates/*/tests/**",
            "- crates/pqvcs-server-sim/**",
            "- crates/pqvcs-bench/**",
            "- crates/pqvcs-e5-test-adapter/**",
            "- crates/pqvcs-feature-qualification-adapter/**",
            "- crates/pqvcs-nextest-adapter-common/**",
            "- crates/pqvcs-evidence-gate-adapter/**",
        ):
            self.assertIn(expected, config_lines)


if __name__ == "__main__":
    unittest.main()
