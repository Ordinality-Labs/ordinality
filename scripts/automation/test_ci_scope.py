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
# Resolve bash through PATH: on Windows a bare "bash" resolves to System32 (WSL), which cannot read C:/ paths.
BASH = shutil.which("bash") or "bash"
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"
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


def expected_check_outputs(
    rust: bool,
    actions: bool,
    *,
    linux_rust: bool | None = None,
    windows_rust: bool | None = None,
    cache_pruning: bool = False,
    sign_action: bool | None = None,
    fault: bool | None = None,
    no_default: bool | None = None,
    e5: bool | None = None,
) -> dict[str, str]:
    linux_rust = rust if linux_rust is None else linux_rust
    windows_rust = rust if windows_rust is None else windows_rust
    sign_action = actions if sign_action is None else sign_action
    if not rust:
        fault = False if fault is None else fault
        no_default = False if no_default is None else no_default
        e5 = False if e5 is None else e5
    else:
        fault = True if fault is None else fault
        no_default = True if no_default is None else no_default
        e5 = True if e5 is None else e5
    linux_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultBackend", no_default),
            ("FaultInjection", fault),
            ("E5", e5),
        )
        if enabled
    ]
    windows_lanes = [
        lane
        for lane, enabled in (
            ("NoDefaultTests", no_default),
            ("FaultTests", fault),
            ("E5", e5),
        )
        if enabled
    ]
    return {
        "rust": "true" if rust else "false",
        "linux_rust": "true" if linux_rust else "false",
        "windows_rust": "true" if windows_rust else "false",
        "actions": "true" if actions else "false",
        "cache_pruning": "true" if cache_pruning else "false",
        "sign_action": "true" if sign_action else "false",
        "fault": "true" if fault else "false",
        "no_default": "true" if no_default else "false",
        "e5": "true" if e5 else "false",
        "linux_secondary_lanes": json.dumps(linux_lanes, separators=(",", ":")),
        "windows_secondary_lanes": json.dumps(windows_lanes, separators=(",", ":")),
    }


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "ci-scope.sh tests need git and bash",
)
class CiScopeTest(unittest.TestCase):
    _template_tmp: tempfile.TemporaryDirectory[str]
    _template_repo: Path
    _template_head_sha: str

    @classmethod
    def setUpClass(cls) -> None:
        cls._template_tmp = tempfile.TemporaryDirectory()
        cls._template_repo = Path(cls._template_tmp.name) / "repo"
        cls._template_repo.mkdir()
        git(cls._template_repo, "init")
        git(cls._template_repo, "symbolic-ref", "HEAD", "refs/heads/main")
        git(cls._template_repo, "config", "user.name", "Scope Test")
        git(cls._template_repo, "config", "user.email", "scope-test@example.invalid")
        git(cls._template_repo, "config", "commit.gpgsign", "false")
        (cls._template_repo / "README.md").write_text("init\n", encoding="utf-8")
        git(cls._template_repo, "add", "README.md")
        git(cls._template_repo, "commit", "-m", "initial")
        cls._template_head_sha = git(cls._template_repo, "rev-parse", "HEAD")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._template_tmp.cleanup()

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
        cmd = [BASH, SCRIPT.as_posix()]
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
            if key in {"rust", "linux_rust", "windows_rust", "deps", "actions", "action_pins", "automation", "m8_lab", "cache_pruning", "sign_action"}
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
            [BASH, SCRIPT.as_posix(), "--mode", mode],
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
            if key
            in {
                "rust",
                "linux_rust",
                "windows_rust",
                "deps",
                "actions",
                "action_pins",
                "automation",
                "cache_pruning",
                "sign_action",
                "fault",
                "no_default",
                "e5",
                "linux_secondary_lanes",
                "windows_secondary_lanes",
            }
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
        shutil.copytree(self._template_repo, repo)
        return repo, self._template_head_sha

    def test_classify_stdin_empty_diff_fails_open(self) -> None:
        expected = {
            "rust": "true",
            "linux_rust": "true",
            "windows_rust": "true",
            "deps": "true",
            "actions": "true",
            "action_pins": "true",
            "automation": "true",
            "m8_lab": "true",
            "cache_pruning": "true",
            "sign_action": "true",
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
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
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
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )

    def test_classify_stdin_scripts_in_codeql_and_check_modes(self) -> None:
        for path, expected_check_rust, expected_linux, expected_windows, expected_automation, expected_cache_pruning in (
            ("scripts/check.ps1", "true", "false", "true", "true", "true"),
            ("scripts/check.sh", "true", "true", "false", "true", "true"),
            ("scripts/ci-scope.sh", "false", "false", "false", "true", "false"),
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
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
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
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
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
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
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
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "true",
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
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "true",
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
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "true",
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
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )
        self.assertEqual(
            self.run_classify_stdin("docs/architecture.md\nREADME.md\n", mode="check"),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )
        for conformance_path in (
            "docs/m4/README.md",
            "docs/m4/wire_table_data.py",
            "docs/m5/test_proof_fixtures.py",
            "docs/m6/test_local_baseline.py",
            "docs/m7/wire-tables.json",
            "docs/m7/wire-vectors/manifest.json",
            "docs/m8/tasks.md",
            "docs/m8/qualification-case-registry.json",
            "docs/m8/compatibility-manifest.json",
        ):
            with self.subTest(path=conformance_path):
                out_check = self.run_classify_stdin(
                    f"{conformance_path}\n", mode="check", include_metadata=True
                )
                expected_binary = (
                    "true"
                    if conformance_path
                    in {"docs/m8/tasks.md", "docs/m8/qualification-case-registry.json"}
                    else "false"
                )
                self.assertEqual(out_check["conformance_static"], "true")
                self.assertEqual(out_check["binary_conformance"], expected_binary)
                self.assertEqual(out_check["macos_rust"], "false")
                self.assertEqual(out_check["tier"], "milestone-python")
                self.assertEqual(out_check["affected_crates"], "")
                self.assertEqual(
                    self.run_classify_stdin(f"{conformance_path}\n", mode="check"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{conformance_path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )

        for binary_replay_path in (
            "docs/m8/test_qualification_cases.py",
            "docs/m7/protected_journey_evidence.py",
            "scripts/m8-check.py",
            "scripts/m8_replay.py",
        ):
            with self.subTest(binary_replay_path=binary_replay_path):
                out_check = self.run_classify_stdin(
                    f"{binary_replay_path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out_check["conformance_static"], "false")
                self.assertEqual(out_check["tier"], "milestone-python")
                self.assertEqual(
                    self.run_classify_stdin(f"{binary_replay_path}\n", mode="check"),
                    {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{binary_replay_path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "action_pins": "false",
                        "automation": "false",
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )
                graph_proc = subprocess.run(
                    [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                    input=f"{binary_replay_path}\n",
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(
                    parse_kv(graph_proc.stdout),
                    {"fault": "false", "no_default": "false", "e5": "true"},
                )

    def test_classify_stdin_action_pins_and_automation_paths(self) -> None:
        for path, expected_automation in (
            (".github/workflows/privacy-guard.yml", "true"),
            (".github/actions/demo/action.yml", "false"),
            ("actions/sign/action.yml", "false"),
            ("actions/custom/action.yaml", "false"),
            ("scripts/check-action-pins.py", "true"),
        ):
            with self.subTest(action_pin_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["action_pins"], "true")
                self.assertEqual(out["automation"], expected_automation)
                self.assertEqual(out["m8_lab"], "false")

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
                self.assertEqual(out["m8_lab"], "false")

        for path, expected_check_rust, expected_static_scripts, expected_cache_pruning in (
            ("scripts/prune-gha-target-caches.py", "false", "false", "true"),
            ("scripts/prune-target-cache.py", "false", "true", "true"),
        ):
            with self.subTest(cache_or_mtime_script=path):
                out_check = self.run_classify_stdin(
                    f"{path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out_check["static_scripts"], expected_static_scripts)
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
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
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
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
                    },
                )

        prune_mixed = self.run_classify_stdin(
            "scripts/prune-target-cache.py\nREADME.md\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(prune_mixed["static_scripts"], "true")
        self.assertEqual(prune_mixed["tier"], "automation")
        self.assertEqual(
            self.run_classify_stdin(
                "scripts/prune-target-cache.py\nREADME.md\n", mode="check"
            ),
            {
                "rust": "false",
                "linux_rust": "false",
                "windows_rust": "false",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "true",
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

        workflow_only = self.run_classify_stdin(
            ".github/workflows/privacy-guard.yml\n", mode="check"
        )
        self.assertEqual(workflow_only["rust"], "false")
        self.assertEqual(workflow_only["linux_rust"], "false")
        self.assertEqual(workflow_only["windows_rust"], "false")
        self.assertEqual(workflow_only["deps"], "false")
        self.assertEqual(workflow_only["m8_lab"], "false")

        automation_only = self.run_classify_stdin(
            "scripts/automation/test_githooks.py\n", mode="check"
        )
        self.assertEqual(automation_only["rust"], "false")
        self.assertEqual(automation_only["linux_rust"], "false")
        self.assertEqual(automation_only["windows_rust"], "false")
        self.assertEqual(automation_only["deps"], "false")
        self.assertEqual(automation_only["m8_lab"], "false")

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
                            "automation": "false",
                            "m8_lab": "true",
                            "cache_pruning": "false",
                            "sign_action": "false",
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
                            "m8_lab": "false",
                            "cache_pruning": "false",
                            "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "true",
                    "sign_action": "true",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "true",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "true",
                    "sign_action": "true",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/naming-guard.py",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
            ),
            (
                "scripts/naming-guard-baseline.json",
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "false",
                    "linux_rust": "false",
                    "windows_rust": "false",
                    "deps": "false",
                    "actions": "true",
                    "action_pins": "true",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
                },
                {
                    "rust": "true",
                    "linux_rust": "true",
                    "windows_rust": "true",
                    "deps": "false",
                    "actions": "false",
                    "action_pins": "false",
                    "automation": "true",
                    "m8_lab": "false",
                    "cache_pruning": "false",
                    "sign_action": "false",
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
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
            },
        )

    def test_classify_stdin_excluded_non_rust_paths_in_check_mode(self) -> None:
        excluded_cases = (
            (".githooks/pre-commit", "false", "false", "true", "false"),
            (".githooks/pre-push", "false", "false", "true", "false"),
            (".github/dependabot.yml", "false", "false", "false", "false"),
            (".github/hooks/example.sh", "false", "false", "false", "false"),
            (".github/codeql/codeql-config.yml", "false", "false", "true", "false"),
            (".gitleaks.toml", "false", "false", "false", "false"),
            ("sidecars/sentry-telemetry/src/main.rs", "false", "false", "false", "false"),
            ("sidecars/sentry-telemetry/Cargo.toml", "true", "false", "false", "false"),
            ("scripts/check-action-pins.py", "false", "true", "true", "false"),
            ("scripts/diff-pe-summary.py", "false", "false", "true", "false"),
            ("scripts/install-hooks.ps1", "false", "false", "false", "false"),
            ("scripts/install-hooks.sh", "false", "false", "false", "false"),
            ("scripts/privacy-guard.py", "false", "false", "true", "false"),
            ("scripts/prune-gha-target-caches.py", "false", "false", "true", "true"),
            ("scripts/update-third-party-notice.py", "false", "false", "false", "false"),
        )
        for path, expected_deps, expected_pins, expected_automation, expected_cache_pruning in excluded_cases:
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
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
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
            ("scripts/check.sh", "true", "true"),
            ("scripts/cargo-env.sh", "true", "false"),
            ("scripts/sccache-probe.sh", "true", "false"),
        )
        for path, expected_automation, expected_cache_pruning in linux_only_paths:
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
                        "m8_lab": "false",
                        "cache_pruning": expected_cache_pruning,
                        "sign_action": "false",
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
                "automation": "true",
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "false",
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
                "automation": "true",
                "m8_lab": "false",
                "cache_pruning": "true",
                "sign_action": "false",
            },
        )

        # Unknown files fail open to both OSes.
        self.assertEqual(
            self.run_classify_stdin("scripts/unclassified-new-helper.sh\n", mode="check"),
            {
                "rust": "true",
                "linux_rust": "true",
                "windows_rust": "true",
                "deps": "false",
                "actions": "false",
                "action_pins": "false",
                "automation": "false",
                "m8_lab": "false",
                "cache_pruning": "false",
                "sign_action": "false",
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
                        "m8_lab": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    },
                )

        required_rust_paths = (
            "scripts/check.sh",
            "scripts/check.ps1",
            "scripts/cargo-env.sh",
            "scripts/sccache-probe.sh",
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

    def test_automation_runner_maps_every_test_module_referenced_repo_path(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        if str(automation_dir) not in sys.path:
            sys.path.insert(0, str(automation_dir))
        import run_tests  # noqa: E402

        discovered = run_tests.discover_test_modules(automation_dir)
        checked_pairs = 0
        for test_file in sorted(automation_dir.glob("test_*.py")):
            module_name = test_file.stem
            for rel_path in sorted(self._extract_referenced_repo_paths(test_file)):
                if rel_path.startswith("crates/") or rel_path.endswith(".rs"):
                    continue
                if not (ROOT / rel_path).is_file():
                    continue
                checked_pairs += 1
                with self.subTest(module=module_name, referenced_path=rel_path):
                    selected = run_tests.select_modules_for_paths([rel_path], discovered)
                    self.assertIn(
                        module_name,
                        selected,
                        f"{rel_path} is referenced by {test_file.name} but not mapped to {module_name} in run_tests.py",
                    )

        self.assertGreater(checked_pairs, 0, "expected AST scan to verify at least one referenced path")

    def test_automation_runner_path_selection_and_fail_open(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        if str(automation_dir) not in sys.path:
            sys.path.insert(0, str(automation_dir))
        import run_tests  # noqa: E402

        discovered = run_tests.discover_test_modules(automation_dir)
        expected_discovered = sorted(
            path.stem for path in automation_dir.glob("test_*.py") if path.is_file()
        )
        self.assertEqual(discovered, expected_discovered)
        self.assertGreaterEqual(len(discovered), 15)

        targeted_cases = (
            (
                [".github/workflows/privacy-guard.yml"],
                ["test_required_checks", "test_workflow_concurrency"],
            ),
            ([".mergify.yml"], ["test_required_checks"]),
            (["scripts/automation/ruleset_sync.py"], ["test_required_checks"]),
            ([".github/workflows/codeql.yml"], ["test_ci_scope"]),
            ([".github/codeql/codeql-config.yml"], ["test_ci_scope"]),
            (
                [".github/workflows/check.yml"],
                ["test_ci_scope", "test_required_checks", "test_workflow_concurrency"],
            ),
            ([".github/workflows/repro.yml"], ["test_workflow_concurrency"]),
            ([".github/workflows/bencher.yml"], ["test_workflow_concurrency"]),
            (["scripts/ci-runner/runner_staleness.py"], ["test_ci_runner"]),
            (["scripts/ci-scope.sh"], ["test_ci_scope", "test_githooks"]),
            ([".githooks/pre-commit"], ["test_githooks"]),
            (["scripts/cargo-env.sh"], ["test_githooks"]),
            (
                ["scripts/check.sh"],
                [
                    "test_check_static_workers",
                    "test_githooks",
                    "test_sparse_registry_config",
                ],
            ),
            (
                ["scripts/check.ps1"],
                [
                    "test_check_ps1",
                    "test_check_static_workers",
                    "test_sparse_registry_config",
                ],
            ),
            (["scripts/check-action-pins.py"], ["test_check_action_pins", "test_githooks"]),
            (["scripts/check-cli-docs-coverage.py"], ["test_cli_docs_coverage"]),
            (["scripts/check-file-size-ratchet.py"], ["test_file_size_ratchet"]),
            (["scripts/file-size-ratchet-baseline.json"], ["test_file_size_ratchet"]),
            (["scripts/privacy-guard.py"], ["test_githooks", "test_privacy_guard"]),
            (["scripts/prune-target-cache.py"], ["test_check_ps1", "test_prune_target_cache"]),
            (["scripts/prune-gha-target-caches.py"], ["test_prune_gha_target_caches"]),
            (["scripts/diff-pe-summary.py"], ["test_diff_pe_summary"]),
            (["scripts/automation/pr_brief.py"], ["test_preflight"]),
            (["scripts/automation/review_check.py"], ["test_preflight"]),
            (["scripts/automation/repair_worker.py"], ["test_repair_worker"]),
            (["scripts/automation/installed_tool.py"], ["test_repair_worker"]),
            (["scripts/automation/resolve_registry.py"], ["test_resolve_registry"]),
            (["scripts/automation/stitch_snapshot.py"], ["test_stitch_snapshot"]),
            (["scripts/automation/test_diff_pe_summary.py"], ["test_diff_pe_summary"]),
            (["scripts/sccache-probe.sh"], ["test_ci_runner"]),
            (["actions/setup-rust-toolchain/action.yml"], ["test_ci_scope"]),
            (["AGENTS.md"], ["test_stitch_snapshot"]),
            (["docs/agent-context/README.md"], ["test_stitch_snapshot"]),
            (["Cargo.toml"], ["test_ci_scope", "test_stitch_snapshot"]),
            (["README.md", "AGENTS.md"], ["test_stitch_snapshot"]),
            (
                ["README.md", ".github/workflows/privacy-guard.yml"],
                ["test_required_checks", "test_workflow_concurrency"],
            ),
        )
        for paths, expected in targeted_cases:
            with self.subTest(paths=paths):
                self.assertEqual(
                    run_tests.select_modules_for_paths(paths, discovered),
                    expected,
                )

        fail_open_cases = (
            [],
            [""],
            ["scripts/automation/run_tests.py"],
            ["scripts/automation/unmapped_helper.py"],
            ["scripts/automation/test_deleted_module.py"],
            ["README.md"],
        )
        for paths in fail_open_cases:
            with self.subTest(fail_open_paths=paths):
                self.assertEqual(
                    run_tests.select_modules_for_paths(paths, discovered),
                    discovered,
                )

    def test_automation_runner_maps_all_ci_scope_automation_patterns_and_scripts(self) -> None:
        automation_dir = ROOT / "scripts" / "automation"
        if str(automation_dir) not in sys.path:
            sys.path.insert(0, str(automation_dir))
        import run_tests  # noqa: E402

        discovered = run_tests.discover_test_modules(automation_dir)
        discovered_set = set(discovered)
        prefix_map = dict(run_tests.PREFIX_PATH_MODULES)

        ci_scope_text = SCRIPT.read_text(encoding="utf-8")
        case_blocks = re.findall(
            r'case "\$path" in\s*\n(.*?)^\s*esac',
            ci_scope_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        automation_patterns: list[str] = []
        for block in case_blocks:
            if not re.search(r"(?m)^\s*automation=true\s*$", block):
                continue
            for match in re.finditer(
                r"^\s*([^\n#]+?)\)\s*\n(.*?)(?=^\s*;;)",
                block,
                flags=re.MULTILINE | re.DOTALL,
            ):
                pattern_group, body = match.group(1), match.group(2)
                if not re.search(r"(?m)^\s*automation=true\s*$", body):
                    continue
                for raw_pattern in pattern_group.split("|"):
                    pattern = raw_pattern.strip()
                    if pattern:
                        automation_patterns.append(pattern)

        self.assertTrue(
            automation_patterns,
            "expected to extract automation=true case patterns from scripts/ci-scope.sh",
        )

        for pattern in automation_patterns:
            if pattern == "scripts/automation/*":
                continue
            with self.subTest(ci_scope_pattern=pattern):
                if pattern.endswith("/*") and not any(
                    ch in pattern[:-2] for ch in "*?["
                ):
                    prefix = pattern[:-1]
                    self.assertIn(
                        prefix,
                        prefix_map,
                        f"{pattern} sets automation=true in scripts/ci-scope.sh but {prefix!r} "
                        "is missing from PREFIX_PATH_MODULES in scripts/automation/run_tests.py",
                    )
                    mapped = sorted(prefix_map[prefix])
                    self.assertTrue(mapped)
                    self.assertTrue(set(mapped).issubset(discovered_set))
                    self.assertEqual(
                        run_tests.select_modules_for_paths([f"{prefix}sample.txt"], discovered),
                        mapped,
                    )
                elif not any(ch in pattern for ch in "*?["):
                    self.assertIn(
                        pattern,
                        run_tests.EXACT_PATH_MODULES,
                        f"{pattern} sets automation=true in scripts/ci-scope.sh but is missing "
                        "from EXACT_PATH_MODULES in scripts/automation/run_tests.py",
                    )
                    mapped = sorted(run_tests.EXACT_PATH_MODULES[pattern])
                    self.assertTrue(mapped)
                    self.assertTrue(set(mapped).issubset(discovered_set))
                    self.assertEqual(
                        run_tests.select_modules_for_paths([pattern], discovered),
                        mapped,
                    )
                else:
                    self.fail(
                        f"Unsupported wildcard automation pattern {pattern!r} in scripts/ci-scope.sh; "
                        "update scripts/automation/run_tests.py and this parity test."
                    )

        non_test_scripts = sorted(
            path.relative_to(ROOT).as_posix()
            for path in automation_dir.rglob("*.py")
            if "__pycache__" not in path.parts
            and not path.name.startswith("test_")
            and path.name != "run_tests.py"
        )
        self.assertTrue(
            non_test_scripts,
            "expected at least one non-test Python script under scripts/automation/",
        )
        for rel_path in non_test_scripts:
            with self.subTest(automation_script=rel_path):
                self.assertIn(
                    rel_path,
                    run_tests.EXACT_PATH_MODULES,
                    f"{rel_path} is missing from EXACT_PATH_MODULES in scripts/automation/run_tests.py",
                )
                mapped = sorted(run_tests.EXACT_PATH_MODULES[rel_path])
                self.assertTrue(mapped)
                self.assertTrue(set(mapped).issubset(discovered_set))
                self.assertEqual(
                    run_tests.select_modules_for_paths([rel_path], discovered),
                    mapped,
                )

    def test_automation_runner_parallel_execution_and_failure_exit(self) -> None:
        temp_suite = self.tmp_root / "runner_suite"
        temp_suite.mkdir()
        shutil.copy2(ROOT / "scripts" / "automation" / "run_tests.py", temp_suite / "run_tests.py")
        (temp_suite / "test_alpha.py").write_text(
            "import unittest\n\n\nclass AlphaTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
            encoding="utf-8",
        )
        (temp_suite / "test_beta.py").write_text(
            "import unittest\n\n\nclass BetaTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            encoding="utf-8",
        )

        ok_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)
        self.assertRegex(ok_proc.stderr, r"Ran 2 tests in [\d.]+s \(\d+ workers?\)")
        self.assertIn("OK", ok_proc.stderr)

        # Targeted --paths-stdin runs only the requested test module.
        targeted_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "--paths-stdin", "-j", "2"],
            input="scripts/automation/test_alpha.py\n",
            capture_output=True,
            text=True,
        )
        self.assertEqual(targeted_proc.returncode, 0, targeted_proc.stdout + targeted_proc.stderr)
        self.assertRegex(targeted_proc.stderr, r"Ran 1 test in [\d.]+s \(1 worker\)")
        self.assertIn("OK", targeted_proc.stderr)

        # Failing test module exits non-zero.
        (temp_suite / "test_beta.py").write_text(
            "import unittest\n\n\nclass BetaTest(unittest.TestCase):\n    def test_boom(self):\n        self.assertEqual(1, 2)\n",
            encoding="utf-8",
        )
        fail_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(fail_proc.returncode, 0)
        self.assertIn("FAIL: test_boom", fail_proc.stderr)
        self.assertIn("AssertionError", fail_proc.stderr)
        self.assertIn("FAILED (failures=1)", fail_proc.stderr)

        # Import error module exits non-zero.
        (temp_suite / "test_beta.py").write_text(
            "import nonexistent_module_for_runner_test\n",
            encoding="utf-8",
        )
        import_err_proc = subprocess.run(
            [sys.executable, str(temp_suite / "run_tests.py"), "-j", "2"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(import_err_proc.returncode, 0)
        self.assertIn("ERROR:", import_err_proc.stderr)
        self.assertIn("nonexistent_module_for_runner_test", import_err_proc.stderr)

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

    def test_classify_stdin_sign_action_paths(self) -> None:
        for path in (
            "actions/sign/action.yml",
            "actions/sign/run.sh",
            "actions/sign/README.md",
            "crates/pqvcs-sign/src/main.rs",
            "crates/pqvcs-sign/Cargo.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".github/workflows/check.yml",
        ):
            with self.subTest(sign_action_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["sign_action"], "true")

        for path in (
            "README.md",
            "docs/onramp/README.md",
            "crates/pqvcs-kernel/src/lib.rs",
            ".github/workflows/gitleaks.yml",
            "scripts/ci-scope.sh",
        ):
            with self.subTest(non_sign_action_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["sign_action"], "false")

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
                    expected = (
                        expected_check_outputs(True, True, cache_pruning=True)
                        if mode == "check"
                        else {
                            "rust": "true",
                            "linux_rust": "true",
                            "windows_rust": "true",
                            "actions": "true",
                            "cache_pruning": "true",
                            "sign_action": "true",
                        }
                    )
                    self.assertEqual(out, expected)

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
                "cache_pruning": "false",
                "sign_action": "false",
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
                "cache_pruning": "true",
                "sign_action": "true",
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
                "cache_pruning": "true",
                "sign_action": "true",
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
                "cache_pruning": "true",
                "sign_action": "true",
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
                "cache_pruning": "true",
                "sign_action": "true",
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
                "cache_pruning": "true",
                "sign_action": "true",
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
                "cache_pruning": "false",
                "sign_action": "false",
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
                "cache_pruning": "true",
                "sign_action": "true",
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
        self.assertEqual(docs_only, expected_check_outputs(False, False))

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
        self.assertEqual(forced, expected_check_outputs(True, True, cache_pruning=True))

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
        self.assertEqual(zero_base, expected_check_outputs(True, True, cache_pruning=True))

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
        self.assertEqual(rust_out, expected_check_outputs(True, False))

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
        self.assertEqual(wf_out, expected_check_outputs(True, True, cache_pruning=True))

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
            expected_check_outputs(False, False),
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
            expected_check_outputs(
                True, False, linux_rust=False, windows_rust=True, cache_pruning=True
            ),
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
            expected_check_outputs(
                True, False, linux_rust=True, windows_rust=False, cache_pruning=True
            ),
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
            expected_check_outputs(
                True, False, linux_rust=True, windows_rust=True, cache_pruning=True
            ),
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
                    self.assertEqual(out, expected_check_outputs(True, False))

    def install_gh_json_stub(self) -> tuple[Path, Path, Path]:
        bin_dir = self.tmp_root / f"gh_bin_{len(list(self.tmp_root.iterdir()))}"
        bin_dir.mkdir()
        config_path = bin_dir / "config.json"
        log_path = bin_dir / "calls.log"
        jq_bin = shutil.which("jq")
        if jq_bin and shutil.which("sh"):
            write_executable(
                bin_dir / "gh",
                f"""#!/bin/sh
set -eu
if [ "$#" -lt 2 ] || [ "$1" != "api" ]; then
    exit 2
fi
endpoint="$2"
shift 2
jq_expr=""
while [ "$#" -gt 0 ]; do
    if [ "$1" = "--jq" ] && [ "$#" -ge 2 ]; then
        jq_expr="$2"
        shift 2
    else
        shift
    fi
done
if [ -n "${{GH_API_LOG:-}}" ]; then
    printf '%s\\n' "$endpoint" >> "$GH_API_LOG"
fi
entry_json="$("{jq_bin}" -c --arg ep "$endpoint" '(to_entries | map(select(.key as $k | $ep | startswith($k))) | .[0].value) // null' "$GH_API_CONFIG")"
if [ "$entry_json" = "null" ] || [ -z "$entry_json" ]; then
    exit 1
fi
case "$entry_json" in
    *'"exit_code"'*)
        exit_code="$(printf '%s' "$entry_json" | "{jq_bin}" -r '.exit_code // 0')"
        if [ "$exit_code" != "0" ]; then
            exit "$exit_code"
        fi
        ;;
esac
if [ -n "$jq_expr" ]; then
    printf '%s' "$entry_json" | "{jq_bin}" -r "(.json // {{}}) | ($jq_expr)"
else
    printf '%s' "$entry_json" | "{jq_bin}" -r '.json // {{}}'
fi
""",
            )
            return bin_dir, config_path, log_path

        stub_py = bin_dir / "gh_stub.py"
        stub_py.write_text(
            """import json
import os
import sys

args = sys.argv[1:]
if len(args) < 2 or args[0] != "api":
    sys.exit(2)

endpoint = args[1]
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
                expected = (
                    expected_check_outputs(True, False)
                    if mode == "check"
                    else {
                        "rust": "true",
                        "linux_rust": "true",
                        "windows_rust": "true",
                        "actions": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    }
                )
                self.assertEqual(out, expected)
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
                "cache_pruning": "true",
                "sign_action": "true",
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
        self.assertEqual(after_failure, expected_check_outputs(True, False))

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
                expected_clean = (
                    expected_check_outputs(False, False)
                    if mode == "check"
                    else {
                        "rust": "false",
                        "linux_rust": "false",
                        "windows_rust": "false",
                        "actions": "false",
                        "cache_pruning": "false",
                        "sign_action": "false",
                    }
                )
                self.assertEqual(clean_docs, expected_clean)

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
                self.assertEqual(out, expected_check_outputs(True, True, cache_pruning=True))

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
        self.assertEqual(ahead_docs, expected_check_outputs(False, False))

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
        self.assertEqual(out, expected_check_outputs(False, False))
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
            3,
            f"expected three Windows compile jobs to pass -ActiveUnitsFile, got: {invocations}",
        )
        for line in named:
            self.assertIn(
                '-ActiveUnitsFile "$env:CARGO_ACTIVE_UNITS_FILE"',
                line,
                f"Windows check.ps1 invocation must pass -ActiveUnitsFile as a named parameter: {line}",
            )

        compile_jobs = (
            "windows_build",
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

        for job_name in ("scope",):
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

        scope_block = job_block("scope")
        self.assertIn(
            "linux_rust: ${{ steps.scope.outputs.linux_rust }}",
            scope_block,
        )
        self.assertIn(
            "windows_rust: ${{ steps.scope.outputs.windows_rust }}",
            scope_block,
        )
        self.assertIn(
            "static_scripts: ${{ steps.scope.outputs.static_scripts }}",
            scope_block,
        )
        self.assertIn(
            "conformance_static: ${{ steps.scope.outputs.conformance_static }}",
            scope_block,
        )

        conformance_static_block = job_block("linux_conformance_static")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.conformance_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
            conformance_static_block,
        )
        self.assertIn("python3 docs/m4/gen_wire_table.py --check", conformance_static_block)
        self.assertIn("python3 docs/m7/gen_wire_table.py --check", conformance_static_block)
        self.assertIn("! -name 'test_qualification_cases.py'", conformance_static_block)

        for job_name in ("linux_build", "linux_secondary", "linux_shard"):
            with self.subTest(linux_job=job_name):
                self.assertIn(
                    "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true'",
                    job_block(job_name),
                )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.linux_rust == 'true' || needs.scope.outputs.static_scripts == 'true')",
            job_block("linux_static"),
        )

        for job_name in (
            "windows_build",
            "windows_secondary",
            "windows_shard",
        ):
            with self.subTest(windows_job=job_name):
                self.assertIn(
                    "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true'",
                    job_block(job_name),
                )
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.windows_rust == 'true' || needs.scope.outputs.static_scripts == 'true')",
            job_block("windows_static"),
        )

        linux_gate = job_block("linux")
        self.assertIn(
            "SCOPE_LINUX_RUST: ${{ needs.scope.outputs.linux_rust }}",
            linux_gate,
        )
        self.assertIn(
            "SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}",
            linux_gate,
        )
        self.assertIn(
            "SCOPE_CONFORMANCE_STATIC: ${{ needs.scope.outputs.conformance_static }}",
            linux_gate,
        )
        self.assertIn(
            "LINUX_CONFORMANCE_STATIC_RESULT: ${{ needs.linux_conformance_static.result }}",
            linux_gate,
        )
        self.assertNotIn("needs.scope.outputs.rust", linux_gate)

        windows_gate = job_block("windows")
        self.assertIn(
            "SCOPE_WINDOWS_RUST: ${{ needs.scope.outputs.windows_rust }}",
            windows_gate,
        )
        self.assertIn(
            "SCOPE_STATIC_SCRIPTS: ${{ needs.scope.outputs.static_scripts }}",
            windows_gate,
        )
        self.assertNotIn("needs.scope.outputs.rust", windows_gate)

    def test_check_workflow_runs_linux_automation_in_parallel_with_scope(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        self.assertIsNone(
            re.search(r"^  (linux_scope|windows_scope):\n", workflow_text, flags=re.MULTILINE),
            "check.yml should not define duplicate linux_scope or windows_scope jobs",
        )

        def job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing job {job_name} in check.yml")
            assert match is not None
            return match.group(1)

        scope_body = job_body("scope")
        for omitted_step in (
            "Test worker helpers",
            "Test M8 lab harness",
            "Check M4 review risks",
        ):
            self.assertNotIn(
                omitted_step,
                scope_body,
                f"scope must not run {omitted_step!r}",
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
            "linux_automation must not declare needs so it runs in parallel with scope",
        )
        self.assertIn(
            "fetch-depth: ${{ github.event_name == 'pull_request' && 2 || 1 }}",
            auto_lines,
        )
        self.assertIn("- name: Test worker helpers", auto_lines)
        self.assertIn("run: python3 scripts/automation/run_tests.py", auto_lines)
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
        self.assertIn("scope", needs_jobs)
        self.assertIn("linux_automation", needs_jobs)
        self.assertIn(
            "LINUX_AUTOMATION_RESULT: ${{ needs.linux_automation.result }}",
            {line.strip() for line in linux_body.splitlines()},
        )

        windows_body = job_body("windows")
        self.assertIn(
            "needs: [scope, windows_build, windows_static, windows_secondary, windows_shard]",
            windows_body,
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
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "true",
                    "SCOPE_LINUX_RUST": "",
                    "SCOPE_ACTIONS": "",
                    "SCOPE_SIGN_ACTION": "",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_ready_pr_passes_when_automation_succeeds",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_sign_action_pr_passes_when_sign_action_succeeds",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "true",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "success",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "success",
                },
                0,
                "verify=false",
            ),
            (
                "non_rust_sign_action_pr_fails_when_sign_action_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "true",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "success",
                },
                1,
                None,
            ),
            (
                "non_rust_actions_pr_fails_when_verify_proof_action_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "true",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "success",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_sign_action_pr_fails_when_sign_action_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "true",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "failure",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_cancelled",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "cancelled",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "non_rust_ready_pr_fails_when_automation_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "LINUX_AUTOMATION_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "rust_ready_pr_passes_when_all_succeed_and_sign_action_skipped",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=true",
            ),
            (
                "rust_and_sign_action_pr_passes_when_all_succeed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "success",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=true",
            ),
            (
                "rust_and_sign_action_pr_fails_when_sign_action_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "failure",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "rust_ready_pr_fails_when_automation_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection","E5"]',
                    "LINUX_AUTOMATION_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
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
                    env["SCOPE_CONFORMANCE_STATIC"] = "false"
                    env["LINUX_CONFORMANCE_STATIC_RESULT"] = "skipped"
                    env.update(env_overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        [BASH, "-e", "-c", gate_script],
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

    def test_check_workflow_linux_sign_action_smoke_job(self) -> None:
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

        scope_body = job_body("scope")
        self.assertIn("actions: ${{ steps.scope.outputs.actions }}", scope_body)
        self.assertIn("sign_action: ${{ steps.scope.outputs.sign_action }}", scope_body)

        sign_body = job_body("linux_sign_action")
        sign_lines = {line.strip() for line in sign_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", sign_lines)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && (needs.scope.outputs.actions == 'true' || needs.scope.outputs.sign_action == 'true')",
            sign_lines,
        )
        self.assertNotIn("contents: write", sign_body)
        self.assertIn("uses: ./actions/setup-rust-toolchain", sign_lines)
        self.assertIn("uses: ./actions/sign", sign_lines)
        self.assertIn("upload: none", sign_lines)
        self.assertIn('echo "::add-mask::$key"', sign_body)
        self.assertIn(
            'cargo run --locked -q -p pqvcs-sign -- keygen --profile default --out "$key_file"',
            sign_body,
        )

        linux_body = job_body("linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match, "missing needs list in linux job")
        assert needs_match is not None
        needs_jobs = [item.strip() for item in needs_match.group(1).split(",")]
        self.assertIn("linux_sign_action", needs_jobs)
        self.assertIn("linux_verify_proof_action", needs_jobs)

    def test_check_workflow_linux_verify_proof_action_smoke_job(self) -> None:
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

        verify_body = job_body("linux_verify_proof_action")
        verify_lines = {line.strip() for line in verify_body.splitlines()}
        self.assertIn("runs-on: ubuntu-latest", verify_lines)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.actions == 'true'",
            verify_lines,
        )
        self.assertNotIn("contents: write", verify_body)
        self.assertIn("uses: ./actions/setup-rust-toolchain", verify_lines)
        self.assertIn("uses: ./actions/verify-proof", verify_lines)
        self.assertIn("pqvcs/proof-verify-result/v1", verify_body)
        self.assertIn("pqvcs/proof-refusal/v1", verify_body)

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

    def test_classify_stdin_cache_pruning_scope(self) -> None:
        trigger_paths = (
            ".github/workflows/check.yml",
            "scripts/check.ps1",
            "scripts/check.sh",
            "scripts/prune-target-cache.py",
            "scripts/prune-gha-target-caches.py",
        )
        for path in trigger_paths:
            with self.subTest(trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "true")

        non_trigger_paths = (
            "crates/pqvcs-kernel/src/lib.rs",
            "crates/pqvcs-cli/src/main.rs",
            "docs/architecture.md",
            "scripts/ci-scope.sh",
            "scripts/restore-git-mtime.py",
            ".github/workflows/codeql.yml",
        )
        for path in non_trigger_paths:
            with self.subTest(non_trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "false")

        # Empty input fails open to cache_pruning=true.
        self.assertEqual(self.run_classify_stdin("", mode="check")["cache_pruning"], "true")

    def test_check_workflow_scoped_cache_pruning_dry_run_contract(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def get_job_body(job_name: str) -> str:
            job_match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
            assert job_match is not None
            return job_match.group(1)

        # Scope job must expose cache_pruning.
        scope_body = get_job_body("scope")
        self.assertIn(
            "cache_pruning: ${{ steps.scope.outputs.cache_pruning }}",
            scope_body,
            "scope must expose cache_pruning output",
        )

        # All six compile jobs must run Prepare & Prune on PRs with cache_pruning == 'true'
        # in --dry-run mode, while keeping Save target cache strictly main-push-only.
        compile_jobs = (
            "linux_build",
            "linux_static",
            "linux_secondary",
            "windows_build",
            "windows_static",
            "windows_secondary",
        )
        for job_name in compile_jobs:
            with self.subTest(compile_job=job_name):
                body = get_job_body(job_name)
                pr_clause = (
                    "(github.event_name == 'pull_request' && "
                    "needs.scope.outputs.cache_pruning == 'true')"
                )

                prep_match = re.search(
                    r"^      - name: Prepare target cache pruning\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prep_match, f"{job_name} missing Prepare target cache pruning")
                assert prep_match is not None
                self.assertIn(pr_clause, prep_match.group(1))
                self.assertIn("--prepare", prep_match.group(1))
                if job_name.startswith("windows_"):
                    self.assertIn("CARGO_ACTIVE_UNITS_FILE=", prep_match.group(1))

                prune_match = re.search(
                    r"^      - name: Prune stale target artifacts\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prune_match, f"{job_name} missing Prune stale target artifacts")
                assert prune_match is not None
                self.assertIn(pr_clause, prune_match.group(1))
                self.assertIn("--dry-run", prune_match.group(1))

                save_match = re.search(
                    r"^      - name: Save target cache\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(save_match, f"{job_name} missing Save target cache")
                assert save_match is not None
                save_if = next(
                    (
                        line.strip()
                        for line in save_match.group(1).splitlines()
                        if line.strip().startswith("if:")
                    ),
                    "",
                )
                self.assertEqual(
                    save_if,
                    "if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.target_cache.outputs.cache-hit != 'true'",
                )

        # Read-only PR dry-run cache pruning job must not request actions: write.
        dry_run_body = get_job_body("prune_target_caches_dry_run")
        self.assertIn(
            "if: github.event_name == 'pull_request' && needs.scope.outputs.skip != 'true' && needs.scope.outputs.cache_pruning == 'true'",
            dry_run_body,
        )
        perm_match = re.search(
            r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            dry_run_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(perm_match)
        assert perm_match is not None
        perm_lines = {
            line.strip() for line in perm_match.group(1).splitlines() if line.strip()
        }
        self.assertEqual(
            perm_lines,
            {"actions: read", "contents: read", "pull-requests: read"},
        )
        self.assertNotIn("actions: write", dry_run_body)
        self.assertIn(
            "python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --dry-run",
            dry_run_body,
        )

        # Live prune_target_caches job must remain push-to-main only.
        live_prune_body = get_job_body("prune_target_caches")
        self.assertIn(
            "if: always() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
            live_prune_body,
        )

        # Linux aggregator must depend on and enforce prune_target_caches_dry_run.
        linux_body = get_job_body("linux")
        self.assertIn("prune_target_caches_dry_run", linux_body)

    def init_workspace_repo(self) -> tuple[Path, str]:
        repo, _ = self.init_repo()
        shutil.copy2(ROOT.joinpath("Cargo.toml"), repo / "Cargo.toml")
        for manifest in sorted((ROOT / "crates").glob("*/Cargo.toml")):
            rel_dir = manifest.parent.relative_to(ROOT)
            dest_dir = repo / rel_dir
            dest_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(manifest, dest_dir / "Cargo.toml")
            if (manifest.parent / "src" / "lib.rs").is_file():
                src_dir = dest_dir / "src"
                src_dir.mkdir(parents=True, exist_ok=True)
                (src_dir / "lib.rs").write_text("// stub\n", encoding="utf-8")
        git(repo, "add", "Cargo.toml", "crates")
        git(repo, "commit", "-m", "workspace manifests")
        return repo, git(repo, "rev-parse", "HEAD")

    def test_check_mode_pr_secondary_lane_closures_against_real_workspace(self) -> None:
        repo, base = self.init_workspace_repo()
        cases = (
            ("sim_tests_only", ["crates/pqvcs-server-sim/tests/pr545.rs"], False, False, False),
            ("bench_crate_only", ["crates/pqvcs-bench/src/lib.rs"], False, False, False),
            ("hosted_service_no_doctest", ["crates/pqvcs-hosted-service/src/lib.rs"], False, False, False),
            ("hosted_store_no_doctest", ["crates/pqvcs-hosted-store/src/lib.rs"], False, False, False),
            ("sim_lib_no_doctest_dep", ["crates/pqvcs-server-sim/src/lib.rs"], False, False, False),
            ("concealment_doctest", ["crates/pqvcs-server-concealment/src/lib.rs"], False, False, True),
            ("server_ops_e5", ["crates/pqvcs-server-ops/src/lib.rs"], False, False, True),
            ("wire_test_support_dev_dep_of_e5_root", ["crates/pqvcs-wire-test-support/src/lib.rs"], False, False, True),
            ("sign_no_default_only", ["crates/pqvcs-sign/src/lib.rs"], False, True, False),
            ("cli_fault_and_no_default", ["crates/pqvcs-cli/src/main.rs"], True, True, False),
            ("kernel_fault_and_no_default_decoupled_from_e5", ["crates/pqvcs-kernel/src/lib.rs"], True, True, False),
            ("wire_all_closures", ["crates/pqvcs-wire/src/lib.rs"], True, True, True),
            ("sim_tests_plus_readme", ["crates/pqvcs-server-sim/tests/pr545.rs", "README.md"], False, False, False),
            ("sim_tests_plus_ci_scope_fails_closed", ["crates/pqvcs-server-sim/tests/pr545.rs", "scripts/ci-scope.sh"], True, True, True),
        )
        for idx, (label, rel_paths, exp_fault, exp_no_default, exp_e5) in enumerate(cases):
            with self.subTest(case=label):
                git(repo, "checkout", "-B", f"pr-{idx}", base)
                for rel_path in rel_paths:
                    target = repo / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(f"// change {label}\n", encoding="utf-8")
                    git(repo, "add", rel_path)
                git(repo, "commit", "-m", label)
                head = git(repo, "rev-parse", "HEAD")

                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(
                        True,
                        False,
                        sign_action=any(p.startswith("crates/pqvcs-sign/") for p in rel_paths),
                        fault=exp_fault,
                        no_default=exp_no_default,
                        e5=exp_e5,
                    ),
                )

    def test_check_mode_pr_doctest_enabled_crate_and_dev_dep_trigger_e5(self) -> None:
        repo, _ = self.init_workspace_repo()
        hosted_manifest = repo / "crates" / "pqvcs-hosted-service" / "Cargo.toml"
        hosted_manifest.write_text(
            hosted_manifest.read_text(encoding="utf-8").replace("doctest = false\n", ""),
            encoding="utf-8",
        )
        git(repo, "add", "crates/pqvcs-hosted-service/Cargo.toml")
        git(repo, "commit", "-m", "enable doctests on pqvcs-hosted-service")
        base = git(repo, "rev-parse", "HEAD")

        cases = (
            ("hosted_service_doctest", "crates/pqvcs-hosted-service/src/lib.rs"),
            ("sim_lib_dev_dep_of_doctest", "crates/pqvcs-server-sim/src/lib.rs"),
        )
        for idx, (label, rel_path) in enumerate(cases):
            with self.subTest(case=label):
                git(repo, "checkout", "-B", f"doctest-{idx}", base)
                target = repo / rel_path
                target.write_text(f"// change {label}\n", encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", label)
                head = git(repo, "rev-parse", "HEAD")

                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(
                        True,
                        False,
                        sign_action=False,
                        fault=False,
                        no_default=False,
                        e5=True,
                    ),
                )

    def test_check_mode_pr_fail_closed_triggers_and_graph_errors(self) -> None:
        repo, base = self.init_workspace_repo()
        fail_closed_cases = (
            ("root_cargo_toml", "Cargo.toml", False, True, True, False),
            ("cargo_lock", "Cargo.lock", False, True, True, False),
            ("rust_toolchain", "rust-toolchain.toml", False, True, True, False),
            ("cargo_config", ".cargo/config.toml", False, True, True, False),
            ("deny_toml", "deny.toml", False, True, True, False),
            ("supply_chain", "supply-chain/approved-graph.toml", False, True, True, False),
            ("check_sh", "scripts/check.sh", False, True, False, True),
            ("check_ps1", "scripts/check.ps1", False, False, True, True),
            ("check_workflow", ".github/workflows/check.yml", True, True, True, True),
            ("sidecar_other", "sidecars/other/src/main.rs", False, True, True, False),
            ("unknown_crate_dir", "crates/pqvcs-unknown/src/lib.rs", False, True, True, False),
            ("unknown_top_level", "new-top-level/file.txt", False, True, True, False),
        )
        for idx, (label, rel_path, exp_actions, exp_linux_rust, exp_windows_rust, exp_cache_pruning) in enumerate(fail_closed_cases):
            with self.subTest(case=label):
                git(repo, "checkout", "-B", f"fc-{idx}", base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                if rel_path == "Cargo.toml":
                    target.write_text(target.read_text(encoding="utf-8") + "\n# touch\n", encoding="utf-8")
                else:
                    target.write_text(f"# touch {label}\n", encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", label)
                head = git(repo, "rev-parse", "HEAD")

                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(
                        True,
                        exp_actions,
                        linux_rust=exp_linux_rust,
                        windows_rust=exp_windows_rust,
                        cache_pruning=exp_cache_pruning,
                        sign_action=rel_path in {
                            "Cargo.toml",
                            "Cargo.lock",
                            "rust-toolchain.toml",
                            ".github/workflows/check.yml",
                        },
                        fault=True,
                        no_default=True,
                        e5=True,
                    ),
                )

        # Malformed root Cargo.toml on an isolated crate PR must fail closed.
        git(repo, "checkout", "-B", "bad-manifest", base)
        sim_test = repo / "crates" / "pqvcs-server-sim" / "tests" / "case.rs"
        sim_test.parent.mkdir(parents=True, exist_ok=True)
        sim_test.write_text("// isolated\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-sim/tests/case.rs")
        git(repo, "commit", "-m", "isolated sim test")
        head = git(repo, "rev-parse", "HEAD")
        (repo / "Cargo.toml").write_text("[workspace\nbroken toml\n", encoding="utf-8")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(out, expected_check_outputs(True, False, fault=True, no_default=True, e5=True))

    def test_check_mode_non_pr_events_always_enable_all_secondary_lanes(self) -> None:
        repo, base = self.init_workspace_repo()
        sim_test = repo / "crates" / "pqvcs-server-sim" / "tests" / "pr545.rs"
        sim_test.parent.mkdir(parents=True, exist_ok=True)
        sim_test.write_text("// isolated test\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-sim/tests/pr545.rs")
        git(repo, "commit", "-m", "isolated sim test")
        head = git(repo, "rev-parse", "HEAD")

        # Push to main with an isolated crate change still runs all secondary lanes.
        bin_dir, config_path, _ = self.install_gh_json_stub()
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 900,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": base,
                                }
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        push_out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "901",
            },
            mode="check",
        )
        self.assertEqual(push_out, expected_check_outputs(True, False, fault=True, no_default=True, e5=True))

        # workflow_dispatch and schedule always fail closed with all secondary lanes enabled.
        for event in ("workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": event,
                        "BASE_SHA": head,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(True, True, cache_pruning=True, fault=True, no_default=True, e5=True),
                )

    def test_check_workflow_secondary_lane_gating_and_gate_contracts(self) -> None:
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

        scope_body = job_body("scope")
        for expected in (
            "fault: ${{ steps.scope.outputs.fault }}",
            "no_default: ${{ steps.scope.outputs.no_default }}",
            "e5: ${{ steps.scope.outputs.e5 }}",
            "linux_secondary_lanes: ${{ steps.scope.outputs.linux_secondary_lanes }}",
            "windows_secondary_lanes: ${{ steps.scope.outputs.windows_secondary_lanes }}",
        ):
            self.assertIn(expected, scope_body)

        linux_secondary = job_body("linux_secondary")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.linux_rust == 'true' && (needs.scope.outputs.fault == 'true' || needs.scope.outputs.no_default == 'true' || needs.scope.outputs.e5 == 'true')",
            linux_secondary,
        )
        self.assertIn(
            "lane: ${{ fromJSON(needs.scope.outputs.linux_secondary_lanes || '[]') }}",
            linux_secondary,
        )

        windows_build = job_body("windows_build")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.cache_pruning == 'true')",
            windows_build,
        )
        upload_archive_match = re.search(
            r"^      - name: Upload Windows nextest archive\n(.*?)(?=^      - |\Z)",
            windows_build,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            upload_archive_match,
            "missing Upload Windows nextest archive step in windows_build",
        )
        assert upload_archive_match is not None
        self.assertIn(
            "if: github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci')",
            upload_archive_match.group(1),
        )

        windows_secondary = job_body("windows_secondary")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && (needs.scope.outputs.fault == 'true' || needs.scope.outputs.no_default == 'true' || needs.scope.outputs.e5 == 'true')",
            windows_secondary,
        )
        self.assertIn(
            "lane: ${{ fromJSON(needs.scope.outputs.windows_secondary_lanes || '[]') }}",
            windows_secondary,
        )
        for removed_job in ("windows_fault_build", "windows_fault"):
            self.assertNotIn(f"\n  {removed_job}:\n", workflow_text)

        # Exercise check (linux) gate script with per-lane combinations.
        linux_gate_match = re.search(
            r"^      - name: Require Linux checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            job_body("linux"),
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(linux_gate_match)
        assert linux_gate_match is not None
        linux_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in linux_gate_match.group(1).splitlines()
        )

        linux_cases = (
            (
                "all_secondary_disabled_and_skipped_passes_without_verify",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "e5_only_succeeds_without_four_lane_verify",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "e5_enabled_but_secondary_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "LINUX_SECONDARY_LANES": '["E5"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "fault_and_no_default_enabled_verifies_evidence",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "true",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection"]',
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "success",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=true",
            ),
            (
                "missing_scope_flags_fail_closed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "",
                    "SCOPE_NO_DEFAULT": "",
                    "SCOPE_E5": "",
                    "LINUX_SECONDARY_LANES": "",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "success",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "success",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "static_scripts_only_with_linux_static_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "success",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "static_scripts_only_with_linux_static_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "static_scripts_only_with_linux_static_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_CONFORMANCE_STATIC": "false",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "failure",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "conformance_static_only_with_job_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "success",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                0,
                "verify=false",
            ),
            (
                "conformance_static_only_with_job_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
            (
                "conformance_static_only_with_job_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_LINUX_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "false",
                    "SCOPE_CONFORMANCE_STATIC": "true",
                    "SCOPE_ACTIONS": "false",
                    "SCOPE_SIGN_ACTION": "false",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "LINUX_SECONDARY_LANES": "[]",
                    "LINUX_AUTOMATION_RESULT": "success",
                    "LINUX_CONFORMANCE_STATIC_RESULT": "failure",
                    "LINUX_BUILD_RESULT": "skipped",
                    "LINUX_STATIC_RESULT": "skipped",
                    "LINUX_SECONDARY_RESULT": "skipped",
                    "LINUX_SHARD_RESULT": "skipped",
                    "LINUX_SIGN_ACTION_RESULT": "skipped",
                    "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
                },
                1,
                None,
            ),
        )

        with tempfile.TemporaryDirectory() as tmp:
            for label, env_overrides, expected_rc, expected_verify in linux_cases:
                with self.subTest(linux_gate_case=label):
                    gh_output = Path(tmp) / f"linux_{label}.out"
                    gh_output.write_text("", encoding="utf-8")
                    env = os.environ.copy()
                    env["SCOPE_CONFORMANCE_STATIC"] = "false"
                    env["LINUX_CONFORMANCE_STATIC_RESULT"] = "skipped"
                    env.update(env_overrides)
                    env["GITHUB_OUTPUT"] = str(gh_output)
                    proc = subprocess.run(
                        [BASH, "-e", "-c", linux_gate_script],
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

        # Exercise check (windows) gate script with per-lane combinations.
        windows_gate_body = job_body("windows")
        self.assertIn(
            "SCOPE_CACHE_PRUNING: ${{ needs.scope.outputs.cache_pruning }}",
            windows_gate_body,
        )
        windows_gate_match = re.search(
            r"^      - name: Require Windows checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            windows_gate_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(windows_gate_match)
        assert windows_gate_match is not None
        windows_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in windows_gate_match.group(1).splitlines()
        )

        windows_cases = (
            (
                "all_secondary_disabled_and_skipped_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "e5_only_with_fault_disabled_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": '["E5"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "success",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "e5_enabled_but_windows_secondary_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "true",
                    "WINDOWS_SECONDARY_LANES": '["E5"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "fault_only_enabled_and_windows_secondary_succeeded_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": '["FaultTests"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "success",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                0,
            ),
            (
                "fault_only_enabled_but_windows_secondary_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "true",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": '["FaultTests"]',
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "all_secondary_disabled_but_windows_secondary_failed_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "failure",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "pr_without_full_ci_allows_skipped_windows_shard",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_or_cache_pruning_allows_skipped_windows_build",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "pr_without_full_ci_with_failed_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "failure",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "push_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "push",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "full_ci_pr_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "true",
                    "SCOPE_CACHE_PRUNING": "false",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "cache_pruning_pr_with_skipped_windows_build_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "cache_pruning_pr_with_succeeded_windows_build_and_skipped_shard_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "pull_request",
                    "FULL_CI": "false",
                    "SCOPE_CACHE_PRUNING": "true",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "push_with_skipped_windows_shard_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "EVENT_NAME": "push",
                    "FULL_CI": "false",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "missing_scope_flags_fail_closed",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "true",
                    "SCOPE_FAULT": "",
                    "SCOPE_NO_DEFAULT": "",
                    "SCOPE_E5": "",
                    "WINDOWS_SECONDARY_LANES": "",
                    "WINDOWS_BUILD_RESULT": "success",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "success",
                },
                1,
            ),
            (
                "static_scripts_only_with_windows_static_success_passes",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "success",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                0,
            ),
            (
                "static_scripts_only_with_windows_static_skipped_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "skipped",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
            (
                "static_scripts_only_with_windows_static_failure_fails",
                {
                    "SCOPE_RESULT": "success",
                    "SCOPE_SKIP": "false",
                    "SCOPE_WINDOWS_RUST": "false",
                    "SCOPE_STATIC_SCRIPTS": "true",
                    "SCOPE_FAULT": "false",
                    "SCOPE_NO_DEFAULT": "false",
                    "SCOPE_E5": "false",
                    "WINDOWS_SECONDARY_LANES": "[]",
                    "WINDOWS_BUILD_RESULT": "skipped",
                    "WINDOWS_STATIC_RESULT": "failure",
                    "WINDOWS_SECONDARY_RESULT": "skipped",
                    "WINDOWS_SHARD_RESULT": "skipped",
                },
                1,
            ),
        )

        for label, env_overrides, expected_rc in windows_cases:
            with self.subTest(windows_gate_case=label):
                env = os.environ.copy()
                env.update(env_overrides)
                proc = subprocess.run(
                    [BASH, "-e", "-c", windows_gate_script],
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


    def test_static_jobs_check_preinstalled_cargo_deny_before_cache(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        for job_name in ("linux_static", "windows_static"):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                preinstalled_pos = job_body.find("- name: Check preinstalled cargo-deny")
                cache_pos = job_body.find("- name: Cache cargo-deny")
                install_pos = job_body.find("- name: Install cargo-deny")
                self.assertGreater(preinstalled_pos, -1)
                self.assertGreater(cache_pos, preinstalled_pos)
                self.assertGreater(install_pos, cache_pos)

                cache_step = re.search(
                    r"^      - name: Cache cargo-deny\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(cache_step)
                assert cache_step is not None
                cache_lines = {line.strip() for line in cache_step.group(1).splitlines()}
                self.assertIn("id: cargo_deny_cache", cache_lines)
                self.assertIn(
                    "if: runner.environment == 'github-hosted' && steps.preinstalled.outputs.deny != 'true'",
                    cache_lines,
                )

                install_step = re.search(
                    r"^      - name: Install cargo-deny\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(install_step)
                assert install_step is not None
                install_lines = {line.strip() for line in install_step.group(1).splitlines()}
                self.assertIn(
                    "if: steps.preinstalled.outputs.deny != 'true' && steps.cargo_deny_cache.outputs.cache-hit != 'true'",
                    install_lines,
                )

    def test_non_rust_paths_and_static_scripts_scope_and_allowlist(self) -> None:
        non_rust_paths = (
            "infra/pulumi/.gitignore",
            "infra/pulumi/Pulumi.dev.yaml",
            "infra/pulumi/Pulumi.yaml",
            "infra/pulumi/esc/ordinality-dev.yaml",
            "infra/pulumi/index.ts",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/package.json",
            "infra/pulumi/policy/PulumiPolicy.yaml",
            "infra/pulumi/policy/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/tsconfig.json",
            "infra/pulumi/tsconfig.json",
            "scripts/install-ord.ps1",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            ".github/badges/license-apache-2.0.svg",
            "Dockerfile",
            ".dockerignore",
            ".devcontainer/devcontainer.json",
        )
        static_script_paths = (
            "scripts/check_fmt.py",
            "scripts/test_check_fmt.py",
            "scripts/check-legacy-names.py",
            "scripts/check-no-path-attrs.py",
            "scripts/check-wildcard-reexports.py",
            "scripts/check-file-size-ratchet.py",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/check-cli-docs-coverage.py",
            "scripts/prune-target-cache.py",
            "scripts/test_artifact_schemas.py",
            "scripts/validate_artifact_schemas.py",
            "scripts/test_doc_honesty.py",
        )

        # Empty diff must fail open to static_scripts=true and conformance_static=true as well.
        for mode in ("check", "codeql"):
            empty_out = self.run_classify_stdin("", mode=mode, include_metadata=True)
            self.assertEqual(empty_out["static_scripts"], "true")
            self.assertEqual(empty_out["conformance_static"], "true")
            self.assertEqual(empty_out["rust"], "true")

        for path in non_rust_paths:
            for mode in ("check", "codeql"):
                with self.subTest(non_rust_path=path, mode=mode):
                    out = self.run_classify_stdin(f"{path}\n", mode=mode, include_metadata=True)
                    self.assertEqual(out["rust"], "false")
                    self.assertEqual(out["linux_rust"], "false")
                    self.assertEqual(out["windows_rust"], "false")
                    self.assertEqual(out["static_scripts"], "false")
                    self.assertEqual(out["deps"], "false")

        for path in static_script_paths:
            with self.subTest(static_script_path=path):
                out_check = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out_check["static_scripts"], "true")
                self.assertEqual(out_check["rust"], "false")
                self.assertEqual(out_check["linux_rust"], "false")
                self.assertEqual(out_check["windows_rust"], "false")
                self.assertEqual(out_check["deps"], "false")
                self.assertEqual(out_check["tier"], "automation")

                out_codeql = self.run_classify_stdin(f"{path}\n", mode="codeql", include_metadata=True)
                self.assertEqual(out_codeql["static_scripts"], "true")
                self.assertEqual(out_codeql["rust"], "false")

        # All 20 non-Rust paths and 12 static scripts must remain allowlisted in ci-scope-graph.py
        # when paired with a crate-local change that needs no secondary lanes.
        for path in (*non_rust_paths, *static_script_paths):
            with self.subTest(graph_allowlist_path=path):
                proc = subprocess.run(
                    [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                    input=f"crates/pqvcs-bench/src/lib.rs\n{path}\n",
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(
                    parse_kv(proc.stdout),
                    {"fault": "false", "no_default": "false", "e5": "false"},
                )

        # Preserve existing Rust and dependency coverage for artifacts/* and sidecars/sentry-telemetry/Cargo.{toml,lock}.
        artifact_out = self.run_classify_stdin(
            "artifacts/m5-handoff/m5-handoff-packet.schema.json\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(artifact_out["rust"], "true")
        self.assertEqual(artifact_out["linux_rust"], "true")
        self.assertEqual(artifact_out["windows_rust"], "true")
        self.assertEqual(artifact_out["static_scripts"], "false")

        for sidecar_manifest in (
            "sidecars/sentry-telemetry/Cargo.toml",
            "sidecars/sentry-telemetry/Cargo.lock",
        ):
            with self.subTest(sidecar_manifest=sidecar_manifest):
                out = self.run_classify_stdin(
                    f"{sidecar_manifest}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out["deps"], "true")
                self.assertEqual(out["tier"], "high-risk-core")

        # Verify GHA check mode emits static_scripts=true on static-script-only and mixed PR diffs.
        repo, base = self.init_workspace_repo()
        git(repo, "checkout", "-B", "static-only", base)
        target = repo / "scripts" / "check_fmt.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# static script edit\n", encoding="utf-8")
        git(repo, "add", "scripts/check_fmt.py")
        git(repo, "commit", "-m", "edit static script")
        static_head = git(repo, "rev-parse", "HEAD")

        static_gha = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": static_head},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(static_gha["static_scripts"], "true")
        self.assertEqual(static_gha["rust"], "false")
        self.assertEqual(static_gha["linux_rust"], "false")
        self.assertEqual(static_gha["windows_rust"], "false")
        self.assertEqual(static_gha["tier"], "automation")
        self.assertEqual(static_gha["fault"], "false")
        self.assertEqual(static_gha["no_default"], "false")
        self.assertEqual(static_gha["e5"], "false")

        git(repo, "checkout", "-B", "static-plus-crate", base)
        (repo / "scripts").mkdir(parents=True, exist_ok=True)
        (repo / "scripts" / "check_fmt.py").write_text("# static script edit\n", encoding="utf-8")
        (repo / "crates" / "pqvcs-bench" / "src" / "lib.rs").write_text("// bench\n", encoding="utf-8")
        git(repo, "add", "scripts/check_fmt.py", "crates/pqvcs-bench/src/lib.rs")
        git(repo, "commit", "-m", "edit static script and bench crate")
        mixed_head = git(repo, "rev-parse", "HEAD")

        mixed_gha = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": mixed_head},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(mixed_gha["static_scripts"], "true")
        self.assertEqual(mixed_gha["rust"], "true")
        self.assertEqual(mixed_gha["linux_rust"], "true")
        self.assertEqual(mixed_gha["windows_rust"], "true")
        self.assertEqual(mixed_gha["tier"], "crate-local")
        self.assertEqual(mixed_gha["fault"], "false")
        self.assertEqual(mixed_gha["no_default"], "false")
        self.assertEqual(mixed_gha["e5"], "false")

        # Sidecar Cargo.toml in GHA check mode still promotes rust=true and fails closed on secondary lanes.
        git(repo, "checkout", "-B", "sidecar-cargo", base)
        sidecar_toml = repo / "sidecars" / "sentry-telemetry" / "Cargo.toml"
        sidecar_toml.parent.mkdir(parents=True, exist_ok=True)
        sidecar_toml.write_text("[package]\nname = \"sentry-telemetry\"\n", encoding="utf-8")
        git(repo, "add", "sidecars/sentry-telemetry/Cargo.toml")
        git(repo, "commit", "-m", "edit sidecar cargo toml")
        sidecar_head = git(repo, "rev-parse", "HEAD")

        sidecar_gha = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": sidecar_head},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(sidecar_gha["rust"], "true")
        self.assertEqual(sidecar_gha["linux_rust"], "true")
        self.assertEqual(sidecar_gha["windows_rust"], "true")
        self.assertEqual(sidecar_gha["fault"], "true")
        self.assertEqual(sidecar_gha["no_default"], "true")
        self.assertEqual(sidecar_gha["e5"], "true")

    def test_macos_rust_scope_and_workflow_contract(self) -> None:
        cases = (
            ("crates/pqvcs-cli/src/main.rs\n", "true"),
            ("Cargo.toml\n", "true"),
            ("Cargo.lock\n", "true"),
            ("scripts/check.sh\n", "true"),
            ("scripts/cargo-env.sh\n", "true"),
            (".github/workflows/check.yml\n", "true"),
            ("actions/setup-rust-toolchain/action.yml\n", "true"),
            ("scripts/check.ps1\n", "false"),
            ("scripts/sccache-probe.sh\n", "false"),
            ("README.md\n", "false"),
            ("docs/onramp/README.md\n", "false"),
            ("", "true"),
        )
        for paths, expected_macos_rust in cases:
            with self.subTest(paths=paths.strip() or "<empty>"):
                out = self.run_classify_stdin(paths, mode="check", include_metadata=True)
                self.assertEqual(out["macos_rust"], expected_macos_rust)

        # In GHA check mode, deps=true (e.g. deny.toml) promotes macos_rust=true.
        repo, base_sha = self.init_repo()
        (repo / "deny.toml").write_text("# test\n", encoding="utf-8")
        git(repo, "add", "deny.toml")
        git(repo, "commit", "-m", "touch deny.toml")
        head_sha = git(repo, "rev-parse", "HEAD")
        gha_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_out["macos_rust"], "true")

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        scope_match = re.search(
            r"^  scope:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(scope_match)
        assert scope_match is not None
        self.assertIn(
            "macos_rust: ${{ steps.scope.outputs.macos_rust }}",
            scope_match.group(1),
        )

        macos_match = re.search(
            r"^  macos:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(macos_match, "missing macos job in check.yml")
        assert macos_match is not None
        macos_body = macos_match.group(1)
        self.assertIn("runs-on: macos-15", macos_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.macos_rust == 'true'",
            macos_body,
        )
        self.assertNotIn("mold", macos_body)
        self.assertIn("--no-default-features", macos_body)
        self.assertIn("--features fault-injection", macos_body)

        toolchain_action = (
            ROOT / "actions" / "setup-rust-toolchain" / "action.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("aarch64-apple-darwin", toolchain_action)
        self.assertIn("x86_64-apple-darwin", toolchain_action)

    def test_compile_jobs_disable_debuginfo(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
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
                job_body = job_match.group(1)

                env_match = re.search(
                    r"^    env:\n((?:      [^\n]*\n)*)",
                    job_body,
                    flags=re.MULTILINE,
                )
                self.assertIsNotNone(env_match, f"missing env block in job {job_name}")
                assert env_match is not None
                env_lines = {line.strip() for line in env_match.group(1).splitlines()}
                self.assertIn("CARGO_PROFILE_DEV_DEBUG: 0", env_lines)
                self.assertIn("CARGO_PROFILE_TEST_DEBUG: 0", env_lines)

    def test_conformance_and_binary_conformance_scope_and_workflow_contract(self) -> None:
        # Fail-open defaults on empty/whitespace stdin in both check and codeql modes.
        for mode in ("check", "codeql"):
            for raw in ("", "\n  \n"):
                with self.subTest(fail_open_mode=mode, raw=raw):
                    out = self.run_classify_stdin(raw, mode=mode, include_metadata=True)
                    self.assertEqual(out["conformance_static"], "true")
                    self.assertEqual(out["binary_conformance"], "true")
                    self.assertEqual(out["rust"], "true")

        # Static milestone files classify as conformance_static=true, binary_conformance=false,
        # rust=false, tier=milestone-python.
        for path in (
            "docs/m4/operations-guide.md",
            "docs/m4/wire_table_data.py",
            "docs/m5/test_proof_fixtures.py",
            "docs/m6/test_local_baseline.py",
            "docs/m7/wire-vectors/manifest.json",
            "docs/m8/compatibility-manifest.json",
        ):
            with self.subTest(static_conformance_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["windows_rust"], "false")
                self.assertEqual(out["macos_rust"], "false")
                self.assertEqual(out["conformance_static"], "true")
                self.assertEqual(out["binary_conformance"], "false")
                self.assertEqual(out["tier"], "milestone-python")
                self.assertEqual(out["affected_crates"], "")

        # Non-milestone docs do not trigger conformance_static or binary_conformance.
        for path in ("docs/architecture.md", "README.md", "docs/m9/README.md"):
            with self.subTest(non_milestone_doc=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["conformance_static"], "false")
                self.assertEqual(out["binary_conformance"], "false")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["tier"], "docs")

        # Binary conformance trigger paths set binary_conformance=true and promote GHA check mode
        # to linux_rust=true, windows_rust=true, and e5=true.
        binary_paths = (
            ("docs/m8/test_qualification_cases.py", "false", "true"),
            ("docs/m7/protected_journey_evidence.py", "false", "true"),
            ("scripts/m8-check.py", "false", "true"),
            ("scripts/m8_replay.py", "false", "true"),
            ("docs/m8/qualification-case-registry.json", "true", "false"),
            ("docs/m8/qualification-evidence-schema.json", "true", "false"),
            ("docs/m8/disposable-topology-contract.md", "true", "false"),
            ("docs/m8/tasks.md", "true", "false"),
            ("scripts/m8_matrix.py", "true", "false"),
        )
        for path, expected_conformance_static, expected_stdin_rust in binary_paths:
            with self.subTest(binary_stdin_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["rust"], expected_stdin_rust)
                self.assertEqual(out["linux_rust"], expected_stdin_rust)
                self.assertEqual(out["windows_rust"], expected_stdin_rust)
                self.assertEqual(out["macos_rust"], "false")
                self.assertEqual(out["conformance_static"], expected_conformance_static)
                self.assertEqual(out["binary_conformance"], "true")
                self.assertEqual(out["tier"], "milestone-python")

        # GHA check mode: static conformance PR does NOT trigger Rust builds;
        # binary conformance PR promotes rust, linux_rust, windows_rust, and e5.
        repo, base_sha = self.init_repo()
        # Copy real workspace Cargo manifests so ci-scope-graph.py succeeds.
        shutil.copy2(ROOT / "Cargo.toml", repo / "Cargo.toml")
        for member_cargo in (ROOT / "crates").glob("*/Cargo.toml"):
            rel = member_cargo.relative_to(ROOT)
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(member_cargo, repo / rel)

        static_file = repo / "docs" / "m4" / "operations-guide.md"
        static_file.parent.mkdir(parents=True, exist_ok=True)
        static_file.write_text("# Operations Guide\n", encoding="utf-8")
        git(repo, "add", "docs/m4/operations-guide.md")
        git(repo, "commit", "-m", "edit static milestone doc")
        static_sha = git(repo, "rev-parse", "HEAD")

        static_gha = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base_sha,
                "HEAD_SHA": static_sha,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(static_gha["rust"], "false")
        self.assertEqual(static_gha["linux_rust"], "false")
        self.assertEqual(static_gha["windows_rust"], "false")
        self.assertEqual(static_gha["macos_rust"], "false")
        self.assertEqual(static_gha["conformance_static"], "true")
        self.assertEqual(static_gha["binary_conformance"], "false")
        self.assertEqual(static_gha["e5"], "false")
        self.assertEqual(static_gha["linux_secondary_lanes"], "[]")
        self.assertEqual(static_gha["windows_secondary_lanes"], "[]")
        self.assertEqual(static_gha["tier"], "milestone-python")

        qual_file = repo / "docs" / "m8" / "qualification-case-registry.json"
        qual_file.parent.mkdir(parents=True, exist_ok=True)
        qual_file.write_text("{}\n", encoding="utf-8")
        git(repo, "add", "docs/m8/qualification-case-registry.json")
        git(repo, "commit", "-m", "edit binary qualification input")
        binary_sha = git(repo, "rev-parse", "HEAD")

        binary_gha = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": static_sha,
                "HEAD_SHA": binary_sha,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(binary_gha["rust"], "true")
        self.assertEqual(binary_gha["linux_rust"], "true")
        self.assertEqual(binary_gha["windows_rust"], "true")
        self.assertEqual(binary_gha["macos_rust"], "false")
        self.assertEqual(binary_gha["conformance_static"], "true")
        self.assertEqual(binary_gha["binary_conformance"], "true")
        self.assertEqual(binary_gha["fault"], "false")
        self.assertEqual(binary_gha["no_default"], "false")
        self.assertEqual(binary_gha["e5"], "true")
        self.assertEqual(binary_gha["linux_secondary_lanes"], '["E5"]')
        self.assertEqual(binary_gha["windows_secondary_lanes"], '["E5"]')

        # Verify workflow_dispatch fails open on conformance_static and binary_conformance.
        dispatch_gha = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "workflow_dispatch"},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(dispatch_gha["conformance_static"], "true")
        self.assertEqual(dispatch_gha["binary_conformance"], "true")
        self.assertEqual(dispatch_gha["rust"], "true")
        self.assertEqual(dispatch_gha["e5"], "true")

        # Verify check.yml wires scope outputs, linux_conformance_static job, and linux aggregator.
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

        scope_block = job_block("scope")
        self.assertIn(
            "conformance_static: ${{ steps.scope.outputs.conformance_static }}",
            scope_block,
        )
        self.assertIn(
            "binary_conformance: ${{ steps.scope.outputs.binary_conformance }}",
            scope_block,
        )

        conformance_block = job_block("linux_conformance_static")
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.conformance_static == 'true' && needs.scope.outputs.linux_rust != 'true'",
            conformance_block,
        )
        self.assertIn("python3 docs/m4/gen_wire_table.py --check", conformance_block)
        self.assertIn("python3 docs/m7/gen_wire_table.py --check", conformance_block)
        self.assertIn("! -name 'test_qualification_cases.py'", conformance_block)

        linux_block = job_block("linux")
        self.assertIn("linux_conformance_static", linux_block)
        self.assertIn(
            "SCOPE_CONFORMANCE_STATIC: ${{ needs.scope.outputs.conformance_static }}",
            linux_block,
        )
        self.assertIn(
            "LINUX_CONFORMANCE_STATIC_RESULT: ${{ needs.linux_conformance_static.result }}",
            linux_block,
        )

    def test_setup_rust_toolchain_action_windows_pwsh_contract(self) -> None:
        action_text = (
            ROOT / "actions" / "setup-rust-toolchain" / "action.yml"
        ).read_text(encoding="utf-8")

        steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
        steps_by_name: dict[str, str] = {}
        for block in steps[1:]:
            first_line = block.splitlines()[0]
            name = first_line.split("- name: ", 1)[1].strip()
            steps_by_name[name] = block

        self.assertIn("Resolve pinned Rust toolchain cache path", steps_by_name)
        self.assertIn("Resolve pinned Rust toolchain cache path (Windows)", steps_by_name)
        self.assertIn("Restore pinned Rust toolchain cache", steps_by_name)
        self.assertIn("Install pinned Rust toolchain", steps_by_name)
        self.assertIn("Install pinned Rust toolchain (Windows)", steps_by_name)
        self.assertIn("Save pinned Rust toolchain cache", steps_by_name)

        unix_resolve = steps_by_name["Resolve pinned Rust toolchain cache path"]
        self.assertIn("id: rust_toolchain_unix", unix_resolve)
        self.assertIn(
            "if: runner.environment == 'github-hosted' && runner.os != 'Windows'",
            unix_resolve,
        )
        self.assertIn("shell: bash", unix_resolve)

        win_resolve = steps_by_name["Resolve pinned Rust toolchain cache path (Windows)"]
        self.assertIn("id: rust_toolchain_windows", win_resolve)
        self.assertIn(
            "if: runner.environment == 'github-hosted' && runner.os == 'Windows'",
            win_resolve,
        )
        self.assertIn("shell: pwsh", win_resolve)
        self.assertIn("$env:RUSTUP_HOME", win_resolve)
        self.assertIn("$env:USERPROFILE", win_resolve)
        self.assertIn("RUNNER_TEMP", win_resolve)
        self.assertIn("rustc -vV", win_resolve)
        self.assertIn("x86_64-pc-windows-msvc", win_resolve)
        self.assertIn("GITHUB_OUTPUT", win_resolve)
        self.assertNotRegex(win_resolve, r"(?i)\$host\s*=")

        cache_expr = (
            "steps.rust_toolchain_windows.outputs.toolchain_dir || "
            "steps.rust_toolchain_unix.outputs.toolchain_dir"
        )
        restore_step = steps_by_name["Restore pinned Rust toolchain cache"]
        self.assertIn(f"({cache_expr}) != ''", restore_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", restore_step)
        self.assertIn(
            "key: rust-toolchain-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}",
            restore_step,
        )

        save_step = steps_by_name["Save pinned Rust toolchain cache"]
        self.assertIn(f"({cache_expr}) != ''", save_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", save_step)

        unix_install = steps_by_name["Install pinned Rust toolchain"]
        self.assertIn("if: runner.os != 'Windows'", unix_install)
        self.assertIn("shell: bash", unix_install)
        self.assertNotIn("runner.environment", unix_install)

        win_install = steps_by_name["Install pinned Rust toolchain (Windows)"]
        self.assertIn("if: runner.os == 'Windows'", win_install)
        self.assertIn("shell: pwsh", win_install)
        self.assertNotIn("runner.environment", win_install)
        self.assertIn("rustup toolchain install", win_install)
        self.assertIn("rustc --version", win_install)
        self.assertIn("cargo --version", win_install)
        self.assertIn("$LASTEXITCODE", win_install)


if __name__ == "__main__":
    unittest.main()
