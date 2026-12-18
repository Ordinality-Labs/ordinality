import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "ci-scope.sh"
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

    def run_classify_stdin(self, paths: str, mode: str | None = None) -> dict[str, str]:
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
        return parse_kv(result.stdout)

    def run_gha_mode(
        self,
        cwd: Path,
        env_overrides: dict[str, str],
        mode: str = "codeql",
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
        return parse_kv(output_file.read_text(encoding="utf-8"))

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
        self.assertEqual(
            self.run_classify_stdin("", mode="codeql"),
            {"rust": "true", "deps": "true", "actions": "true", "docs_conformance": "true"},
        )
        self.assertEqual(
            self.run_classify_stdin("\n  \n", mode="codeql"),
            {"rust": "true", "deps": "true", "actions": "true", "docs_conformance": "true"},
        )
        self.assertEqual(
            self.run_classify_stdin("", mode="check"),
            {"rust": "true", "deps": "true", "actions": "true", "docs_conformance": "true"},
        )
        self.assertEqual(
            self.run_classify_stdin("\n  \n", mode="check"),
            {"rust": "true", "deps": "true", "actions": "true", "docs_conformance": "true"},
        )

    def test_classify_stdin_codeql_workflow_edit_fails_open(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/codeql.yml\n", mode="codeql"),
            {"rust": "true", "deps": "false", "actions": "true", "docs_conformance": "false"},
        )

    def test_classify_stdin_codeql_config_triggers_rust(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/codeql/codeql-config.yml\n", mode="codeql"),
            {"rust": "true", "deps": "false", "actions": "false", "docs_conformance": "false"},
        )

    def test_classify_stdin_scripts_in_codeql_and_check_modes(self) -> None:
        for path in (
            "scripts/check.ps1",
            "scripts/check.sh",
            "scripts/ci-scope.sh",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {"rust": "false", "deps": "false", "actions": "false", "docs_conformance": "false"},
                )
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {"rust": "true", "deps": "false", "actions": "false", "docs_conformance": "true"},
                )

        for rust_script_path in (
            "scripts/helper.rs",
            "scripts/nested/tool.rs",
        ):
            with self.subTest(path=rust_script_path):
                self.assertEqual(
                    self.run_classify_stdin(f"{rust_script_path}\n", mode="codeql"),
                    {"rust": "true", "deps": "false", "actions": "false", "docs_conformance": "false"},
                )

    def test_classify_stdin_non_rust_workflow_and_docs(self) -> None:
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="codeql"),
            {"rust": "false", "deps": "true", "actions": "true", "docs_conformance": "false"},
        )
        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check"),
            {"rust": "true", "deps": "true", "actions": "true", "docs_conformance": "true"},
        )
        self.assertEqual(
            self.run_classify_stdin("actions/sign/action.yml\n", mode="codeql"),
            {"rust": "false", "deps": "false", "actions": "true", "docs_conformance": "false"},
        )
        self.assertEqual(
            self.run_classify_stdin("docs/architecture.md\nREADME.md\n", mode="codeql"),
            {"rust": "false", "deps": "false", "actions": "false", "docs_conformance": "false"},
        )

    def test_classify_stdin_docs_conformance_paths(self) -> None:
        for path in (
            "docs/m4/test_full_verifier.py",
            "docs/m4/standalone-format/vector.json",
            "docs/m5/test_proof_fixtures.py",
            "docs/m5/proof-fixtures/bundle.json",
        ):
            with self.subTest(mode="check", path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "docs_conformance": "true",
                    },
                )
            with self.subTest(mode="codeql", path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="codeql"),
                    {
                        "rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "docs_conformance": "false",
                    },
                )

        for path in ("docs/m6/README.md", "README.md"):
            with self.subTest(unrelated=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check"),
                    {
                        "rust": "false",
                        "deps": "false",
                        "actions": "false",
                        "docs_conformance": "false",
                    },
                )

        for path in (
            "scripts/check.sh",
            "scripts/check.ps1",
            "scripts/ci-scope.sh",
            ".github/workflows/check.yml",
        ):
            with self.subTest(harness=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["rust"], "true")
                self.assertEqual(out["docs_conformance"], "true")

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

    def test_schedule_and_workflow_dispatch_fail_open(self) -> None:
        repo, head = self.init_repo()
        for event in ("schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": event,
                        "BASE_SHA": head,
                        "HEAD_SHA": head,
                    },
                )
                self.assertEqual(
                    out,
                    {"rust": "true", "actions": "true", "docs_conformance": "true"},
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
            {"rust": "false", "actions": "false", "docs_conformance": "false"},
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
            {"rust": "true", "actions": "true", "docs_conformance": "true"},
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
            {"rust": "true", "actions": "true", "docs_conformance": "true"},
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
            {"rust": "true", "actions": "true", "docs_conformance": "true"},
        )

    def test_push_docs_conformance_in_check_mode(self) -> None:
        repo, base = self.init_repo()
        m4_dir = repo / "docs" / "m4"
        m4_dir.mkdir(parents=True)
        (m4_dir / "test_full_verifier.py").write_text("# test\n", encoding="utf-8")
        git(repo, "add", "docs/m4/test_full_verifier.py")
        git(repo, "commit", "-m", "m4 conformance change")
        head = git(repo, "rev-parse", "HEAD")

        out = self.run_gha_mode(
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
            out,
            {"rust": "false", "actions": "false", "docs_conformance": "true"},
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
            {"rust": "false", "actions": "true", "docs_conformance": "false"},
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
            {"rust": "false", "actions": "true", "docs_conformance": "false"},
        )

        # Rename from Rust file to docs via previous_filename still triggers rust=true.
        stub_output.write_text("docs/moved.md\tcrates/pqvcs-kernel/src/lib.rs\n", encoding="utf-8")
        renamed = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            renamed,
            {"rust": "true", "actions": "false", "docs_conformance": "false"},
        )

        # Exactly 300 files hits compare ceiling and fails open.
        stub_output.write_text(
            "".join(f"docs/file-{i}.md\t\n" for i in range(300)),
            encoding="utf-8",
        )
        ceiling = self.run_gha_mode(repo, base_env)
        self.assertEqual(
            ceiling,
            {"rust": "true", "actions": "true", "docs_conformance": "true"},
        )


if __name__ == "__main__":
    unittest.main()
