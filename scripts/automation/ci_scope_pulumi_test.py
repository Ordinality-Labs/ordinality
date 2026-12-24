import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


class PulumiCiScopeMixin:
    def test_pulumi_scope_and_workflow_contract(self) -> None:
        for path in (
            "infra/pulumi/index.ts",
            "infra/pulumi/package.json",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/policy/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/package-lock.json",
            "infra/pulumi/policy/tsconfig.json",
            "infra/pulumi/tsconfig.json",
        ):
            with self.subTest(pulumi_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["pulumi"], "true")
                for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
                    self.assertEqual(out[key], "false")

        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check", include_metadata=True)["pulumi"],
            "true",
        )
        for mode in ("check", "codeql"):
            self.assertEqual(self.run_classify_stdin("", mode=mode, include_metadata=True)["pulumi"], "true")
        for path in ("README.md", "docs/onramp/README.md", "crates/pqvcs-cli/src/main.rs", "scripts/check.sh"):
            with self.subTest(unrelated_path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)["pulumi"],
                    "false",
                )

        repo, base = self.init_repo()
        policy_ts = repo / "infra" / "pulumi" / "policy" / "index.ts"
        policy_ts.parent.mkdir(parents=True, exist_ok=True)
        policy_ts.write_text("export const ok = true;\n", encoding="utf-8")
        _git(repo, "add", "infra/pulumi/policy/index.ts")
        _git(repo, "commit", "-m", "edit pulumi policy")
        gha_pulumi = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": _git(repo, "rev-parse", "HEAD")},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_pulumi["pulumi"], "true")
        for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
            self.assertEqual(gha_pulumi[key], "false")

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

        self.assertIn("pulumi: ${{ steps.scope.outputs.pulumi }}", job_body("scope"))
        pulumi_body = job_body("linux_pulumi")
        self.assertRegex(pulumi_body, r"uses:\s*actions/setup-node@[0-9a-f]{40}")
        for snippet in (
            "runs-on: ubuntu-latest",
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.pulumi == 'true'",
            'node-version: "22"',
            "cache: npm",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/policy/package-lock.json",
            "working-directory: infra/pulumi",
            "working-directory: infra/pulumi/policy",
            "npm ci",
            "npm run typecheck",
            "npm run build",
        ):
            self.assertIn(snippet, pulumi_body)

        linux_body = job_body("linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match)
        assert needs_match is not None
        self.assertIn("linux_pulumi", [item.strip() for item in needs_match.group(1).split(",")])
        self.assertIn("SCOPE_PULUMI: ${{ needs.scope.outputs.pulumi }}", linux_body)
        self.assertIn("LINUX_PULUMI_RESULT: ${{ needs.linux_pulumi.result }}", linux_body)
