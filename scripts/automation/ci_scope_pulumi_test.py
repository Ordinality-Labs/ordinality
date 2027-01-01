import re
from pathlib import Path

try:
    from scripts.automation.harness_helpers import extract_workflow_job_body, git
except ModuleNotFoundError:
    from harness_helpers import extract_workflow_job_body, git

ROOT = Path(__file__).resolve().parents[2]
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"

LINUX_GATE_BASE_ENV = {
    "SCOPE_CONFORMANCE_STATIC": "false",
    "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
    "SCOPE_DOCS_STATIC": "false",
    "LINUX_DOCS_STATIC_RESULT": "skipped",
    "SCOPE_PROTOTYPE_BROWSER": "false",
    "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
    "SCOPE_PULUMI": "false",
    "LINUX_PULUMI_RESULT": "skipped",
    "SCOPE_SITE": "false",
    "LINUX_SITE_RESULT": "skipped",
    "SCOPE_APPLIANCE_CONTAINER": "false",
    "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
    "SCOPE_ACTION_COLD": "false",
    "SCOPE_SENTRY_SIDECAR": "false",
    "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
    "LINUX_E5_RESULT": "skipped",
    "LINUX_CLI_SMOKE_RESULT": "skipped",
    "SCOPE_DOCTEST": "false",
}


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
        for path in (
            "README.md",
            "docs/onramp/README.md",
            "infra/pulumi/README.md",
            "infra/pulumi/policy/README.md",
            "crates/pqvcs-cli/src/main.rs",
            "scripts/check.sh",
        ):
            with self.subTest(unrelated_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["pulumi"], "false")
                if path.endswith(".md"):
                    self.assertEqual(out["docs_static"], "true")

        repo, base = self.init_repo()
        policy_ts = repo / "infra" / "pulumi" / "policy" / "index.ts"
        policy_ts.parent.mkdir(parents=True, exist_ok=True)
        policy_ts.write_text("export const ok = true;\n", encoding="utf-8")
        git(repo, "add", "infra/pulumi/policy/index.ts")
        git(repo, "commit", "-m", "edit pulumi policy")
        gha_pulumi = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": git(repo, "rev-parse", "HEAD")},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_pulumi["pulumi"], "true")
        for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
            self.assertEqual(gha_pulumi[key], "false")

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        self.assertIn(
            "pulumi: ${{ steps.scope.outputs.pulumi }}",
            extract_workflow_job_body(workflow_text, "scope"),
        )
        pulumi_body = extract_workflow_job_body(workflow_text, "linux_pulumi")
        self.assertRegex(pulumi_body, r"uses:\s*actions/setup-node@[0-9a-f]{40}")
        for snippet in (
            "runs-on: ubuntu-latest",
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.pulumi == 'true'",
            'node-version: "22"',
            "- name: Restore npm cache",
            "path: ~/.npm",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/policy/package-lock.json",
            "working-directory: infra/pulumi",
            "working-directory: infra/pulumi/policy",
            "npm ci",
            "npm run typecheck",
            "npm run build",
            "- name: Save npm cache",
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.npm_cache.outputs.cache-hit != 'true'",
        ):
            self.assertIn(snippet, pulumi_body)
        self.assertNotIn("cache: npm", pulumi_body)

        linux_body = extract_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match)
        assert needs_match is not None
        self.assertIn("linux_pulumi", [item.strip() for item in needs_match.group(1).split(",")])
        self.assertIn("SCOPE_PULUMI: ${{ needs.scope.outputs.pulumi }}", linux_body)
        self.assertIn("LINUX_PULUMI_RESULT: ${{ needs.linux_pulumi.result }}", linux_body)

        gate_script = self.extract_linux_gate_script(linux_body)

        self.run_gate_script_cases(
            gate_script,
            [
                ("non_rust_pulumi_pr_passes_when_pulumi_succeeds", self.linux_gate_non_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="success"), 0, "verify=false"),
                ("non_rust_pulumi_pr_fails_when_pulumi_skipped", self.linux_gate_non_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="skipped"), 1, None),
                ("non_rust_pulumi_pr_fails_when_pulumi_fails", self.linux_gate_non_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="failure"), 1, None),
                ("rust_and_pulumi_pr_passes_when_pulumi_succeeds", self.linux_gate_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="success"), 0, "verify=true"),
                ("rust_and_pulumi_pr_fails_when_pulumi_fails", self.linux_gate_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="failure"), 1, None),
                ("rust_and_pulumi_pr_fails_when_pulumi_skipped", self.linux_gate_rust_env(SCOPE_PULUMI="true", LINUX_PULUMI_RESULT="skipped"), 1, None),
            ],
            base_env=LINUX_GATE_BASE_ENV,
            use_github_output=True,
            subtest_key="pulumi_gate_case",
        )
