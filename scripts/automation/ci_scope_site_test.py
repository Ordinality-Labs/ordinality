import re
from pathlib import Path

try:
    from scripts.automation.ci_scope_pulumi_test import LINUX_GATE_BASE_ENV
    from scripts.automation.harness_helpers import extract_workflow_job_body, git
except ModuleNotFoundError:
    from ci_scope_pulumi_test import LINUX_GATE_BASE_ENV
    from harness_helpers import extract_workflow_job_body, git

ROOT = Path(__file__).resolve().parents[2]
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
SITE_AUDIT_WORKFLOW = ROOT / ".github" / "workflows" / "site-audit.yml"


class SiteCiScopeMixin:
    def test_site_scope_and_workflow_contract(self) -> None:
        for path in (
            "site/build.mjs",
            "site/smoke.mjs",
            "site/src/worker.mjs",
            "site/src/pages/index.html",
            "site/wrangler.toml",
            "site/site_audit.py",
        ):
            with self.subTest(site_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["site"], "true")
                self.assertEqual(out["automation"], "true")
                self.assertEqual(out["docs_static"], "true")
                for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
                    self.assertEqual(out[key], "false", f"expected {key}=false for {path}")

        for path in (
            "docs/prototypes/tokens.css",
            "README.md",
            "docs/format-spec/README.md",
            "docs/index.md",
            "docs/SUMMARY.md",
            "docs/prototypes/prototype_audit.py",
            "docs/prototypes/test_prototype_site_audit.py",
        ):
            with self.subTest(site_parity_doc_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["site"], "true", f"expected site=true for {path}")
                for key in ("rust", "rust_compile", "linux_rust", "windows_rust", "macos_rust"):
                    self.assertEqual(out[key], "false", f"expected {key}=false for {path}")

        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check", include_metadata=True)["site"],
            "true",
        )
        for mode in ("check", "codeql"):
            self.assertEqual(self.run_classify_stdin("", mode=mode, include_metadata=True)["site"], "true")
        for path in ("docs/onramp/README.md", "CONTRIBUTING.md", "crates/pqvcs-cli/src/main.rs", "scripts/check.sh"):
            with self.subTest(unrelated_path=path):
                self.assertEqual(
                    self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)["site"],
                    "false",
                )

        wildcard_out = self.run_classify_stdin("new_unmapped_dir/foo.txt\n", mode="check", include_metadata=True)
        self.assertEqual(wildcard_out["automation"], "true")
        self.assertEqual(wildcard_out["tier"], "high-risk-core")
        self.assertEqual(wildcard_out["rust"], "true")

        repo, base = self.init_repo()
        site_file = repo / "site" / "build.mjs"
        site_file.parent.mkdir(parents=True, exist_ok=True)
        site_file.write_text("console.log('site');\n", encoding="utf-8")
        git(repo, "add", "site/build.mjs")
        git(repo, "commit", "-m", "edit site builder")
        gha_site = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": git(repo, "rev-parse", "HEAD")},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_site["site"], "true")
        self.assertEqual(gha_site["automation"], "true")
        self.assertEqual(gha_site["docs_static"], "true")
        for key in ("rust", "linux_rust", "windows_rust", "macos_rust"):
            self.assertEqual(gha_site[key], "false", f"expected GHA {key}=false for site/build.mjs")

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        self.assertIn(
            "site: ${{ steps.scope.outputs.site }}",
            extract_workflow_job_body(workflow_text, "scope"),
        )
        site_body = extract_workflow_job_body(workflow_text, "linux_site")
        self.assertRegex(site_body, r"uses:\s*actions/setup-node@[0-9a-f]{40}")
        for snippet in (
            "name: check (linux site)",
            "runs-on: ubuntu-latest",
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.site == 'true'",
            'node-version: "22"',
            "set -euo pipefail",
            "node site/build.mjs",
            "node site/smoke.mjs",
            "python3 site/site_audit.py",
            "python3 site/site_audit.py --json > /dev/null",
            "PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s site -p 'test_*.py'",
            "python3 docs/prototypes/prototype_audit.py",
            "python3 -m unittest docs/prototypes/test_prototype_site_audit.py",
        ):
            self.assertIn(snippet, site_body)
        self.assertNotIn("npm ci", site_body)

        site_audit_text = SITE_AUDIT_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", site_audit_text)
        self.assertNotRegex(site_audit_text, r"(?m)^  pull_request:")
        self.assertNotRegex(site_audit_text, r"(?m)^  push:")

        linux_body = extract_workflow_job_body(workflow_text, "linux")
        needs_match = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(needs_match)
        assert needs_match is not None
        self.assertIn("linux_site", [item.strip() for item in needs_match.group(1).split(",")])
        self.assertIn("SCOPE_SITE: ${{ needs.scope.outputs.site }}", linux_body)
        self.assertIn("LINUX_SITE_RESULT: ${{ needs.linux_site.result }}", linux_body)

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

        def non_rust_env(**overrides: str) -> dict[str, str]:
            env = {
                "EVENT_NAME": "pull_request",
                "SCOPE_RESULT": "success",
                "SCOPE_SKIP": "false",
                "SCOPE_LINUX_RUST": "false",
                "SCOPE_ACTIONS": "false",
                "SCOPE_AUTOMATION": "false",
                "SCOPE_M8_LAB": "false",
                "SCOPE_SIGN_ACTION": "false",
                "SCOPE_VERIFY_PROOF_ACTION": "false",
                "LINUX_AUTOMATION_RESULT": "skipped",
                "LINUX_BUILD_RESULT": "skipped",
                "LINUX_STATIC_RESULT": "skipped",
                "LINUX_SECONDARY_RESULT": "skipped",
                "LINUX_SHARD_RESULT": "skipped",
                "LINUX_CLI_SMOKE_RESULT": "skipped",
                "LINUX_SIGN_ACTION_RESULT": "skipped",
                "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            }
            env.update(overrides)
            return env

        def rust_env(**overrides: str) -> dict[str, str]:
            env = non_rust_env(
                SCOPE_LINUX_RUST="true",
                SCOPE_FAULT="true",
                SCOPE_NO_DEFAULT="true",
                SCOPE_E5="true",
                LINUX_SECONDARY_LANES='["NoDefaultBackend","FaultInjection"]',
                LINUX_AUTOMATION_RESULT="success",
                LINUX_BUILD_RESULT="success",
                LINUX_STATIC_RESULT="success",
                LINUX_SECONDARY_RESULT="success",
                LINUX_SHARD_RESULT="success",
                LINUX_E5_RESULT="success",
                LINUX_CLI_SMOKE_RESULT="success",
            )
            env.update(overrides)
            return env

        self.run_gate_script_cases(
            gate_script,
            [
                ("non_rust_site_pr_passes_when_site_succeeds", non_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="success"), 0, "verify=false"),
                ("non_rust_site_pr_fails_when_site_skipped", non_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="skipped"), 1, None),
                ("non_rust_site_pr_fails_when_site_fails", non_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="failure"), 1, None),
                ("rust_and_site_pr_passes_when_site_succeeds", rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="success"), 0, "verify=true"),
                ("rust_and_site_pr_fails_when_site_fails", rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="failure"), 1, None),
                ("rust_and_site_pr_fails_when_site_skipped", rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="skipped"), 1, None),
            ],
            base_env=LINUX_GATE_BASE_ENV,
            use_github_output=True,
            subtest_key="site_gate_case",
        )
