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

        for path in (
            "crates/pqvcs-cli-runtime/src/json.rs",
            "crates/pqvcs-cli/src/cli/metadata.rs",
            "crates/pqvcs-cli-proof/src/commands/proof_create.rs",
            "crates/pqvcs-cli-proof/src/commands/proof_protect.rs",
            "crates/pqvcs-cli-mutate/src/commands/restore.rs",
            "crates/pqvcs-cli-inspect/src/commands/config.rs",
            "crates/pqvcs-cli-inspect/src/commands/config/storage.rs",
            "crates/pqvcs-cli-inspect/src/commands/config/sub/keys.rs",
            "crates/pqvcs-cli-inspect/src/commands/version.rs",
            "crates/pqvcs-kernel/src/git.rs",
            "crates/pqvcs-cli-git/src/git/drift.rs",
        ):
            with self.subTest(site_parity_rust_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["site"], "true", f"expected site=true for {path}")
                self.assertEqual(out["rust"], "true", f"expected rust=true for {path}")

        self.assertEqual(
            self.run_classify_stdin(".github/workflows/check.yml\n", mode="check", include_metadata=True)["site"],
            "true",
        )
        for mode in ("check", "codeql"):
            self.assertEqual(self.run_classify_stdin("", mode=mode, include_metadata=True)["site"], "true")
        for path in (
            "docs/onramp/README.md",
            "CONTRIBUTING.md",
            "crates/pqvcs-cli/src/main.rs",
            "crates/pqvcs-cli-inspect/src/lib.rs",
            "scripts/check.sh",
        ):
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
            "python3 scripts/cli_contract_audit.py",
            "python3 site/site_audit.py",
            "PYTHONDONTWRITEBYTECODE=1 python3 site/run_tests.py",
            "python3 docs/prototypes/prototype_audit.py --site-only",
            "python3 -m unittest docs/prototypes/test_prototype_site_audit.py",
        ):
            self.assertIn(snippet, site_body)
        self.assertNotIn("--json > /dev/null", site_body)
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

        gate_script = self.extract_linux_gate_script(linux_body)

        self.run_gate_script_cases(
            gate_script,
            [
                ("non_rust_site_pr_passes_when_site_succeeds", self.linux_gate_non_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="success"), 0, "verify=false"),
                ("non_rust_site_pr_fails_when_site_skipped", self.linux_gate_non_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="skipped"), 1, None),
                ("non_rust_site_pr_fails_when_site_fails", self.linux_gate_non_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="failure"), 1, None),
                ("rust_and_site_pr_passes_when_site_succeeds", self.linux_gate_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="success"), 0, "verify=true"),
                ("rust_and_site_pr_fails_when_site_fails", self.linux_gate_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="failure"), 1, None),
                ("rust_and_site_pr_fails_when_site_skipped", self.linux_gate_rust_env(SCOPE_SITE="true", LINUX_SITE_RESULT="skipped"), 1, None),
            ],
            base_env=LINUX_GATE_BASE_ENV,
            use_github_output=True,
            subtest_key="site_gate_case",
        )

    def test_ratchet_tracked_paths_trigger_automation_or_static_checks(self) -> None:
        from scripts.automation.run_tests import select_modules_for_paths

        for path in (
            "scripts/experiment-2/selftest-perf.sh",
            "scripts/experiment-2/lib.sh",
            "site/site.css",
            "site/build.mjs",
            "site/site_audit.py",
            "docs/prototypes/app.js",
            "sidecars/ord-tui/src/main.rs",
            "editors/vscode/src/extension.ts",
            "infra/pulumi/index.ts",
            "actions/sign/run.sh",
            ".opencode/plugin/entire.ts",
        ):
            with self.subTest(ratchet_tracked_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertTrue(
                    out["automation"] == "true" or out["static_scripts"] == "true" or out["linux_rust"] == "true",
                    f"expected {path} to enable ratchet enforcement, got {out}",
                )
                self.assertIn("test_file_size_ratchet", select_modules_for_paths([path]))
