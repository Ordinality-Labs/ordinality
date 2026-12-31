import re

from ci_scope_test_support import ROOT


class CiScopeWorkflowActionsMixin:
    def test_agents_md_ci_rules_match_workflow_and_scope(self) -> None:
        agents_text = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertIn(
            "docs/agent-context/conventions.md",
            agents_text,
            "AGENTS.md must link to docs/agent-context/conventions.md for CI parity rules",
        )
        conventions_text = (ROOT / "docs" / "agent-context" / "conventions.md").read_text(
            encoding="utf-8"
        )
        check_yml = (ROOT / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        scope_sh = (ROOT / "scripts" / "ci-scope.sh").read_text(encoding="utf-8")

        for token in (
            "action_cold",
            "scripts/fetch-release-binary.sh",
            "deploy/helm/*",
            "helm lint",
            "helm template",
            "docs/prototypes/run_browser_tests.py",
            "windows_ord_tui",
            "macos_ord_tui",
            "windows_vscode_extension",
            "macos_vscode_extension",
            "scripts/build-appliance-binaries.sh",
        ):
            self.assertIn(
                token,
                conventions_text,
                f"docs/agent-context/conventions.md missing CI contract token {token!r}",
            )

        for line in conventions_text.splitlines():
            if "cache_pruning" in line:
                for job in (
                    "windows_secondary_fault_build",
                    "windows_secondary_no_default_build",
                    "macos_build",
                ):
                    self.assertNotIn(
                        job,
                        line,
                        f"docs/agent-context/conventions.md must not claim cache_pruning bypasses full-ci on {job}",
                    )
            if "linux_appliance_container" in line:
                self.assertNotIn(
                    "test_ci_runner.py",
                    line,
                    "docs/agent-context/conventions.md linux_appliance_container bullet must not list test_ci_runner.py",
                )

        def job_if_line(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(?:    [^\n]+\n)*?    if: ([^\n]+)$",
                check_yml,
                flags=re.MULTILINE,
            )
            self.assertIsNotNone(match, f"missing job if: condition for {job_name}")
            return match.group(1)

        for cold_job in ("linux_sign_action_cold", "linux_verify_proof_action_cold"):
            self.assertIn("needs.scope.outputs.action_cold == 'true'", job_if_line(cold_job))

        for gated_job in (
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
            "macos_build",
        ):
            self.assertNotIn("cache_pruning", job_if_line(gated_job))

        for ord_tui_job in ("windows_ord_tui", "macos_ord_tui"):
            self.assertIn("needs.scope.outputs.ord_tui == 'true'", job_if_line(ord_tui_job))

        for vscode_job in ("windows_vscode_extension", "macos_vscode_extension"):
            self.assertIn("needs.scope.outputs.vscode_extension == 'true'", job_if_line(vscode_job))

        self.assertIn("python3 docs/prototypes/run_browser_tests.py", check_yml)
        self.assertIn("helm lint deploy/helm/ordinality-appliance", check_yml)
        self.assertIn("scripts/fetch-release-binary.sh", scope_sh)
        self.assertIn("scripts/build-appliance-binaries.sh", scope_sh)
        self.assertIn("deploy/helm/*", scope_sh)
