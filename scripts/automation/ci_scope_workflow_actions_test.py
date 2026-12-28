import re
import subprocess
import sys

from ci_scope_test_support import GRAPH_HELPER, ROOT, parse_kv


class CiScopeWorkflowActionsMixin:
    def test_setup_rust_toolchain_action_unified_bash_contract(self) -> None:
        action_text = (ROOT / "actions" / "setup-rust-toolchain" / "action.yml").read_text(encoding="utf-8")

        steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
        steps_by_name = {block.splitlines()[0].split("- name: ", 1)[1].strip(): block for block in steps[1:]}
        self.assertEqual(
            list(steps_by_name.keys()),
            [
                "Resolve pinned Rust toolchain cache path",
                "Resolve pinned Rust toolchain cache path (Windows)",
                "Restore pinned Rust toolchain cache",
                "Install pinned Rust toolchain",
                "Install pinned Rust toolchain (Windows)",
                "Save pinned Rust toolchain cache",
            ],
        )

        resolve_step = steps_by_name["Resolve pinned Rust toolchain cache path"]
        for token in (
            "id: rust_toolchain", "if: runner.environment == 'github-hosted' && runner.os != 'Windows'", "shell: bash",
            "RUSTUP_HOME", "USERPROFILE", "settings.toml", "default_host_triple", "RUNNER_OS", "RUNNER_ARCH",
            "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc", "aarch64-apple-darwin", "x86_64-apple-darwin",
            "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu",
            "RUNNER_TEMP", "rustc -vV", "cygpath -w", "GITHUB_OUTPUT",
        ):
            self.assertIn(token, resolve_step)
        self.assertLess(resolve_step.index("default_host_triple"), resolve_step.index("x86_64-pc-windows-msvc"))
        self.assertLess(resolve_step.index("x86_64-pc-windows-msvc"), resolve_step.index("rustc -vV"))

        resolve_win = steps_by_name["Resolve pinned Rust toolchain cache path (Windows)"]
        for token in (
            "id: rust_toolchain_win", "if: runner.environment == 'github-hosted' && runner.os == 'Windows'", "shell: pwsh",
            "RUSTUP_HOME", "USERPROFILE", "rust-toolchain.toml", "components", "settings.toml",
            "default_host_triple", "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc", "GITHUB_OUTPUT",
        ):
            self.assertIn(token, resolve_win)

        restore_step = steps_by_name["Restore pinned Rust toolchain cache"]
        self.assertIn("steps.rust_toolchain_win.outputs.toolchain_dir != '' || steps.rust_toolchain.outputs.toolchain_dir != ''", restore_step)
        self.assertIn("path: ${{ steps.rust_toolchain_win.outputs.toolchain_dir || steps.rust_toolchain.outputs.toolchain_dir }}", restore_step)
        self.assertIn("key: rust-toolchain-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}", restore_step)

        save_step = steps_by_name["Save pinned Rust toolchain cache"]
        self.assertIn("steps.rust_toolchain_win.outputs.toolchain_dir != '' || steps.rust_toolchain.outputs.toolchain_dir != ''", save_step)
        self.assertIn("path: ${{ steps.rust_toolchain_win.outputs.toolchain_dir || steps.rust_toolchain.outputs.toolchain_dir }}", save_step)

        install_step = steps_by_name["Install pinned Rust toolchain"]
        self.assertIn("if: runner.os != 'Windows'", install_step)
        for token in ("shell: bash", 'rustc_version="$(rustc --version 2>/dev/null)"', "else", "rustup toolchain install", "cargo --version"):
            self.assertIn(token, install_step)
        self.assertLess(install_step.index('rustc_version="$(rustc --version 2>/dev/null)"'), install_step.index("else"))
        self.assertLess(install_step.index("else"), install_step.index("rustup toolchain install"))

        install_win = steps_by_name["Install pinned Rust toolchain (Windows)"]
        self.assertIn("if: runner.os == 'Windows'", install_win)
        for token in ("shell: pwsh", "rustc.exe", "cargo.exe", "clippy-driver.exe", "rustfmt.exe", "rustup toolchain install", "rustc --version", "cargo --version"):
            self.assertIn(token, install_win)

    def test_cargo_registry_cache_action_and_consumer_contract(self) -> None:
        self.assertTrue((ROOT / "actions" / "cargo-registry-cache" / "action.yml").is_file())
        try:
            from scripts.automation import test_workflow_cache_keys
        except ModuleNotFoundError:
            import test_workflow_cache_keys
        test_workflow_cache_keys.assert_cargo_registry_cache_contract(self)

    def test_ignore_and_spannercgignore_route_to_navigation_hygiene_without_rust(self) -> None:
        try:
            from scripts.automation import run_tests
        except ModuleNotFoundError:
            import run_tests

        for path in (".ignore", ".spannercgignore"):
            with self.subTest(path=path):
                for mode in ("check", "codeql"):
                    parsed = self.run_classify_stdin(
                        f"{path}\n", mode=mode, include_metadata=True
                    )
                    self.assertEqual(parsed["rust"], "false")
                    self.assertEqual(parsed["linux_rust"], "false")
                    self.assertEqual(parsed["windows_rust"], "false")
                    self.assertEqual(parsed["deps"], "false")
                    self.assertEqual(parsed["automation"], "true")
                    self.assertEqual(parsed["tier"], "automation")

                selected = run_tests.select_modules_for_paths([path])
                self.assertEqual(selected, ["test_agent_navigation_hygiene"])

                graph_proc = subprocess.run(
                    [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                    input=f"{path}\n",
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(
                    parse_kv(graph_proc.stdout),
                    {
                        "fault": "false",
                        "no_default": "false",
                        "e5": "false",
                        "doctest": "false",
                        "sign_action": "false",
                        "verify_proof_action": "false",
                    },
                )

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

        self.assertIn("python3 docs/prototypes/run_browser_tests.py", check_yml)
        self.assertIn("helm lint deploy/helm/ordinality-appliance", check_yml)
        self.assertIn("scripts/fetch-release-binary.sh", scope_sh)
        self.assertIn("deploy/helm/*", scope_sh)
