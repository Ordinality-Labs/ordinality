import re
import unittest

try:
    from scripts.automation.ci_scope_test_support import CHECK_WORKFLOW, CiScopeTestBase, git
    from scripts.automation.harness_helpers import extract_workflow_job_body
except ModuleNotFoundError:
    from ci_scope_test_support import CHECK_WORKFLOW, CiScopeTestBase, git
    from harness_helpers import extract_workflow_job_body


class SentrySidecarCiScopeTest(CiScopeTestBase):
    def test_classify_stdin_sentry_sidecar_paths(self) -> None:
        sidecar_source_paths = (
            "sidecars/sentry-telemetry/src/main.rs",
            "sidecars/sentry-telemetry/tests/signal_forwarding.rs",
        )
        for path in sidecar_source_paths:
            with self.subTest(sidecar_source=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["sentry_sidecar"], "true")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["windows_rust"], "false")
                self.assertEqual(out["macos_rust"], "false")
                self.assertEqual(out["deps"], "false")

        readme_out = self.run_classify_stdin(
            "sidecars/sentry-telemetry/README.md\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(readme_out["sentry_sidecar"], "false")
        self.assertEqual(readme_out["docs_static"], "true")
        self.assertEqual(readme_out["rust"], "false")
        self.assertEqual(readme_out["linux_rust"], "false")
        self.assertEqual(readme_out["windows_rust"], "false")
        self.assertEqual(readme_out["macos_rust"], "false")
        self.assertEqual(readme_out["deps"], "false")

        readme_codeql = self.run_classify_stdin(
            "sidecars/sentry-telemetry/README.md\n",
            mode="codeql",
            include_metadata=True,
        )
        self.assertEqual(readme_codeql["sentry_sidecar"], "false")
        self.assertEqual(readme_codeql["rust"], "false")

        mixed_out = self.run_classify_stdin(
            "sidecars/sentry-telemetry/README.md\nsidecars/sentry-telemetry/src/main.rs\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(mixed_out["sentry_sidecar"], "true")
        self.assertEqual(mixed_out["docs_static"], "true")

        for path in (
            "sidecars/sentry-telemetry/Cargo.toml",
            "sidecars/sentry-telemetry/Cargo.lock",
        ):
            with self.subTest(sidecar_manifest=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["sentry_sidecar"], "true")
                self.assertEqual(out["docs_static"], "true")
                self.assertEqual(out["rust"], "false")
                self.assertEqual(out["linux_rust"], "false")
                self.assertEqual(out["windows_rust"], "false")
                self.assertEqual(out["macos_rust"], "false")
                self.assertEqual(out["deps"], "false")

        for path in (
            "Cargo.toml",
            "Cargo.lock",
            "crates/pqvcs-cli/Cargo.toml",
            "sidecars/other/Cargo.toml",
            "sidecars/other/Cargo.lock",
        ):
            with self.subTest(workspace_or_unknown_manifest=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["deps"], "true")
                self.assertEqual(out["rust"], "true")

        for path in (
            "rust-toolchain.toml",
            ".github/workflows/check.yml",
        ):
            with self.subTest(shared_trigger=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["sentry_sidecar"], "true")
                self.assertEqual(out["rust"], "true")

        for path in (
            "README.md",
            "docs/architecture.md",
            "crates/pqvcs-cli/src/main.rs",
            "crates/pqvcs-kernel/src/lib.rs",
            ".github/workflows/gitleaks.yml",
            "scripts/ci-scope.sh",
        ):
            with self.subTest(non_sidecar_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["sentry_sidecar"], "false")

        for mode in ("check", "codeql"):
            with self.subTest(empty_fail_open=mode):
                empty_out = self.run_classify_stdin("", mode=mode, include_metadata=True)
                self.assertEqual(empty_out["sentry_sidecar"], "true")

        for codeql_path in (
            "sidecars/sentry-telemetry/src/main.rs",
            "sidecars/sentry-telemetry/Cargo.toml",
            "sidecars/sentry-telemetry/Cargo.lock",
        ):
            with self.subTest(codeql_sidecar=codeql_path):
                codeql_out = self.run_classify_stdin(
                    f"{codeql_path}\n",
                    mode="codeql",
                    include_metadata=True,
                )
                self.assertEqual(codeql_out["rust"], "true")
                self.assertEqual(codeql_out["sentry_sidecar"], "true")

    def test_check_mode_gha_emits_sentry_sidecar_output(self) -> None:
        repo, base = self.init_repo()
        pr_cases = (
            ("sidecar-src", "sidecars/sentry-telemetry/src/main.rs", "fn main() {}\n", "true", "false"),
            ("sidecar-manifest", "sidecars/sentry-telemetry/Cargo.toml", '[package]\nname = "sentry-telemetry"\n', "true", "false"),
            ("sidecar-lock", "sidecars/sentry-telemetry/Cargo.lock", "# lockfile\n", "true", "false"),
            ("docs-only", "README.md", "docs update\n", "false", "false"),
            ("toolchain", "rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n', "true", "true"),
            ("check-yml", ".github/workflows/check.yml", "name: check\n", "true", "true"),
        )
        last_head = base
        for branch, rel_path, content, exp_sidecar, exp_rust in pr_cases:
            with self.subTest(branch=branch):
                git(repo, "checkout", "-B", branch, base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", f"edit {rel_path}")
                last_head = git(repo, "rev-parse", "HEAD")
                out = self.run_gha_mode(
                    repo,
                    {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": last_head},
                    mode="check",
                    extra_keys=("sentry_sidecar", "macos_rust"),
                )
                self.assertEqual(out["sentry_sidecar"], exp_sidecar)
                self.assertEqual(out["rust"], exp_rust)
                if exp_rust == "false":
                    self.assertEqual(out["linux_rust"], "false")
                    self.assertEqual(out["windows_rust"], "false")
                    self.assertEqual(out["macos_rust"], "false")
                    self.assertEqual(out["fault"], "false")
                    self.assertEqual(out["no_default"], "false")
                    self.assertEqual(out["e5"], "false")
                    self.assertEqual(out["doctest"], "false")

        fail_open = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "workflow_dispatch", "BASE_SHA": last_head, "HEAD_SHA": last_head},
            mode="check",
            extra_keys=("sentry_sidecar",),
        )
        self.assertEqual(fail_open["sentry_sidecar"], "true")

    def test_check_workflow_sentry_sidecar_jobs_and_gates(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        scope_body = extract_workflow_job_body(workflow_text, "scope")
        self.assertIn(
            "sentry_sidecar: ${{ steps.scope.outputs.sentry_sidecar }}",
            scope_body,
        )

        expected_commands = (
            "cargo fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check",
            "cargo clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings",
            "cargo nextest run --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
        )
        for job_name, expected_runner in (
            ("linux_sentry_sidecar", "ubuntu-latest"),
            ("windows_sentry_sidecar", "windows-latest"),
        ):
            with self.subTest(job=job_name):
                body = extract_workflow_job_body(workflow_text, job_name)
                lines = {line.strip() for line in body.splitlines()}
                self.assertIn(f"runs-on: {expected_runner}", lines)
                self.assertIn("CARGO_PROFILE_DEV_STRIP: symbols", lines)
                self.assertIn("CARGO_PROFILE_TEST_STRIP: symbols", lines)
                self.assertIn(
                    "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.sentry_sidecar == 'true'",
                    lines,
                )
                self.assertIn("uses: ./actions/setup-rust-toolchain", lines)
                self.assertIn("uses: ./actions/setup-ci-tools", lines)
                self.assertIn("uses: ./actions/export-gha-cache-env", lines)
                self.assertIn(
                    "if: runner.environment == 'github-hosted' && steps.sidecar_target_cache.outputs.cache-matched-key == ''",
                    lines,
                )
                self.assertIn(
                    "if: runner.environment != 'github-hosted' || steps.sidecar_target_cache.outputs.cache-matched-key == ''",
                    lines,
                )
                self.assertLess(
                    body.index("- name: Restore sidecar target cache"),
                    body.index("- name: Configure sccache"),
                )
                self.assertIn("uses: ./actions/cargo-registry-cache", lines)
                self.assertIn("lockfile: sidecars/sentry-telemetry/Cargo.lock", lines)
                self.assertIn("key-prefix: sentry-sidecar-cargo-registry-packed", lines)
                self.assertNotIn("~/.cargo/registry/src", body)
                self.assertIn("path: sidecars/sentry-telemetry/target", lines)
                self.assertIn("hashFiles('rust-toolchain.toml')", body)
                self.assertIn("hashFiles('.cargo/config.toml')", body)
                self.assertIn("hashFiles('sidecars/sentry-telemetry/Cargo.lock')", body)
                self.assertIn("uses: ./actions/restore-aws-lc-prefix", lines)
                self.assertIn("prefix-path: ~/.cache/aws-lc-prefix", lines)
                self.assertIn(
                    "retry-on-miss: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}",
                    lines,
                )
                self.assertNotIn("aws-lc-prefix-sidecar", body)
                self.assertIn("cargo-config: .cargo/config.toml", lines)
                self.assertIn("run: sccache --show-stats", lines)
                self.assertNotIn("SENTRY_DSN", body)
                self.assertNotIn(
                    "cargo check --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
                    body,
                )
                for cmd in expected_commands:
                    self.assertIn(cmd, body)
                if job_name == "windows_sentry_sidecar":
                    self.assertIn("- name: Disable Defender real-time scanning", body)
                    self.assertIn("run: ./scripts/sccache-probe.ps1", lines)
                else:
                    self.assertIn("run: scripts/sccache-probe.sh", lines)

        linux_body = extract_workflow_job_body(workflow_text, "linux")
        linux_needs = re.search(r"^    needs:\s*\[([^\]]+)\]", linux_body, flags=re.MULTILINE)
        self.assertIsNotNone(linux_needs)
        assert linux_needs is not None
        self.assertIn(
            "linux_sentry_sidecar",
            [item.strip() for item in linux_needs.group(1).split(",")],
        )

        windows_body = extract_workflow_job_body(workflow_text, "windows")
        windows_needs = re.search(r"^    needs:\s*\[([^\]]+)\]", windows_body, flags=re.MULTILINE)
        self.assertIsNotNone(windows_needs)
        assert windows_needs is not None
        self.assertIn(
            "windows_sentry_sidecar",
            [item.strip() for item in windows_needs.group(1).split(",")],
        )

        linux_gate_script = self.extract_linux_gate_script(linux_body)

        windows_gate_match = re.search(
            r"^      - name: Require Windows checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            windows_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(windows_gate_match)
        assert windows_gate_match is not None
        windows_gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in windows_gate_match.group(1).splitlines()
        )

        linux_base = {
            "EVENT_NAME": "pull_request",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_LINUX_RUST": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_CONFORMANCE_STATIC": "false",
            "SCOPE_DOCS_STATIC": "false",
            "SCOPE_PROTOTYPE_BROWSER": "false",
            "SCOPE_ACTIONS": "false",
            "SCOPE_AUTOMATION": "false",
            "SCOPE_M8_LAB": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "SCOPE_SIGN_ACTION": "false",
            "SCOPE_VERIFY_PROOF_ACTION": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_PULUMI": "false",
            "SCOPE_SITE": "false",
            "SCOPE_APPLIANCE_CONTAINER": "false",
            "LINUX_AUTOMATION_RESULT": "skipped",
            "LINUX_CONFORMANCE_STATIC_RESULT": "skipped",
            "LINUX_DOCS_STATIC_RESULT": "skipped",
            "LINUX_PROTOTYPE_BROWSER_RESULT": "skipped",
            "LINUX_PULUMI_RESULT": "skipped",
            "LINUX_SITE_RESULT": "skipped",
            "LINUX_APPLIANCE_CONTAINER_RESULT": "skipped",
            "LINUX_BUILD_RESULT": "skipped",
            "LINUX_STATIC_RESULT": "skipped",
            "LINUX_SECONDARY_RESULT": "skipped",
            "LINUX_SHARD_RESULT": "skipped",
            "LINUX_E5_RESULT": "skipped",
            "LINUX_CLI_SMOKE_RESULT": "skipped",
            "LINUX_SIGN_ACTION_RESULT": "skipped",
            "LINUX_VERIFY_PROOF_ACTION_RESULT": "skipped",
            "LINUX_SENTRY_SIDECAR_RESULT": "skipped",
        }
        linux_cases = [
            ("sidecar_only_passes", {"SCOPE_SENTRY_SIDECAR": "true", "LINUX_SENTRY_SIDECAR_RESULT": "success"}, 0, "verify=false"),
            ("sidecar_only_fails_when_skipped", {"SCOPE_SENTRY_SIDECAR": "true", "LINUX_SENTRY_SIDECAR_RESULT": "skipped"}, 1, None),
            ("sidecar_only_fails_when_failed", {"SCOPE_SENTRY_SIDECAR": "true", "LINUX_SENTRY_SIDECAR_RESULT": "failure"}, 1, None),
            ("docs_only_skips_sidecar_passes", {}, 0, "verify=false"),
            ("rust_and_sidecar_passes", {
                "SCOPE_LINUX_RUST": "true",
                "SCOPE_SENTRY_SIDECAR": "true",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "SCOPE_DOCTEST": "false",
                "LINUX_SECONDARY_LANES": "[]",
                "LINUX_AUTOMATION_RESULT": "success",
                "LINUX_BUILD_RESULT": "success",
                "LINUX_STATIC_RESULT": "success",
                "LINUX_SHARD_RESULT": "success",
                "LINUX_CLI_SMOKE_RESULT": "success",
                "LINUX_SENTRY_SIDECAR_RESULT": "success",
            }, 0, "verify=false"),
            ("rust_and_sidecar_fails_on_sidecar_error", {
                "SCOPE_LINUX_RUST": "true",
                "SCOPE_SENTRY_SIDECAR": "true",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "SCOPE_DOCTEST": "false",
                "LINUX_SECONDARY_LANES": "[]",
                "LINUX_AUTOMATION_RESULT": "success",
                "LINUX_BUILD_RESULT": "success",
                "LINUX_STATIC_RESULT": "success",
                "LINUX_SHARD_RESULT": "success",
                "LINUX_CLI_SMOKE_RESULT": "success",
                "LINUX_SENTRY_SIDECAR_RESULT": "failure",
            }, 1, None),
        ]
        self.run_gate_script_cases(
            linux_gate_script,
            linux_cases,
            base_env=linux_base,
            use_github_output=True,
            subtest_key="linux_sidecar_gate",
        )

        windows_base = {
            "EVENT_NAME": "pull_request",
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_WINDOWS_RUST": "false",
            "SCOPE_STATIC_SCRIPTS": "false",
            "SCOPE_SENTRY_SIDECAR": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "FULL_CI": "false",
            "WINDOWS_BUILD_RESULT": "skipped",
            "WINDOWS_STATIC_RESULT": "skipped",
            "WINDOWS_E5_RESULT": "skipped",
            "WINDOWS_PR_CORE_BUILD_RESULT": "skipped",
            "WINDOWS_PR_CORE_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_FAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT": "skipped",
            "WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT": "skipped",
            "WINDOWS_SHARD_RESULT": "skipped",
            "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped",
            "SCOPE_ORD_TUI": "false",
            "WINDOWS_ORD_TUI_RESULT": "skipped",
            "SCOPE_VSCODE_EXTENSION": "false",
            "WINDOWS_VSCODE_EXTENSION_RESULT": "skipped",
        }
        windows_cases = [
            ("sidecar_only_passes", {"SCOPE_SENTRY_SIDECAR": "true", "WINDOWS_SENTRY_SIDECAR_RESULT": "success"}, 0, None),
            ("sidecar_only_fails_when_skipped", {"SCOPE_SENTRY_SIDECAR": "true", "WINDOWS_SENTRY_SIDECAR_RESULT": "skipped"}, 1, None),
            ("sidecar_only_fails_when_failed", {"SCOPE_SENTRY_SIDECAR": "true", "WINDOWS_SENTRY_SIDECAR_RESULT": "failure"}, 1, None),
            ("docs_only_skips_sidecar_passes", {}, 0, None),
            ("draft_pr_skips_sidecar_passes", {"SCOPE_SKIP": "true", "SCOPE_WINDOWS_RUST": "", "SCOPE_SENTRY_SIDECAR": ""}, 0, None),
            ("rust_and_sidecar_passes", {
                "SCOPE_WINDOWS_RUST": "true",
                "SCOPE_SENTRY_SIDECAR": "true",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "SCOPE_DOCTEST": "false",
                "WINDOWS_SECONDARY_LANES": "[]",
                "WINDOWS_STATIC_RESULT": "success",
                "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                "WINDOWS_SENTRY_SIDECAR_RESULT": "success",
            }, 0, None),
            ("rust_and_sidecar_fails_on_sidecar_error", {
                "SCOPE_WINDOWS_RUST": "true",
                "SCOPE_SENTRY_SIDECAR": "true",
                "SCOPE_FAULT": "false",
                "SCOPE_NO_DEFAULT": "false",
                "SCOPE_E5": "false",
                "SCOPE_DOCTEST": "false",
                "WINDOWS_SECONDARY_LANES": "[]",
                "WINDOWS_STATIC_RESULT": "success",
                "WINDOWS_PR_CORE_BUILD_RESULT": "success",
                "WINDOWS_PR_CORE_SHARD_RESULT": "success",
                "WINDOWS_SENTRY_SIDECAR_RESULT": "failure",
            }, 1, None),
        ]
        self.run_gate_script_cases(
            windows_gate_script,
            windows_cases,
            base_env=windows_base,
            use_github_output=False,
            subtest_key="windows_sidecar_gate",
        )


if __name__ == "__main__":
    unittest.main()
