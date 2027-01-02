import re
import subprocess
import sys

from ci_scope_test_support import (
    CHECK_WORKFLOW,
    GRAPH_HELPER,
    ROOT,
    parse_kv,
)
from harness_helpers import read_check_workflow_suite_text


class CiScopeToolchainContractsMixin:
    def test_compile_jobs_disable_debuginfo(self) -> None:
        workflow_text = read_check_workflow_suite_text(ROOT)
        compile_jobs = (
            "linux_build",
            "linux_static",
            "linux_secondary",
            "linux_ord_tui",
            "linux_vscode_extension",
            "linux_sentry_sidecar",
            "windows_build",
            "windows_static",
            "windows_e5",
            "windows_pr_core_build",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
            "windows_sentry_sidecar",
            "macos_build",
            "macos_clippy",
            "macos_pr_core_build",
            "macos_secondary",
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
                if job_name in (
                    "linux_build",
                    "linux_secondary",
                    "linux_ord_tui",
                    "linux_vscode_extension",
                    "windows_build",
                    "windows_e5",
                    "windows_pr_core_build",
                    "windows_secondary_fault_build",
                    "windows_secondary_no_default_build",
                    "macos_build",
                    "macos_secondary",
                ):
                    self.assertIn("CARGO_PROFILE_DEV_STRIP: symbols", env_lines)
                    self.assertIn("CARGO_PROFILE_TEST_STRIP: symbols", env_lines)

    def test_secondary_jobs_version_target_cache_keys_for_symbol_stripping(self) -> None:
        workflow_text = read_check_workflow_suite_text(ROOT)
        awslc_expr = "${{ steps.aws_lc_prefix.outputs.valid == 'true' && 'awslc1' || 'awslc0' }}"
        zstd_expr = "${{ steps.zstd_prefix.outputs.valid == 'true' && 'zstd1' || 'zstd0' }}"
        toolchain_expr = "${{ hashFiles('rust-toolchain.toml') }}"
        expected_state_seg = f"-{awslc_expr}-{zstd_expr}-strip1-{toolchain_expr}"
        expected_fallback_seg = f"-awslc1-zstd1-strip1-{toolchain_expr}"

        for job_name in (
            "linux_secondary",
            "windows_secondary_fault_build",
            "windows_secondary_no_default_build",
            "macos_secondary",
        ):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                restore_match = re.search(
                    r"^      - name: Restore target cache\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(restore_match, f"missing Restore target cache step in {job_name}")
                assert restore_match is not None
                restore_body = restore_match.group(1)

                primary_match = re.search(
                    r"^\s+key:\s*(rust-target-.+?)\s*$",
                    restore_body,
                    flags=re.MULTILINE,
                )
                self.assertIsNotNone(primary_match, f"missing rust-target-* primary key in {job_name}")
                assert primary_match is not None
                self.assertIn(expected_state_seg, primary_match.group(1))

                restore_keys = re.findall(
                    r"^\s{12}(rust-target-.+?)\s*$",
                    restore_body,
                    flags=re.MULTILINE,
                )
                self.assertEqual(len(restore_keys), 6, f"{job_name} must define 6 restore-keys")
                for rk in restore_keys[:3]:
                    self.assertIn(expected_state_seg, rk)
                for rk in restore_keys[3:]:
                    self.assertIn(expected_fallback_seg, rk)

                if job_name in (
                    "windows_secondary_fault_build",
                    "windows_secondary_no_default_build",
                ):
                    prefix_match = re.search(
                        r"^\s+CACHE_KEY_PREFIX:\s*(rust-target-.+?)\s*$",
                        job_body,
                        flags=re.MULTILINE,
                    )
                    self.assertIsNotNone(prefix_match, f"missing CACHE_KEY_PREFIX in {job_name}")
                    assert prefix_match is not None
                    self.assertIn(expected_state_seg, prefix_match.group(1))
                    self.assertEqual(prefix_match.group(1), restore_keys[0])

    def test_prebuilt_shards_skip_toolchain_and_probe_cargo_nextest_directly(self) -> None:
        workflow_text = read_check_workflow_suite_text(ROOT)
        for job_name in (
            "linux_shard",
            "linux_e5",
            "windows_shard",
            "windows_secondary_fault_shard",
            "windows_secondary_no_default_shard",
            "windows_pr_core_shard",
            "macos_pr_core_shard",
            "macos_shard",
        ):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)
                if job_name == "linux_e5":
                    self.assertIn(
                        "      - name: Setup pinned Rust toolchain (standalone binary replay)\n"
                        "        if: needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true' && steps.ord_cache.outputs.cache-hit != 'true'\n"
                        "        uses: ./actions/setup-rust-toolchain\n",
                        job_body,
                    )
                    self.assertIn(
                        "      - name: Setup CI tools\n"
                        "        if: needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true' && steps.ord_cache.outputs.cache-hit != 'true'\n"
                        "        uses: ./actions/setup-ci-tools\n",
                        job_body,
                    )
                    self.assertEqual(job_body.count("uses: ./actions/setup-rust-toolchain"), 1)
                    self.assertEqual(job_body.count("uses: ./actions/setup-ci-tools"), 1)
                    self.assertEqual(job_body.count("actions/cache/restore@"), 3)
                    self.assertNotIn("actions/cache@", job_body)
                    self.assertIn(
                        "      - name: Restore ord binary cache (standalone binary replay)\n"
                        "        id: ord_cache\n"
                        "        if: needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true'\n"
                        "        uses: actions/cache/restore@",
                        job_body,
                    )
                    self.assertIn(
                        "      - name: Save ord binary cache (standalone binary replay)\n"
                        "        if: github.event_name == 'push' && github.ref == 'refs/heads/main' && needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true' && steps.ord_cache.outputs.cache-hit != 'true'\n"
                        "        uses: actions/cache/save@",
                        job_body,
                    )
                    self.assertIn(
                        "      - name: Restore AWS-LC static prefix cache\n"
                        "        id: aws_lc_cache\n"
                        "        if: needs.scope.outputs.linux_rust != 'true' && needs.scope.outputs.binary_replay == 'true' && steps.ord_cache.outputs.cache-hit != 'true' && runner.environment == 'github-hosted'\n",
                        job_body,
                    )
                elif job_name == "macos_shard":
                    self.assertNotIn("uses: ./actions/setup-rust-toolchain", job_body)
                    self.assertNotIn("uses: ./actions/setup-ci-tools", job_body)
                    self.assertEqual(job_body.count("actions/cache/restore@"), 1)
                    self.assertIn(
                        "      - name: Restore Homebrew Bash 4+ cache\n"
                        "        id: homebrew_bash_cache\n"
                        "        if: matrix.shard == 4 && runner.environment == 'github-hosted'\n",
                        job_body,
                    )
                else:
                    self.assertNotIn("uses: ./actions/setup-rust-toolchain", job_body)
                    self.assertNotIn("uses: ./actions/setup-ci-tools", job_body)
                    self.assertNotIn("actions/cache/restore@", job_body)
                self.assertNotIn("Swatinem/rust-cache", job_body)
                self.assertIn("- name: Activate bundled cargo-nextest", job_body)
                self.assertIn("nextest --version", job_body)
                self.assertNotIn("cargo nextest --version", job_body)

    def test_secondary_jobs_restore_cargo_nextest_cache_before_probing(self) -> None:
        try:
            from scripts.automation import test_workflow_cache_keys
        except ModuleNotFoundError:
            import test_workflow_cache_keys
        test_workflow_cache_keys.assert_secondary_jobs_restore_cargo_nextest_cache(self)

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
        self.assertIn("inputs.extra_components != ''", restore_step)
        self.assertIn("extra_components_key", restore_step)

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

        for path in (".ignore", ".spannercgignore", "spannercg.json"):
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

                graph_lanes = {
                    **self.classify_graph_in_process([path]),
                    **self.classify_action_graph_in_process([path]),
                    **self.classify_visual_tool_graph_in_process([path]),
                    **self.classify_appliance_container_in_process([path]),
                }
                self.assertEqual(
                    graph_lanes,
                    {
                        "fault": "false",
                        "no_default": "false",
                        "e5": "false",
                        "doctest": "false",
                        "sign_action": "false",
                        "verify_proof_action": "false",
                        "verify_provenance_action": "false",
                        "ord_tui": "false",
                        "ord_mcp": "false",
                        "vscode_extension": "false",
                        "neovim_plugin": "false",
                        "appliance_container": "false",
                    },
                )
