import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

from ci_scope_test_support import BASH, CHECK_WORKFLOW, ROOT, git


class CiScopeMacosContractsMixin:
    def test_macos_rust_scope_and_workflow_contract(self) -> None:
        cases = (
            ("crates/pqvcs-cli/src/main.rs\n", "true"),
            ("Cargo.toml\n", "true"),
            ("Cargo.lock\n", "true"),
            ("scripts/check.sh\n", "false"),
            ("scripts/cargo-env.sh\n", "false"),
            ("scripts/agent-workflows-doc-smoke.sh\n", "false"),
            ("scripts/onramp-action-test.sh\n", "false"),
            (".github/workflows/check.yml\n", "true"),
            ("actions/setup-rust-toolchain/action.yml\n", "true"),
            ("actions/cargo-registry-cache/action.yml\n", "true"),
            ("scripts/check.ps1\n", "false"),
            (".config/linux-shard-weights.json\n", "false"),
            (".config/macos-shard-weights.json\n", "true"),
            ("scripts/sccache-probe.sh\n", "false"),
            ("scripts/aws-lc-prefix.py\n", "true"),
            ("README.md\n", "false"),
            ("docs/onramp/README.md\n", "false"),
            ("", "true"),
        )
        for paths, expected_macos_rust in cases:
            with self.subTest(paths=paths.strip() or "<empty>"):
                out = self.run_classify_stdin(paths, mode="check", include_metadata=True)
                self.assertEqual(out["macos_rust"], expected_macos_rust)

        for cli_smoke_path in (
            "scripts/agent-workflows-doc-smoke.sh",
            "scripts/tutorial-doc-smoke.sh",
            "docs/guides/tutorial.md",
            "scripts/site_try_smoke.py",
            "site/try.html",
            "site/docs.html",
        ):
            with self.subTest(cli_smoke_path=cli_smoke_path):
                smoke_out = self.run_classify_stdin(
                    f"{cli_smoke_path}\n",
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(
                    {
                        k: smoke_out[k]
                        for k in (
                            "rust",
                            "linux_rust",
                            "linux_rust_static",
                            "cli_smoke",
                            "windows_rust",
                            "macos_rust",
                            "macos_specific",
                            "local_rust",
                            "local_rust_workspace",
                            "static_scripts",
                            "deps",
                        )
                    },
                    {
                        "rust": "false",
                        "linux_rust": "false",
                        "linux_rust_static": "false",
                        "cli_smoke": "true",
                        "windows_rust": "false",
                        "macos_rust": "false",
                        "macos_specific": "false",
                        "local_rust": "false",
                        "local_rust_workspace": "false",
                        "static_scripts": "false",
                        "deps": "false",
                    },
                )
                self.assertEqual(
                    self.classify_graph_in_process(
                        ["crates/pqvcs-bench/src/lib.rs", cli_smoke_path]
                    ),
                    {"fault": "false", "no_default": "false", "e5": "false", "doctest": "false"},
                )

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
        self.assertEqual(
            gha_out["macos_secondary_lanes"],
            '["NoDefaultBackend","FaultInjection"]',
        )

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        scope_body = self._extract_check_workflow_job_body(workflow_text, "scope")
        for output_name in ("macos_rust", "macos_fault", "macos_no_default", "macos_secondary_lanes", "macos_specific"):
            self.assertIn(f"{output_name}: ${{{{ steps.scope.outputs.{output_name} }}}}", scope_body)

        for path, exp_specific in (
            ("scripts/check.sh\n", "false"),
            ("scripts/cargo-env.sh\n", "false"),
            ("scripts/onramp-action-test.sh\n", "false"),
            ("scripts/sccache-probe.sh\n", "false"),
            ("scripts/aws-lc-prefix.py\n", "true"),
            (".config/nextest-archive-bins.txt\n", "true"),
            ("crates/pqvcs-platform-signers/src/lib.rs\n", "false"),
            ("crates/pqvcs-keystore/src/lib.rs\n", "false"),
            ("crates/pqvcs-cli-core/src/ops.rs\n", "false"),
            ("crates/pqvcs-cli-wc/src/lib.rs\n", "false"),
            ("crates/pqvcs-cli-git/src/lib.rs\n", "false"),
            (".config/linux-shard-weights.json\n", "false"),
            (".config/macos-shard-weights.json\n", "true"),
            ("crates/pqvcs-cli/src/main.rs\n", "false"),
            ("crates/pqvcs-build-firewall/src/regular_file.rs\n", "true"),
            ("crates/pqvcs-cli-mutate/src/commands/resolve/extract.rs\n", "true"),
            ("crates/pqvcs-cli-wc/src/wc/checkout.rs\n", "true"),
            ("crates/pqvcs-keystore/src/signer.rs\n", "true"),
            ("crates/pqvcs-sign/src/oidc_pkce.rs\n", "true"),
            ("README.md\n", "false"),
            ("", "true"),
        ):
            with self.subTest(macos_specific_path=path.strip() or "<empty>"):
                out = self.run_classify_stdin(path, mode="check", include_metadata=True)
                self.assertEqual(out["macos_specific"], exp_specific)

        macos_target_files = sorted(
            p.relative_to(ROOT).as_posix()
            for p in (ROOT / "crates").rglob("*.rs")
            if 'target_os = "macos"' in p.read_text(encoding="utf-8")
        )
        self.assertGreater(len(macos_target_files), 0)
        for rel_path in macos_target_files:
            with self.subTest(target_os_macos_file=rel_path):
                out = self.run_classify_stdin(f"{rel_path}\n", mode="check", include_metadata=True)
                self.assertEqual(out["macos_specific"], "true", f"{rel_path} must set macos_specific=true")
                self.assertEqual(out["macos_rust"], "true")
                self.assertEqual(out["local_rust"], "true")

        macos_build_body = self._extract_check_workflow_job_body(workflow_text, "macos_build")
        macos_clippy_body = self._extract_check_workflow_job_body(workflow_text, "macos_clippy")
        macos_pr_core_build_body = self._extract_check_workflow_job_body(workflow_text, "macos_pr_core_build")
        macos_pr_core_shard_body = self._extract_check_workflow_job_body(workflow_text, "macos_pr_core_shard")
        macos_secondary_body = self._extract_check_workflow_job_body(workflow_text, "macos_secondary")
        macos_shard_body = self._extract_check_workflow_job_body(workflow_text, "macos_shard")
        self.assertNotIn("  macos_extra_checks:\n", workflow_text)
        macos_body = self._extract_check_workflow_job_body(workflow_text, "macos")

        for macos_runner_body in (
            macos_build_body,
            macos_clippy_body,
            macos_pr_core_build_body,
            macos_pr_core_shard_body,
            macos_secondary_body,
            macos_shard_body,
        ):
            self.assertIn("runs-on: macos-15", macos_runner_body)
            self.assertNotIn("mold", macos_runner_body)

        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.macos_rust == 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.macos_specific == 'true')",
            macos_build_body,
        )
        cargo_manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        default_member_crates = tuple(
            member.split("/", 1)[1] for member in cargo_manifest["workspace"]["default-members"]
        )
        self.assertEqual(len(default_member_crates), 37)
        workflow_header = workflow_text.split("\njobs:\n", 1)[0]
        self.assertEqual(workflow_text.count("MACOS_TESTED_PACKAGES:"), 1)
        self.assertIn("MACOS_TESTED_PACKAGES:", workflow_header)
        self.assertIn("MACOS_PR_CORE_PACKAGES:", workflow_header)
        tested_block_match = re.search(
            r"^  MACOS_TESTED_PACKAGES: >-\n((?:    -p [A-Za-z0-9_-]+\n)+)",
            workflow_header,
            flags=re.MULTILINE,
        )
        self.assertIsNotNone(tested_block_match, "missing shared MACOS_TESTED_PACKAGES block in workflow env")
        assert tested_block_match is not None
        tested_pkgs = set(re.findall(r"-p ([A-Za-z0-9_-]+)", tested_block_match.group(1)))
        for crate in (*default_member_crates, "pqvcs-test-git-shim"):
            self.assertIn(crate, tested_pkgs)

        pr_core_block_match = re.search(
            r"^  MACOS_PR_CORE_PACKAGES: >-\n((?:    -p [A-Za-z0-9_-]+\n)+)",
            workflow_header,
            flags=re.MULTILINE,
        )
        self.assertIsNotNone(pr_core_block_match, "missing shared MACOS_PR_CORE_PACKAGES block in workflow env")
        assert pr_core_block_match is not None
        pr_core_pkgs = set(re.findall(r"-p ([A-Za-z0-9_-]+)", pr_core_block_match.group(1)))
        for crate in (
            "pqvcs-kernel", "pqvcs-keystore", "pqvcs-sign",
            "pqvcs-cli-core", "pqvcs-cli-bridge-api", "pqvcs-cli-wc",
            "pqvcs-cli-git", "pqvcs-cli", "pqvcs-wire", "pqvcs-wire-proofs",
            "pqvcs-proof-verifier", "pqvcs-platform-signers", "pqvcs-test-git-shim",
        ):
            self.assertIn(crate, pr_core_pkgs)

        self.assertNotIn("--workspace --all-targets", macos_build_body)
        self.assertNotIn("MACOS_TESTED_PACKAGES:", macos_build_body)
        self.assertIn('"$MACOS_TESTED_PACKAGES"', macos_build_body)
        self.assertNotIn("cargo build", macos_build_body)
        self.assertNotIn("Build tested crates on Apple Silicon macOS", macos_build_body)
        self.assertNotIn("scripts/check-archive-bin-allowlist.py", macos_build_body)
        self.assertNotIn("--print-bins", macos_build_body)

        self.assertNotIn("--workspace --all-targets", macos_clippy_body)
        self.assertNotIn("MACOS_TESTED_PACKAGES:", macos_clippy_body)
        self.assertIn('"$MACOS_TESTED_PACKAGES"', macos_clippy_body)
        self.assertIn(
            'cargo clippy --locked "${macos_pkgs[@]}" --lib --bins --tests --examples --message-format=json-render-diagnostics -- -D warnings >> "$CARGO_ACTIVE_UNITS_FILE"',
            macos_clippy_body,
        )
        self.assertIn(
            'cargo clippy --locked "${macos_pkgs[@]}" --lib --bins --tests --examples -- -D warnings',
            macos_clippy_body,
        )

        macos_pr_core_if = (
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.macos_rust == 'true' "
            "&& needs.scope.outputs.macos_pr_core == 'true' "
            "&& github.event_name == 'pull_request' "
            "&& !contains(github.event.pull_request.labels.*.name, 'full-ci') "
            "&& needs.scope.outputs.macos_specific != 'true'"
        )
        for token in (
            "name: check (macos pr core build)",
            "needs: [scope]",
            macos_pr_core_if,
            "ORD_BUILD_COMMIT: ci-build",
            "CARGO_PROFILE_DEV_STRIP: symbols",
            "CARGO_PROFILE_TEST_STRIP: symbols",
            "rust-target-macosbuild-",
            "MACOS_PR_CORE_SCOPED_PACKAGES: ${{ needs.scope.outputs.macos_pr_core_packages || 'all' }}",
            "MACOS_PR_CORE_SHARD_COUNT: ${{ needs.scope.outputs.macos_pr_core_shard_count || '2' }}",
            "INCLUDE_ORD_BINARY: ${{ (needs.scope.outputs.ord_tui == 'true' || needs.scope.outputs.vscode_extension == 'true') && 'true' || 'false' }}",
            "bash scripts/macos-pr-core-build.sh",
            "uses: ./actions/batch-upload-artifacts",
            "manifest-file: ${{ runner.temp }}/macos-pr-core-upload-manifest.json",
        ):
            self.assertIn(token, macos_pr_core_build_body)
        macos_pr_core_script = (ROOT / "scripts" / "macos-pr-core-build.sh").read_text(encoding="utf-8")
        for token in (
            "$MACOS_PR_CORE_PACKAGES",
            "target_args=(--tests)",
            "scripts/cargo-tee-active-units.sh",
            "ORD_REAL_CARGO",
            "ORD_ACTIVE_UNITS_FILE",
            "scripts/check-archive-bin-allowlist.py --print-provider-packages",
            "scripts/partition-nextest-archive.py",
            "--target-dir",
            "--macos-weighted",
            "--ignore-manifest-shard-overhead",
            "--upload-manifest-output",
            "--upload-helper-name macos-pr-core-helpers",
            "macos-ord-binary=${target_dir}/debug/ord",
            "macos-pr-core-list.json",
        ):
            self.assertIn(token, macos_pr_core_script)
        self.assertNotIn("Build macOS PR core crates on Apple Silicon", macos_pr_core_build_body)
        self.assertNotIn("--print-bins", macos_pr_core_build_body)
        self.assertNotIn("- name: Save target cache", macos_pr_core_build_body)

        for macos_ui_job in ("macos_ord_tui", "macos_vscode_extension"):
            macos_ui_body = self._extract_check_workflow_job_body(workflow_text, macos_ui_job)
            self.assertIn("needs: [scope, macos_build, macos_pr_core_build]", macos_ui_body)
            self.assertIn("ORD_BUILD_COMMIT: ci-build", macos_ui_body)
            self.assertIn("key: rust-target-macosbuild-", macos_ui_body)
            self.assertNotIn("rust-target-build-", macos_ui_body)

        for token in (
            "name: check (macos pr core shard ${{ matrix.shard }})",
            "needs: [scope, macos_pr_core_build]",
            macos_pr_core_if,
            "shard: ${{ fromJSON(needs.scope.outputs.macos_pr_core_shard_matrix || '[1,2]') }}",
            "fail-fast: false",
            "PROPTEST_CASES: 32",
            "name: macos-pr-core-helpers",
            "name: macos-pr-core-archive-shard-${{ matrix.shard }}",
            "scripts/automation/macos_weighted_shard.py",
            "--weights-file .config/macos-shard-weights.json",
            "--ignore-manifest-shard-overhead",
            '--shard-count "${{ needs.scope.outputs.macos_pr_core_shard_count || \'2\' }}"',
            "--runner-concurrency 3",
            "cargo-nextest nextest run",
            '--archive-file "${RUNNER_TEMP}/macos-pr-core-archive-shard-${{ matrix.shard }}.tar.zst"',
            "--profile ci-weighted-shard",
        ):
            self.assertIn(token, macos_pr_core_shard_body)
        for forbidden in (
            "cargo nextest run",
            "rust-target-",
            "./actions/setup-rust-toolchain",
            "--weights-file .config/linux-shard-weights.json",
        ):
            self.assertNotIn(forbidden, macos_pr_core_shard_body)
        self.assertNotIn("--examples", macos_build_body)
        self.assertIn("macos_target_args=(--tests)", macos_build_body)
        self.assertIn(
            'cargo-nextest nextest list --list-type binaries-only --message-format json --locked "${macos_pkgs[@]}" "${macos_target_args[@]}" > "${RUNNER_TEMP}/macos-binaries-metadata.json"',
            macos_build_body,
        )
        self.assertIn(
            'cargo nextest list --list-type binaries-only --message-format json --locked "${macos_pkgs[@]}" "${macos_target_args[@]}" > "${RUNNER_TEMP}/macos-binaries-metadata.json"',
            macos_build_body,
        )
        self.assertIn(
            'cargo metadata --format-version 1 --locked > "${RUNNER_TEMP}/macos-cargo-metadata.json"',
            macos_build_body,
        )
        self.assertNotIn("macos-nextest-archive.tar.zst", macos_build_body.split("Partition macOS nextest archives per shard")[0])
        self.assertNotIn(
            'cargo test --locked --no-run --message-format=json-render-diagnostics "${macos_pkgs[@]}" >> "$CARGO_ACTIVE_UNITS_FILE"',
            macos_build_body,
        )
        for token in (
            "scripts/cargo-tee-active-units.sh",
            "ORD_REAL_CARGO",
            "ORD_ACTIVE_UNITS_FILE",
            "cargo nextest list", "macos-nextest-list.json",
            "--target-dir target", "--cargo-metadata", "--binaries-metadata",
            '"compressionLevel": 0', "rust-target-macosbuild-",
            "Extract AWS-LC static prefix", "Save AWS-LC static prefix cache", "Save target cache",
        ):
            self.assertIn(token, macos_build_body)
        for forbidden in (
            "actions/download-artifact",
            "target/debug/pqvcs-sign",
            "cp target/debug/ord",
            "${{ runner.temp }}/pqvcs-sign",
            "${{ runner.temp }}/ord",
            "Restore Homebrew Bash 4+ cache",
            "Save Homebrew Bash 4+ cache",
            "Smoke-test pqvcs-sign locally on macOS",
            "Smoke-test actions/verify-proof locally on macOS",
            "Test pqvcs-sign (--features https-transport)",
            "macos-pqvcs-sign-https-archive.tar.zst",
            "${{ runner.temp }}/macos-pqvcs-sign-https-archive.tar.zst",
            "macos-shard-4-extras",
            "--features https-transport",
            'cargo test --locked --no-run --message-format=json-render-diagnostics -p pqvcs-sign --features https-transport --lib --test integration >> "$CARGO_ACTIVE_UNITS_FILE"',
        ):
            self.assertNotIn(forbidden, macos_build_body)
        self.assertEqual(macos_build_body.count("target/debug/ord"), 3)
        self.assertEqual(macos_build_body.count("path: target/debug/ord"), 2)
        self.assertIn('"name": "macos-ord-binary"', macos_build_body)
        self.assertIn('"paths": ["target/debug/ord"]', macos_build_body)
        upload_shared_step = macos_build_body[
            macos_build_body.index("- name: Upload macOS build artifacts"):
            macos_build_body.index("- name: Prune stale target artifacts")
        ]
        for shared_path in (
            "partitioned-archives/macos-nextest-archive-shard-1.tar.zst",
            "partitioned-archives/macos-nextest-archive-shard-4.tar.zst",
            "macos-nextest-list.json",
            "cargo-nextest",
            "macos-ord-binary",
            "target/debug/ord",
            "- name: Save ord binary cache",
        ):
            self.assertIn(shared_path, upload_shared_step)
        for excluded_from_shared in (
            "macos-pqvcs-sign-https-archive.tar.zst",
            "pqvcs-sign",
            "${{ runner.temp }}/ord",
        ):
            self.assertNotIn(excluded_from_shared, upload_shared_step)
        self.assertIn(
            "- name: Package macOS default-feature nextest archive",
            macos_build_body,
        )
        self.assertIn(
            "- name: Partition macOS nextest archives per shard",
            macos_build_body,
        )
        self.assertLess(
            macos_build_body.index("- name: Package macOS default-feature nextest archive"),
            macos_build_body.index("- name: Partition macOS nextest archives per shard"),
        )
        self.assertLess(
            macos_build_body.index("- name: Partition macOS nextest archives per shard"),
            macos_build_body.index("- name: Upload macOS build artifacts"),
        )
        self.assertLess(
            macos_build_body.index("- name: Upload macOS build artifacts"),
            macos_build_body.index("- name: Compute ord binary cache key"),
        )
        self.assertLess(
            macos_build_body.index("- name: Save ord binary cache"),
            macos_build_body.index("- name: Prune stale target artifacts"),
        )
        between_upload_and_prune = macos_build_body[
            macos_build_body.index("- name: Upload macOS build artifacts"):
            macos_build_body.index("- name: Prune stale target artifacts")
        ]
        self.assertEqual(
            between_upload_and_prune.count("- name: "),
            4,
            "macos_build must upload all build artifacts and save ord-replay cache before target cache pruning",
        )
        self.assertLess(
            macos_build_body.index("- name: Prune stale target artifacts"),
            macos_build_body.index("- name: Save target cache"),
        )

        self.assertIn("ORD_BUILD_COMMIT: ci-build", macos_build_body)
        self.assertIn("needs: [scope]", macos_clippy_body)
        self.assertIn("ORD_BUILD_COMMIT: static-check", macos_clippy_body)
        self.assertIn(
            "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.macos_rust == 'true' && needs.scope.outputs.macos_clippy == 'true'",
            macos_clippy_body,
        )
        self.assertIn("rust-target-macosclippy-", macos_clippy_body)

        for snippet in (
            "needs: [scope]",
            "ORD_BUILD_COMMIT: ci-build",
            "if: needs.scope.outputs.skip != 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'full-ci') || needs.scope.outputs.macos_specific == 'true') && (needs.scope.outputs.macos_fault == 'true' || needs.scope.outputs.macos_no_default == 'true')",
            "lane: ${{ fromJSON(needs.scope.outputs.macos_secondary_lanes || '[]') }}",
            "rust-target-macos${{ matrix.lane }}-",
            "--no-default-features",
            "Test pqvcs-sign (--features https-transport)",
            "cargo-nextest nextest run --locked --profile ci -p pqvcs-sign --features https-transport --lib --test integration",
            "scripts/cargo-tee-active-units.sh",
            "ORD_REAL_CARGO",
            "ORD_ACTIVE_UNITS_FILE",
            "--features fault-injection",
        ):
            self.assertIn(snippet, macos_secondary_body)
        self.assertNotIn("needs.scope.outputs.macos_rust == 'true'", macos_secondary_body)
        self.assertNotIn(
            'cargo test --locked --no-run --message-format=json-render-diagnostics -p pqvcs-kernel -p pqvcs-sign -p pqvcs-cli -p pqvcs-keystore --no-default-features --lib --test integration --test unit_backend --test backend_integration >> "$CARGO_ACTIVE_UNITS_FILE"',
            macos_secondary_body,
        )

        for snippet in (
            "needs: [scope, macos_build]",
            "shard: [1, 2, 3, 4]",
            "fail-fast: false",
            "- name: Extract pqvcs-sign and ord binaries from macOS nextest archive",
            "target/debug/pqvcs-sign target/debug/ord",
            "Restore Homebrew Bash 4+ cache",
            "Save Homebrew Bash 4+ cache",
            "if: matrix.shard == 4 && runner.environment == 'github-hosted'",
            "/opt/homebrew/Cellar/ncurses",
            "Smoke-test pqvcs-sign locally on macOS",
            "Smoke-test actions/verify-proof locally on macOS",
            'sign_bin="${RUNNER_TEMP}/pqvcs-sign"',
            'chmod +x "$sign_bin"',
            'ord_bin="${RUNNER_TEMP}/ord"',
            'chmod +x "$ord_bin"',
            "scripts/onramp-action-test.sh default",
            "scripts/onramp-action-test.sh strict",
            "./actions/verify-proof/run.sh",
            "pqvcs/proof-verify-result/v1",
            "pqvcs/proof-refusal/v1",
            "scripts/automation/macos_weighted_shard.py",
            "--weights-file .config/macos-shard-weights.json",
            "--runner-concurrency 3",
            "cargo-nextest nextest run",
            "--archive-file",
            "--config-file",
            "--profile ci-weighted-shard",
            "Upload macOS shard JUnit XML (shard ${{ matrix.shard }})",
            "if: always() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
            "name: macos-shard-junit-${{ matrix.shard }}",
            "path: target/nextest/ci-weighted-shard/junit.xml",
        ):
            self.assertIn(snippet, macos_shard_body)
        self.assertLess(
            macos_shard_body.index("- name: Activate bundled cargo-nextest"),
            macos_shard_body.index("- name: Restore Homebrew Bash 4+ cache"),
        )
        self.assertLess(
            macos_shard_body.index("- name: Extract pqvcs-sign and ord binaries from macOS nextest archive"),
            macos_shard_body.index("- name: Smoke-test pqvcs-sign locally on macOS"),
        )
        self.assertLess(
            macos_shard_body.index("- name: Smoke-test pqvcs-sign locally on macOS"),
            macos_shard_body.index("- name: Smoke-test actions/verify-proof locally on macOS"),
        )
        for forbidden in (
            "cargo nextest run",
            "rust-target-",
            "./actions/setup-rust-toolchain",
            '--partition "hash:${{ matrix.shard }}/4"',
            "--weights-file .config/linux-shard-weights.json",
            "Test pqvcs-sign (--features https-transport)",
            "macos-pqvcs-sign-https-archive.tar.zst",
            "macos-shard-4-extras",
        ):
            self.assertNotIn(forbidden, macos_shard_body)

        for snippet in (
            "name: check (macos apple silicon)",
            "runs-on: ubuntu-latest",
            "needs: [scope, macos_build, macos_clippy, macos_pr_core_build, macos_pr_core_shard, macos_shard, macos_secondary, macos_ord_tui, macos_vscode_extension]",
            "if: always() && !cancelled()",
        ):
            self.assertIn(snippet, macos_body)
        self.assertNotIn("macos_extra_checks", macos_body)

        prune_body = self._extract_check_workflow_job_body(workflow_text, "prune_target_caches")
        for dep in ("macos_build", "macos_clippy", "macos_secondary"):
            self.assertIn(dep, prune_body)
        self.assertNotIn(", macos]", prune_body)

        gate_match = re.search(
            r"^      - name: Require macOS checks to pass\n.*?^        run: \|\n(.*?)(?=^      - |\Z)",
            macos_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(gate_match, "missing Require macOS checks to pass script")
        assert gate_match is not None
        gate_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in gate_match.group(1).splitlines()
        )
        base_macos_env = {
            "SCOPE_RESULT": "success",
            "SCOPE_SKIP": "false",
            "SCOPE_MACOS_RUST": "true",
            "SCOPE_MACOS_SPECIFIC": "false",
            "SCOPE_ORD_TUI": "false",
            "SCOPE_VSCODE_EXTENSION": "false",
            "SCOPE_CACHE_PRUNING": "false",
            "SCOPE_FAULT": "true",
            "SCOPE_NO_DEFAULT": "true",
            "MACOS_SECONDARY_LANES": '["NoDefaultBackend","FaultInjection"]',
            "EVENT_NAME": "push",
            "FULL_CI": "false",
            "MACOS_BUILD_RESULT": "success",
            "MACOS_CLIPPY_RESULT": "success",
            "MACOS_PR_CORE_BUILD_RESULT": "skipped",
            "MACOS_PR_CORE_SHARD_RESULT": "skipped",
            "MACOS_SHARD_RESULT": "success",
            "MACOS_SECONDARY_RESULT": "success",
            "MACOS_ORD_TUI_RESULT": "skipped",
            "MACOS_VSCODE_EXTENSION_RESULT": "skipped",
        }
        for case_name, overrides, expected_rc in (
            ("all_pass", {}, 0),
            ("secondary_disabled_and_skipped", {"SCOPE_FAULT": "false", "SCOPE_NO_DEFAULT": "false", "MACOS_SECONDARY_LANES": "[]", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("secondary_required_but_skipped_fails", {"MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("build_failed_fails", {"MACOS_BUILD_RESULT": "failure"}, 1),
            ("shard_failed_fails", {"MACOS_SHARD_RESULT": "failure"}, 1),
            ("clippy_failed_fails", {"MACOS_CLIPPY_RESULT": "failure"}, 1),
            ("push_clippy_skipped_fails", {"MACOS_CLIPPY_RESULT": "skipped"}, 1),
            ("non_rust_skipped_passes", {"SCOPE_MACOS_RUST": "false", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("draft_skip_passes", {"EVENT_NAME": "pull_request", "SCOPE_SKIP": "true", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("missing_flags_fail_closed", {"SCOPE_FAULT": "", "SCOPE_NO_DEFAULT": ""}, 1),
            ("pr_routine_core_pass", {"EVENT_NAME": "pull_request", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "success", "MACOS_PR_CORE_BUILD_RESULT": "success", "MACOS_PR_CORE_SHARD_RESULT": "success", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("pr_routine_clippy_skipped_fails", {"EVENT_NAME": "pull_request", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_PR_CORE_BUILD_RESULT": "success", "MACOS_PR_CORE_SHARD_RESULT": "success", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_routine_clippy_failed_fails", {"EVENT_NAME": "pull_request", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "failure", "MACOS_PR_CORE_BUILD_RESULT": "success", "MACOS_PR_CORE_SHARD_RESULT": "success", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_routine_core_build_skipped_fails", {"EVENT_NAME": "pull_request", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "success", "MACOS_PR_CORE_BUILD_RESULT": "skipped", "MACOS_PR_CORE_SHARD_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_routine_core_build_failed_fails", {"EVENT_NAME": "pull_request", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "success", "MACOS_PR_CORE_BUILD_RESULT": "failure", "MACOS_PR_CORE_SHARD_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_routine_core_shard_failed_fails", {"EVENT_NAME": "pull_request", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "success", "MACOS_PR_CORE_BUILD_RESULT": "success", "MACOS_PR_CORE_SHARD_RESULT": "failure", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_cache_pruning_core_pass", {"EVENT_NAME": "pull_request", "SCOPE_CACHE_PRUNING": "true", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "success", "MACOS_PR_CORE_BUILD_RESULT": "success", "MACOS_PR_CORE_SHARD_RESULT": "success", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 0),
            ("pr_cache_pruning_clippy_skipped_fails", {"EVENT_NAME": "pull_request", "SCOPE_CACHE_PRUNING": "true", "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_PR_CORE_BUILD_RESULT": "success", "MACOS_PR_CORE_SHARD_RESULT": "success", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_cache_pruning_fail", {"EVENT_NAME": "pull_request", "SCOPE_CACHE_PRUNING": "true", "MACOS_BUILD_RESULT": "failure", "MACOS_CLIPPY_RESULT": "success", "MACOS_PR_CORE_BUILD_RESULT": "success", "MACOS_PR_CORE_SHARD_RESULT": "success", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("pr_full_ci_pass", {"EVENT_NAME": "pull_request", "FULL_CI": "true"}, 0),
            ("pr_full_ci_skipped_fails", {"EVENT_NAME": "pull_request", "FULL_CI": "true", "MACOS_SHARD_RESULT": "skipped"}, 1),
            ("pr_full_ci_build_skipped_fails", {"EVENT_NAME": "pull_request", "FULL_CI": "true", "MACOS_BUILD_RESULT": "skipped"}, 1),
            ("pr_full_ci_clippy_skipped_fails", {"EVENT_NAME": "pull_request", "FULL_CI": "true", "MACOS_CLIPPY_RESULT": "skipped"}, 1),
            ("pr_macos_specific_pass", {"EVENT_NAME": "pull_request", "SCOPE_MACOS_SPECIFIC": "true"}, 0),
            ("pr_macos_specific_clippy_skipped_fails", {"EVENT_NAME": "pull_request", "SCOPE_MACOS_SPECIFIC": "true", "MACOS_CLIPPY_RESULT": "skipped"}, 1),
            ("decoupled_macos_fault_only_passes_with_primary_skipped", {"SCOPE_MACOS_RUST": "false", "SCOPE_MACOS_FAULT": "true", "SCOPE_MACOS_NO_DEFAULT": "false", "MACOS_SECONDARY_LANES": '["FaultInjection"]', "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "success"}, 0),
            ("decoupled_macos_fault_only_fails_when_secondary_skipped", {"SCOPE_MACOS_RUST": "false", "SCOPE_MACOS_FAULT": "true", "SCOPE_MACOS_NO_DEFAULT": "false", "MACOS_SECONDARY_LANES": '["FaultInjection"]', "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "skipped"}, 1),
            ("decoupled_macos_fault_only_fails_when_secondary_failed", {"SCOPE_MACOS_RUST": "false", "SCOPE_MACOS_FAULT": "true", "SCOPE_MACOS_NO_DEFAULT": "false", "MACOS_SECONDARY_LANES": '["FaultInjection"]', "MACOS_BUILD_RESULT": "skipped", "MACOS_CLIPPY_RESULT": "skipped", "MACOS_SHARD_RESULT": "skipped", "MACOS_SECONDARY_RESULT": "failure"}, 1),
        ):
            with self.subTest(macos_gate=case_name):
                res = subprocess.run(
                    [BASH, "-euo", "pipefail", "-c", gate_script],
                    env={**os.environ, **base_macos_env, **overrides},
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, expected_rc, res.stdout + res.stderr)

        pr_core_if = "if: needs.scope.outputs.skip != 'true' && needs.scope.outputs.windows_rust == 'true' && needs.scope.outputs.windows_pr_core == 'true' && github.event_name == 'pull_request' && !contains(github.event.pull_request.labels.*.name, 'full-ci')"
        pr_core_build_body = self._extract_check_workflow_job_body(workflow_text, "windows_pr_core_build")
        for needle in ("runs-on: windows-latest", pr_core_if, "./scripts/check.ps1 -CiPrCore -CiBuild", "scripts/partition-nextest-archive.py", "windows-pr-core-helpers", "windows-ord-binary=target/debug/ord.exe", "uses: ./actions/batch-upload-artifacts", "manifest-file: ${{ runner.temp }}/windows-pr-core-upload-manifest.json"):
            self.assertIn(needle, pr_core_build_body)

        pr_core_shard_body = self._extract_check_workflow_job_body(workflow_text, "windows_pr_core_shard")
        for needle in ("needs: [scope, windows_pr_core_build]", "runs-on: windows-latest", pr_core_if, "PROPTEST_CASES: 32", "name: windows-pr-core-helpers", "name: windows-pr-core-archive-shard-${{ matrix.shard }}", "./scripts/check.ps1 -CiPrCore", "-ArchiveFile", "-TestListJson"):
            self.assertIn(needle, pr_core_shard_body)

        toolchain_action = (
            ROOT / "actions" / "setup-rust-toolchain" / "action.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("aarch64-apple-darwin", toolchain_action)
        self.assertIn("x86_64-apple-darwin", toolchain_action)

    def test_macos_shard_4_binary_extraction_handles_zstd_epipe(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        macos_shard_body = self._extract_check_workflow_job_body(workflow_text, "macos_shard")
        extract_match = re.search(
            r"^      - name: Extract pqvcs-sign and ord binaries from macOS nextest archive\n"
            r".*?^        run: \|\n(.*?)(?=^      - |\Z)",
            macos_shard_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(
            extract_match,
            "missing Extract pqvcs-sign and ord binaries from macOS nextest archive step",
        )
        assert extract_match is not None
        extract_script = "\n".join(
            line[10:] if line.startswith(" " * 10) else line
            for line in extract_match.group(1).splitlines()
        )

        self.assertNotIn("zstd_rc != 0 && zstd_rc != 141", extract_script)
        self.assertNotIn("zstd_rc", extract_script)
        self.assertIn("cat >/dev/null || true", extract_script)
        self.assertIn('if [[ ! -f "$extracted_bin" || ! -s "$extracted_bin" ]]', extract_script)
        self.assertIn("for bin_name in pqvcs-sign ord;", extract_script)

        rendered_script = extract_script.replace("${{ matrix.shard }}", "4")

        def write_tar(archive_path: Path, entries: list[tuple[str, bytes]]) -> None:
            with tarfile.open(archive_path, "w") as tf:
                for name, payload in entries:
                    info = tarfile.TarInfo(name=name)
                    info.size = len(payload)
                    info.mode = 0o755
                    tf.addfile(info, io.BytesIO(payload))

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp = Path(tmp_dir)
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            fake_zstd = fake_bin / "zstd"
            fake_zstd.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "if os.environ.get('FAKE_ZSTD_FAIL') == '1':\n"
                "    sys.stderr.write('zstd: corrupt archive\\n')\n"
                "    sys.exit(1)\n"
                "with open(sys.argv[-1], 'rb') as fh:\n"
                "    try:\n"
                "        while chunk := fh.read(65536):\n"
                "            sys.stdout.buffer.write(chunk)\n"
                "            sys.stdout.buffer.flush()\n"
                "    except BrokenPipeError:\n"
                "        sys.stderr.write('zstd: /*stdout*\\\\: Broken pipe\\n')\n"
                "        sys.exit(1)\n",
                encoding="utf-8",
            )
            fake_zstd.chmod(0o755)

            archive_path = tmp / "macos-nextest-archive-shard-4.tar.zst"
            base_env = {
                **os.environ,
                "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
                "RUNNER_TEMP": str(tmp),
            }

            # 1. Valid archive with large trailing payload after requested binaries succeeds without EPIPE.
            write_tar(
                archive_path,
                [
                    ("target/debug/pqvcs-sign", b"#!/bin/sh\necho sign\n"),
                    ("target/debug/ord", b"#!/bin/sh\necho ord\n"),
                    ("target/debug/trailing-padding.bin", b"\x00" * (2 * 1024 * 1024)),
                ],
            )
            ok_res = subprocess.run(
                [BASH, "-euo", "pipefail", "-c", rendered_script],
                env=base_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stdout + ok_res.stderr)
            self.assertEqual((tmp / "pqvcs-sign").read_bytes(), b"#!/bin/sh\necho sign\n")
            self.assertEqual((tmp / "ord").read_bytes(), b"#!/bin/sh\necho ord\n")
            self.assertTrue(os.access(tmp / "pqvcs-sign", os.X_OK))
            self.assertTrue(os.access(tmp / "ord", os.X_OK))

            # 2. Decompression failure still fails the step.
            corrupt_res = subprocess.run(
                [BASH, "-euo", "pipefail", "-c", rendered_script],
                env={**base_env, "FAKE_ZSTD_FAIL": "1"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(corrupt_res.returncode, 0)

            # 3. Empty extracted binary fails the non-empty check.
            write_tar(
                archive_path,
                [
                    ("target/debug/pqvcs-sign", b""),
                    ("target/debug/ord", b"#!/bin/sh\necho ord\n"),
                ],
            )
            empty_res = subprocess.run(
                [BASH, "-euo", "pipefail", "-c", rendered_script],
                env=base_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(empty_res.returncode, 0)
            self.assertIn("Expected non-empty extracted binary", empty_res.stderr)

            # 4. Missing binary fails extraction.
            write_tar(
                archive_path,
                [
                    ("target/debug/pqvcs-sign", b"#!/bin/sh\necho sign\n"),
                ],
            )
            missing_res = subprocess.run(
                [BASH, "-euo", "pipefail", "-c", rendered_script],
                env=base_env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(missing_res.returncode, 0)
