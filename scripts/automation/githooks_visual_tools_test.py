"""Pre-commit and pre-push hook regression tests for ord-tui and VS Code extension parity."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        git,
        make_standalone_minimal_path,
        shell_path,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        git,
        make_standalone_minimal_path,
        shell_path,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )


ORD_TUI_CLI_CONTRACT_TESTS = (
    "--test git_and_workflow_parity "
    "--test hunks_theme_config "
    "--test integration "
    "--test lazy_and_terminal "
    "--test modal_guards "
    "--test mutations "
    "--test workspaces_supervision "
    "--test write_modals"
)


def setup_visual_tools_packages(
    repo: Path,
    *,
    include_workspace: bool = False,
    include_check_sh: bool = False,
) -> None:
    write_text(
        repo / "sidecars" / "ord-tui" / "Cargo.toml",
        '[package]\nname = "ord-tui"\nversion = "0.1.0"\nedition = "2024"\n\n[workspace]\n',
    )
    write_text(repo / "sidecars" / "ord-tui" / "src" / "main.rs", "fn main() {}\n")
    write_text(
        repo / "editors" / "vscode" / "package.json",
        '{\n  "name": "ordinality-vscode",\n  "scripts": {"compile": "tsc", "test": "node --test", "package": "vsce package"}\n}\n',
    )
    write_text(repo / "editors" / "vscode" / "src" / "extension.ts", "export function activate() {}\n")
    write_text(repo / "editors" / "vscode" / "node_modules" / ".keep", "")
    add_paths = [
        "sidecars/ord-tui",
        "editors/vscode/package.json",
        "editors/vscode/src/extension.ts",
    ]
    if include_workspace:
        write_text(
            repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/pqvcs-cli"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            repo / "crates" / "pqvcs-cli" / "Cargo.toml",
            '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        write_text(repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() {}\n")
        add_paths.extend(["Cargo.toml", "crates/pqvcs-cli"])
    if include_check_sh:
        write_executable(
            repo / "scripts" / "check.sh",
            '#!/usr/bin/env bash\nprintf \'sh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\n',
        )
        add_paths.append("scripts/check.sh")
    git(repo, "add", *add_paths)
    git(repo, "commit", "-m", "add visual tool packages")


def write_visual_tools_npm_stub(bin_dir: Path) -> None:
    py_exe = shell_path(sys.executable)
    write_executable(
        bin_dir / "npm",
        "#!/bin/sh\n"
        'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
        "  printf 'git environment leaked into npm\\n' >&2\n"
        "  exit 97\n"
        "fi\n"
        'printf \'%s|%s\\n\' "$PWD" "$*" >> "$HOOK_TEST_NPM_LOG"\n'
        'if [ -n "${HOOK_TEST_FAIL_NPM_SCRIPT:-}" ]; then\n'
        '  if [ "${1:-}" = "run" ] && [ "${2:-}" = "$HOOK_TEST_FAIL_NPM_SCRIPT" ]; then\n'
        '    printf \'simulated npm failure: %s\\n\' "$2" >&2\n'
        "    exit 1\n"
        "  fi\n"
        '  if [ "${1:-}" = "$HOOK_TEST_FAIL_NPM_SCRIPT" ]; then\n'
        '    printf \'simulated npm failure: %s\\n\' "$1" >&2\n'
        "    exit 1\n"
        "  fi\n"
        "fi\n"
        'if [ "${1:-}" = "run" ] && [ "${2:-}" = "package" ]; then\n'
        '  case "${HOOK_TEST_VSIX_MODE:-valid}" in\n'
        "    none) ;;\n"
        "    corrupt)\n"
        "      printf 'not-a-zip' > ordinality-vscode-0.1.0.vsix\n"
        "      ;;\n"
        "    multiple)\n"
        f'      "{py_exe}" -c "import zipfile; [zipfile.ZipFile(n, \'w\').writestr(\'extension/package.json\', \'{{}}\') for n in (\'ordinality-vscode-0.1.0.vsix\', \'ordinality-vscode-0.2.0.vsix\')]"\n'
        "      ;;\n"
        "    *)\n"
        f'      "{py_exe}" -c "import zipfile; z = zipfile.ZipFile(\'ordinality-vscode-0.1.0.vsix\', \'w\'); z.writestr(\'extension/package.json\', \'{{}}\'); z.close()"\n'
        "      ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n",
    )


class PreCommitVisualToolsHooksMixin:
    def test_pre_commit_ord_tui_only_runs_fmt_and_clippy_without_workspace_checks(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo)
        write_text(self.repo / "sidecars" / "ord-tui" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "sidecars/ord-tui/src/main.rs")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        cargo_log = self.tmp_root / "ord_tui_pre_commit_cargo.log"
        npm_log = self.tmp_root / "ord_tui_pre_commit_npm.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log),
            self.repo,
        )

        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("ord-tui cargo fmt --check", passed.stdout)
        self.assertIn("ord-tui cargo clippy", passed.stdout)
        self.assertNotIn("rustfmt --check (staged .rs)", passed.stdout)
        self.assertFalse(npm_log.exists())
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            [
                "fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
            ],
        )

        cargo_log.unlink()
        failed_fmt = self.run_hook(".githooks/pre-commit", dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="fmt"))
        self.assertNotEqual(failed_fmt.returncode, 0)
        self.assertIn("FAILED [pre-commit]: ord-tui cargo fmt --check", failed_fmt.stderr)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 1)

        cargo_log.unlink()
        failed_clippy = self.run_hook(".githooks/pre-commit", dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="clippy"))
        self.assertNotEqual(failed_clippy.returncode, 0)
        self.assertIn("FAILED [pre-commit]: ord-tui cargo clippy", failed_clippy.stderr)

    def test_pre_commit_vscode_extension_only_runs_compile_and_handles_missing_deps(self):
        self.init_hook_repo(cargo_env_fails=True)
        setup_visual_tools_packages(self.repo)
        write_text(self.repo / "editors" / "vscode" / "src" / "extension.ts", "export function activate() { return 1; }\n")
        git(self.repo, "add", "editors/vscode/src/extension.ts")

        bin_dir = self.make_cargo_stubs()
        write_visual_tools_npm_stub(bin_dir)
        cargo_log = self.tmp_root / "vscode_pre_commit_cargo.log"
        npm_log = self.tmp_root / "vscode_pre_commit_npm.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log),
            self.repo,
        )

        res = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("VS Code extension compile (editors/vscode)", res.stdout)
        self.assertFalse(cargo_log.exists())
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 1, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/editors/vscode|run compile"), npm_lines)

        res_fail = self.run_hook(".githooks/pre-commit", dict(env, HOOK_TEST_FAIL_NPM_SCRIPT="compile"))
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("FAILED [pre-commit]: VS Code extension compile (editors/vscode)", res_fail.stderr)

        shutil.rmtree(self.repo / "editors" / "vscode" / "node_modules")
        npm_log.unlink()
        res_missing_nm = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(res_missing_nm.returncode, 0)
        self.assertIn("editors/vscode/node_modules is missing", res_missing_nm.stderr)
        self.assertIn("npm ci", res_missing_nm.stderr)
        self.assertFalse(npm_log.exists())

        write_text(self.repo / "editors" / "vscode" / "node_modules" / ".keep", "")
        no_npm_bin = make_standalone_minimal_path(self.tmp_root, "pre_commit_vscode_no_npm", include_npm=False)
        env_no_npm = dict(os.environ, PATH=str(no_npm_bin))
        if os.name == "nt":
            env_no_npm["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_no_npm = self.run_hook(".githooks/pre-commit", env_no_npm)
        self.assertNotEqual(res_no_npm.returncode, 0)
        self.assertIn("npm is required for VS Code extension checks", res_no_npm.stderr)
        self.assertIn("npm ci", res_no_npm.stderr)

    def test_pre_commit_cli_only_skips_visual_tools_and_fail_open_runs_both(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo, include_workspace=True)
        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        cargo_log = self.tmp_root / "visual_mixed_pre_commit_cargo.log"
        npm_log = self.tmp_root / "visual_mixed_pre_commit_npm.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log)

        # 1. pqvcs-cli-only commit stays fast and skips ord-tui and editors/vscode.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        res_cli = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        self.assertFalse(npm_log.exists())
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("sidecars/ord-tui/Cargo.toml", cargo_text)
        self.assertIn("clippy --locked -p pqvcs-cli", cargo_text)

        # 2. Fail-open (ci-scope failure) runs both ord-tui and editors/vscode checks.
        cargo_log.unlink()
        orig_scope = (self.repo / "scripts" / "ci-scope.sh").read_text(encoding="utf-8")
        write_executable(self.repo / "scripts" / "ci-scope.sh", "#!/usr/bin/env bash\nexit 1\n")
        res_fail_open = self.run_hook(".githooks/pre-commit", env)
        write_executable(self.repo / "scripts" / "ci-scope.sh", orig_scope)
        self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertIn("fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check", cargo_text)
        self.assertIn("clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings", cargo_text)
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 1, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/editors/vscode|run compile"), npm_lines)

    def test_pre_commit_package_markdown_skips_ord_tui_and_vscode_checks(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo, include_workspace=True)
        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        cargo_log = self.tmp_root / "visual_md_pre_commit_cargo.log"
        npm_log = self.tmp_root / "visual_md_pre_commit_npm.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log)

        # 1. Markdown-only edits in sidecars/ord-tui and editors/vscode skip Cargo and npm checks.
        write_text(self.repo / "sidecars" / "ord-tui" / "README.md", "# ord-tui\n")
        write_text(self.repo / "editors" / "vscode" / "README.md", "# vscode\n")
        git(self.repo, "add", "sidecars/ord-tui/README.md", "editors/vscode/README.md")
        res_md = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_md.returncode, 0, res_md.stdout + res_md.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(npm_log.exists())

        # 2. Mixed pqvcs-cli + package Markdown keeps ord-tui and VS Code checks skipped via staged_has_*.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 2; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        res_mixed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        self.assertFalse(npm_log.exists())
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("sidecars/ord-tui/Cargo.toml", cargo_text)
        self.assertIn("clippy --locked -p pqvcs-cli", cargo_text)


class PrePushVisualToolsHooksMixin:
    def test_pre_push_ord_tui_only_builds_ord_and_runs_four_checks_with_nextest_fallback(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo, include_check_sh=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "sidecars" / "ord-tui" / "src" / "main.rs", "fn main() { let _ = 42; }\n")
        git(self.repo, "add", "sidecars/ord-tui/src/main.rs")
        git(self.repo, "commit", "-m", "edit ord-tui")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "ord_tui_pre_push_cargo.log"
        npm_log = self.tmp_root / "ord_tui_pre_push_npm.log"
        check_log = self.tmp_root / "ord_tui_pre_push_check.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log),
            self.repo,
        )
        push_stdin = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        res_nextest = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res_nextest.returncode, 0, res_nextest.stdout + res_nextest.stderr)
        self.assertFalse(npm_log.exists())
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            [
                "build --locked -p pqvcs-cli --bin ord",
                "fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
                "nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml",
            ],
        )

        # Without cargo-nextest on PATH, falls back to cargo test --locked.
        no_nextest_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_ord_tui_no_nextest", include_cargo=True)
        cargo_log_fallback = self.tmp_root / "ord_tui_pre_push_fallback_cargo.log"
        env_fallback = dict(
            os.environ,
            PATH=str(no_nextest_bin),
            HOOK_TEST_CARGO_LOG=shell_path(cargo_log_fallback),
            HOOK_TEST_CHECK_LOG=shell_path(check_log),
        )
        env_fallback.pop("OS", None)
        if os.name == "nt":
            env_fallback["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_fallback = self.run_hook(".githooks/pre-push", env_fallback, push_stdin, "origin")
        self.assertEqual(res_fallback.returncode, 0, res_fallback.stdout + res_fallback.stderr)
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log_fallback.read_text(encoding="utf-8").splitlines(),
            [
                "build --locked -p pqvcs-cli --bin ord",
                "fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
                "test --locked --manifest-path sidecars/ord-tui/Cargo.toml",
            ],
        )

        res_fail = self.run_hook(".githooks/pre-push", dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="clippy"), push_stdin, "origin")
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: ord-tui cargo clippy", res_fail.stderr)

    def test_pre_push_vscode_extension_only_tests_packages_verifies_vsix_and_handles_missing_deps(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo, include_check_sh=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "editors" / "vscode" / "src" / "extension.ts", "export function activate() { return 2; }\n")
        git(self.repo, "add", "editors/vscode/src/extension.ts")
        git(self.repo, "commit", "-m", "edit vscode extension")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "vscode_pre_push_cargo.log"
        npm_log = self.tmp_root / "vscode_pre_push_npm.log"
        check_log = self.tmp_root / "vscode_pre_push_check.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log),
            self.repo,
        )
        push_stdin = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        # Stale .vsix is removed before packaging so single-.vsix verification passes.
        stale_vsix = self.repo / "editors" / "vscode" / "ordinality-vscode-0.0.1.vsix"
        write_text(stale_vsix, "stale")
        res = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(stale_vsix.exists())
        self.assertTrue((self.repo / "editors" / "vscode" / "ordinality-vscode-0.1.0.vsix").is_file())
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            ["build --locked -p pqvcs-cli --bin ord"],
        )
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 2, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/editors/vscode|test"), npm_lines)
        self.assertTrue(npm_lines[1].replace("\\", "/").endswith("/editors/vscode|run package"), npm_lines)

        # VSIX verification fails when 0, >1, or corrupt .vsix artifacts are produced.
        for mode in ("none", "multiple", "corrupt"):
            with self.subTest(vsix_mode=mode):
                res_bad_vsix = self.run_hook(
                    ".githooks/pre-push",
                    dict(env, HOOK_TEST_VSIX_MODE=mode),
                    push_stdin,
                    "origin",
                )
                self.assertNotEqual(res_bad_vsix.returncode, 0)
                self.assertIn("FAILED [pre-push]: VS Code extension VSIX verification (editors/vscode)", res_bad_vsix.stderr)

        # Missing node_modules fails closed without invoking Cargo or npm.
        shutil.rmtree(self.repo / "editors" / "vscode" / "node_modules")
        cargo_log.unlink()
        npm_log.unlink()
        res_missing_nm = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertNotEqual(res_missing_nm.returncode, 0)
        self.assertIn("editors/vscode/node_modules is missing", res_missing_nm.stderr)
        self.assertIn("npm ci", res_missing_nm.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(npm_log.exists())

        # Missing npm on PATH fails closed with npm ci instructions.
        write_text(self.repo / "editors" / "vscode" / "node_modules" / ".keep", "")
        no_npm_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_vscode_no_npm", include_npm=False)
        env_no_npm = dict(os.environ, PATH=str(no_npm_bin))
        if os.name == "nt":
            env_no_npm["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_no_npm = self.run_hook(".githooks/pre-push", env_no_npm, push_stdin, "origin")
        self.assertNotEqual(res_no_npm.returncode, 0)
        self.assertIn("npm is required for VS Code extension checks", res_no_npm.stderr)
        self.assertIn("npm ci", res_no_npm.stderr)

    def test_pre_push_shared_ord_build_full_prepush_and_fail_open_for_visual_tools(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo, include_workspace=True, include_check_sh=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "visual_matrix_pre_push_cargo.log"
        npm_log = self.tmp_root / "visual_matrix_pre_push_npm.log"
        check_log = self.tmp_root / "visual_matrix_pre_push_check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log)

        # 1. pqvcs-cli edit triggers BOTH ord_tui and vscode_extension, defers the shared `ord`
        # build until after the worker, runs only the 8 ord-spawning ord-tui integration targets
        # (skipping fmt/clippy), and skips VSIX packaging/verification when editors/vscode/* did not change.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 9; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        git(self.repo, "commit", "-m", "cli edit triggering visual tools")
        cli_sha = git(self.repo, "rev-parse", "HEAD")

        res_cli = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {cli_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        cargo_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            cargo_lines,
            [
                "build --locked -p pqvcs-cli --bin ord",
                f"nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml {ORD_TUI_CLI_CONTRACT_TESTS}",
            ],
        )
        worker_banner = "pwsh scripts/check.ps1 -Worker" if os.name == "nt" else "scripts/check.sh --worker"
        self.assertLess(res_cli.stdout.index(worker_banner), res_cli.stdout.index("==> [pre-push] build ord CLI binary"))
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 1, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/editors/vscode|test"), npm_lines)
        self.assertEqual(list((self.repo / "editors" / "vscode").glob("*.vsix")), [])
        self.assertIn("--package pqvcs-cli", check_log.read_text(encoding="utf-8"))

        # 1b. Without cargo-nextest on PATH, CLI-only push falls back to cargo test with the same 8 targets.
        no_nextest_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_cli_only_no_nextest", include_cargo=True)
        write_visual_tools_npm_stub(no_nextest_bin)
        write_executable(no_nextest_bin / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        cargo_log_fallback = self.tmp_root / "visual_matrix_cli_fallback_cargo.log"
        check_log_fallback = self.tmp_root / "visual_matrix_cli_fallback_check.log"
        npm_log_fallback = self.tmp_root / "visual_matrix_cli_fallback_npm.log"
        env_fallback = dict(
            os.environ,
            PATH=str(no_nextest_bin),
            HOOK_TEST_CARGO_LOG=shell_path(cargo_log_fallback),
            HOOK_TEST_NPM_LOG=shell_path(npm_log_fallback),
            HOOK_TEST_CHECK_LOG=shell_path(check_log_fallback),
        )
        env_fallback.pop("OS", None)
        if os.name == "nt":
            env_fallback["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_cli_fallback = self.run_hook(
            ".githooks/pre-push",
            env_fallback,
            f"refs/heads/main {cli_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_cli_fallback.returncode, 0, res_cli_fallback.stdout + res_cli_fallback.stderr)
        self.assertEqual(
            cargo_log_fallback.read_text(encoding="utf-8").splitlines(),
            [
                "build --locked -p pqvcs-cli --bin ord",
                f"test --locked --manifest-path sidecars/ord-tui/Cargo.toml {ORD_TUI_CLI_CONTRACT_TESTS}",
            ],
        )

        # 2. Docs-only push with ORD_FULL_PREPUSH=1 runs full ord-tui and full editors/vscode (including VSIX).
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink()
        write_text(self.repo / "README.md", "# Ordinality\n")
        git(self.repo, "add", "README.md")
        git(self.repo, "commit", "-m", "docs edit for full prepush")
        docs_sha = git(self.repo, "rev-parse", "HEAD")

        res_full = self.run_hook(
            ".githooks/pre-push",
            dict(env, ORD_FULL_PREPUSH="1"),
            f"refs/heads/main {docs_sha} refs/heads/main {cli_sha}\n",
            "origin",
        )
        self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
        cargo_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            cargo_lines,
            [
                "build --locked -p pqvcs-cli --bin ord",
                "fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
                "nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml",
            ],
        )
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 2)
        self.assertFalse(check_log.exists())

        # 3. Fail-open (empty stdin) runs full ord-tui and full editors/vscode (including VSIX) with a single ord build.
        cargo_log.unlink()
        npm_log.unlink()
        res_fail_open = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
        cargo_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            cargo_lines,
            [
                "build --locked -p pqvcs-cli --bin ord",
                "fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
                "nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml",
            ],
        )
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 2)
        self.assertTrue(check_log.exists())

        # 4. Mixed pqvcs-cli + sidecars/ord-tui push runs full ord-tui checks after the worker and ord build.
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink()
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 10; }\n")
        write_text(self.repo / "sidecars" / "ord-tui" / "src" / "main.rs", "fn main() { let _ = 10; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs", "sidecars/ord-tui/src/main.rs")
        git(self.repo, "commit", "-m", "mixed cli and ord-tui edit")
        mixed_sha = git(self.repo, "rev-parse", "HEAD")

        res_mixed = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {mixed_sha} refs/heads/main {docs_sha}\n",
            "origin",
        )
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            [
                "build --locked -p pqvcs-cli --bin ord",
                "fmt --manifest-path sidecars/ord-tui/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-tui/Cargo.toml --all-targets -- -D warnings",
                "nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml",
            ],
        )
        self.assertLess(res_mixed.stdout.index(worker_banner), res_mixed.stdout.index("==> [pre-push] build ord CLI binary"))

    def test_pre_push_cli_only_skips_vscode_when_node_deps_missing_but_strict_modes_fail_closed(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo, include_workspace=True, include_check_sh=True)
        write_text(
            self.repo / "crates" / "pqvcs-cli-mutate" / "Cargo.toml",
            '[package]\nname = "pqvcs-cli-mutate"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        write_text(self.repo / "crates" / "pqvcs-cli-mutate" / "src" / "lib.rs", "pub fn mutate() {}\n")
        git(self.repo, "add", "crates/pqvcs-cli-mutate")
        git(self.repo, "commit", "-m", "add cli subcrate")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "crates" / "pqvcs-cli-mutate" / "src" / "lib.rs", "pub fn mutate() -> u32 { 1 }\n")
        git(self.repo, "add", "crates/pqvcs-cli-mutate/src/lib.rs")
        git(self.repo, "commit", "-m", "edit cli subcrate")
        subcrate_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "cli_missing_deps_cargo.log"
        npm_log = self.tmp_root / "cli_missing_deps_npm.log"
        check_log = self.tmp_root / "cli_missing_deps_check.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log)
        push_stdin = f"refs/heads/main {subcrate_sha} refs/heads/main {base_sha}\n"

        # 1. Missing node_modules on CLI subcrate push skips VS Code tests locally while still running ord-tui checks.
        shutil.rmtree(self.repo / "editors" / "vscode" / "node_modules")
        res_missing_nm = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res_missing_nm.returncode, 0, res_missing_nm.stdout + res_missing_nm.stderr)
        self.assertIn("skipping VS Code extension tests locally", res_missing_nm.stdout)
        self.assertIn("enforced in CI", res_missing_nm.stdout)
        self.assertTrue(cargo_log.exists())
        self.assertIn("sidecars/ord-tui/Cargo.toml", cargo_log.read_text(encoding="utf-8"))
        self.assertFalse(npm_log.exists())
        self.assertIn("--package pqvcs-cli-mutate", check_log.read_text(encoding="utf-8"))

        # 2. ORD_FULL_PREPUSH=1 and fail-open still fail closed when node_modules is missing.
        res_full_missing = self.run_hook(".githooks/pre-push", dict(env, ORD_FULL_PREPUSH="1"), push_stdin, "origin")
        self.assertNotEqual(res_full_missing.returncode, 0)
        self.assertIn("editors/vscode/node_modules is missing", res_full_missing.stderr)

        res_fail_open_missing = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertNotEqual(res_fail_open_missing.returncode, 0)
        self.assertIn("editors/vscode/node_modules is missing", res_fail_open_missing.stderr)

        # 3. Missing npm on PATH on CLI subcrate push logs a skip notice and exits 0.
        write_text(self.repo / "editors" / "vscode" / "node_modules" / ".keep", "")
        check_log.unlink()
        no_npm_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_cli_no_npm", include_npm=False, include_cargo=True)
        write_executable(no_npm_bin / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        env_no_npm = dict(
            os.environ,
            PATH=str(no_npm_bin),
            HOOK_TEST_CARGO_LOG=shell_path(cargo_log),
            HOOK_TEST_CHECK_LOG=shell_path(check_log),
        )
        env_no_npm.pop("OS", None)
        if os.name == "nt":
            env_no_npm["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_no_npm = self.run_hook(".githooks/pre-push", env_no_npm, push_stdin, "origin")
        self.assertEqual(res_no_npm.returncode, 0, res_no_npm.stdout + res_no_npm.stderr)
        self.assertIn("skipping VS Code extension tests locally", res_no_npm.stdout)
        self.assertIn("npm was not found on PATH", res_no_npm.stdout)
        self.assertIn("--package pqvcs-cli-mutate", check_log.read_text(encoding="utf-8"))

    def test_pre_push_package_markdown_skips_ord_build_and_strict_vscode_packaging(self):
        self.init_hook_repo()
        setup_visual_tools_packages(self.repo, include_workspace=True, include_check_sh=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "visual_md_pre_push_cargo.log"
        npm_log = self.tmp_root / "visual_md_pre_push_npm.log"
        check_log = self.tmp_root / "visual_md_pre_push_check.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log, HOOK_TEST_CHECK_LOG=check_log),
            self.repo,
        )

        # 1. Markdown-only push in sidecars/ord-tui and editors/vscode skips ord CLI build, Cargo, and npm.
        write_text(self.repo / "sidecars" / "ord-tui" / "README.md", "# ord-tui\n")
        write_text(self.repo / "editors" / "vscode" / "README.md", "# vscode\n")
        git(self.repo, "add", "sidecars/ord-tui/README.md", "editors/vscode/README.md")
        git(self.repo, "commit", "-m", "edit package readmes")
        md_sha = git(self.repo, "rev-parse", "HEAD")

        res_md = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {md_sha} refs/heads/main {base_sha}\n", "origin")
        self.assertEqual(res_md.returncode, 0, res_md.stdout + res_md.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(npm_log.exists())
        self.assertFalse(check_log.exists())

        # 2. Mixed pqvcs-cli + editors/vscode/README.md push does NOT force strict VSIX packaging.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 7; }\n")
        write_text(self.repo / "editors" / "vscode" / "README.md", "# vscode updated\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs", "editors/vscode/README.md")
        git(self.repo, "commit", "-m", "edit cli and vscode readme")
        mixed_sha = git(self.repo, "rev-parse", "HEAD")

        res_mixed = self.run_hook(".githooks/pre-push", env, f"refs/heads/main {mixed_sha} refs/heads/main {md_sha}\n", "origin")
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 1, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/editors/vscode|test"), npm_lines)
        self.assertEqual(list((self.repo / "editors" / "vscode").glob("*.vsix")), [])
