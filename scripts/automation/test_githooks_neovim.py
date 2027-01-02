"""Pre-commit and pre-push hook regression tests for Neovim plugin parity."""

from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        fast_import_branches,
        fast_import_head,
        git,
        make_standalone_minimal_path,
        shell_path,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )
    from scripts.automation.githooks_visual_tools_test import (
        setup_visual_tools_packages,
        write_visual_tools_npm_stub,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        GitHooksTestBase,
        fast_import_branches,
        fast_import_head,
        git,
        make_standalone_minimal_path,
        shell_path,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )
    from githooks_visual_tools_test import (
        setup_visual_tools_packages,
        write_visual_tools_npm_stub,
    )


def _setup_neovim_plugin_package(
    repo: Path,
    *,
    include_workspace: bool = False,
    include_visual_tools: bool = False,
    include_ord_mcp: bool = False,
    include_check_sh: bool = False,
) -> str:
    if include_visual_tools:
        setup_visual_tools_packages(
            repo,
            include_workspace=include_workspace,
            include_check_sh=include_check_sh,
        )
    files: dict[str, str | tuple[str, str]] = {
        "editors/neovim/lua/ordinality/init.lua": "local M = {}\nreturn M\n",
        "editors/neovim/tests/run_tests.lua": "print('ok')\n",
        "editors/neovim/tests/run.sh": (
            "100755",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
            "  printf 'git environment leaked into editors/neovim/tests/run.sh\\n' >&2\n"
            "  exit 97\n"
            "fi\n"
            'NVIM_BIN="${NVIM_BIN:-nvim}"\n'
            'if [ -n "${HOOK_TEST_NEOVIM_LOG:-}" ]; then\n'
            '  printf \'run_sh|%s\\n\' "$NVIM_BIN" >> "$HOOK_TEST_NEOVIM_LOG"\n'
            "fi\n"
            'exec "$NVIM_BIN" --headless -u NONE -c "luafile editors/neovim/tests/run_tests.lua"\n',
        ),
    }
    if not include_visual_tools:
        if include_workspace:
            files["Cargo.toml"] = '[workspace]\nmembers = ["crates/pqvcs-cli"]\n\n[workspace.package]\nedition = "2021"\n'
            files["crates/pqvcs-cli/Cargo.toml"] = '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n'
            files["crates/pqvcs-cli/src/main.rs"] = "fn main() {}\n"
        if include_check_sh:
            files["scripts/check.sh"] = ("100755", '#!/usr/bin/env bash\nprintf \'sh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\n')
    if include_ord_mcp:
        files["sidecars/ord-mcp/Cargo.toml"] = '[package]\nname = "ord-mcp"\nversion = "0.1.0"\nedition = "2024"\n\n[workspace]\n'
        files["sidecars/ord-mcp/src/main.rs"] = "fn main() {}\n"
    return fast_import_head(repo, files, "add neovim plugin package", sync_index=True)


def _write_nvim_stub(path: Path) -> None:
    write_executable(
        path,
        "#!/bin/sh\n"
        'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
        "  printf 'git environment leaked into nvim\\n' >&2\n"
        "  exit 97\n"
        "fi\n"
        'if [ -n "${HOOK_TEST_NVIM_LOG:-}" ]; then\n'
        '  printf \'%s|%s|%s\\n\' "$0" "${ORD_NEOVIM_SYNTAX_FILE:-}" "$*" >> "$HOOK_TEST_NVIM_LOG"\n'
        "fi\n"
        'if [ -n "${ORD_NEOVIM_SYNTAX_FILE:-}" ]; then\n'
        '  if grep -q "SYNTAX_ERROR" "$ORD_NEOVIM_SYNTAX_FILE" 2>/dev/null; then\n'
        '    printf \'%s:1: unexpected symbol near SYNTAX_ERROR\\n\' "$ORD_NEOVIM_SYNTAX_FILE" >&2\n'
        "    exit 1\n"
        "  fi\n"
        "fi\n"
        'if [ "${HOOK_TEST_FAIL_NVIM:-0}" = "1" ]; then\n'
        "  printf 'simulated neovim test failure\\n' >&2\n"
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
    )


class GitHooksNeovimTest(GitHooksTestBase):
    def test_pre_commit_neovim_lua_syntax_check_passes_fails_and_respects_nvim_bin(self):
        self.init_hook_repo(cargo_env_fails=True)
        _setup_neovim_plugin_package(self.repo)
        write_text(
            self.repo / "editors" / "neovim" / "lua" / "ordinality" / "init.lua",
            "local M = { ok = true }\nreturn M\n",
        )
        git(self.repo, "add", "editors/neovim/lua/ordinality/init.lua")

        bin_dir = self.make_cargo_stubs()
        _write_nvim_stub(bin_dir / "nvim")
        cargo_log = self.tmp_root / "neovim_pre_commit_cargo.log"
        nvim_log = self.tmp_root / "neovim_pre_commit_nvim.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NVIM_LOG=nvim_log),
            self.repo,
        )
        env.pop("NVIM_BIN", None)

        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("Neovim plugin Lua syntax check (editors/neovim)", passed.stdout)
        self.assertFalse(cargo_log.exists())
        nvim_lines = nvim_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(nvim_lines), 1, nvim_lines)
        self.assertIn("|editors/neovim/lua/ordinality/init.lua|--headless -u NONE -c ", nvim_lines[0])
        self.assertIn("loadfile(vim.env.ORD_NEOVIM_SYNTAX_FILE)", nvim_lines[0])

        # Custom NVIM_BIN override takes precedence over PATH.
        custom_nvim = self.tmp_root / "custom_nvim_bin"
        _write_nvim_stub(custom_nvim)
        nvim_log.unlink()
        res_custom = self.run_hook(".githooks/pre-commit", dict(env, NVIM_BIN=shell_path(custom_nvim)))
        self.assertEqual(res_custom.returncode, 0, res_custom.stdout + res_custom.stderr)
        custom_lines = nvim_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(custom_lines), 1, custom_lines)
        self.assertTrue(custom_lines[0].replace("\\", "/").startswith(shell_path(custom_nvim) + "|"), custom_lines)

        # Staging a Lua syntax error fails closed with a clear diagnostic.
        write_text(
            self.repo / "editors" / "neovim" / "lua" / "ordinality" / "init.lua",
            "local broken = SYNTAX_ERROR\n",
        )
        git(self.repo, "add", "editors/neovim/lua/ordinality/init.lua")
        failed = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("unexpected symbol near SYNTAX_ERROR", failed.stderr)
        self.assertIn("FAILED [pre-commit]: Neovim plugin Lua syntax check (editors/neovim)", failed.stderr)

        # Missing nvim fails closed with install guidance.
        write_text(
            self.repo / "editors" / "neovim" / "lua" / "ordinality" / "init.lua",
            "local M = { ok = 2 }\nreturn M\n",
        )
        git(self.repo, "add", "editors/neovim/lua/ordinality/init.lua")
        no_nvim_bin = make_standalone_minimal_path(self.tmp_root, "pre_commit_no_nvim", include_npm=False)
        env_no_nvim = dict(os.environ, PATH=str(no_nvim_bin))
        env_no_nvim.pop("NVIM_BIN", None)
        if os.name == "nt":
            env_no_nvim["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_missing = self.run_hook(".githooks/pre-commit", env_no_nvim)
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertIn("nvim (or NVIM_BIN) is required for Neovim plugin Lua syntax checks", res_missing.stderr)
        self.assertIn("bash editors/neovim/tests/run.sh < /dev/null", res_missing.stderr)

    def test_pre_commit_skips_neovim_for_markdown_and_cli_only_commits(self):
        self.init_hook_repo()
        _setup_neovim_plugin_package(self.repo, include_workspace=True)
        bin_dir = self.make_cargo_stubs()
        _write_nvim_stub(bin_dir / "nvim")
        cargo_log = self.tmp_root / "neovim_skip_pre_commit_cargo.log"
        nvim_log = self.tmp_root / "neovim_skip_pre_commit_nvim.log"
        env = with_hook_git_env(
            self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NVIM_LOG=nvim_log),
            self.repo,
        )
        env.pop("NVIM_BIN", None)

        write_text(self.repo / "editors" / "neovim" / "README.md", "# Neovim plugin\n")
        git(self.repo, "add", "editors/neovim/README.md")
        res_md = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_md.returncode, 0, res_md.stdout + res_md.stderr)
        self.assertIn("skipping remaining checks", res_md.stdout)
        self.assertFalse(nvim_log.exists())
        self.assertFalse(cargo_log.exists())

        git(self.repo, "reset", "--hard", "HEAD")
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        res_cli = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        self.assertFalse(nvim_log.exists())

    def test_pre_push_neovim_strict_for_plugin_and_workflow_and_skips_markdown(self):
        self.init_hook_repo()
        base_sha = _setup_neovim_plugin_package(self.repo, include_workspace=True, include_check_sh=True)
        shas = fast_import_branches(
            self.repo,
            [
                (
                    "neovim-lua",
                    base_sha,
                    {"editors/neovim/lua/ordinality/init.lua": "local M = { v = 2 }\nreturn M\n"},
                    "edit neovim lua",
                ),
                (
                    "neovim-workflow",
                    base_sha,
                    {".github/workflows/linux-neovim-plugin.yml": "name: linux-neovim-plugin\n"},
                    "edit neovim workflow",
                ),
                (
                    "neovim-md",
                    base_sha,
                    {"editors/neovim/README.md": "# Neovim docs\n"},
                    "edit neovim readme",
                ),
            ],
        )

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        _write_nvim_stub(bin_dir / "nvim")
        cargo_log = self.tmp_root / "neovim_strict_cargo.log"
        nvim_log = self.tmp_root / "neovim_strict_nvim.log"
        neovim_log = self.tmp_root / "neovim_strict_runner.log"
        check_log = self.tmp_root / "neovim_strict_check.log"
        env = with_hook_git_env(
            self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_NVIM_LOG=nvim_log,
                HOOK_TEST_NEOVIM_LOG=neovim_log,
                HOOK_TEST_CHECK_LOG=check_log,
            ),
            self.repo,
        )
        env.pop("NVIM_BIN", None)

        # 1. editors/neovim/* push builds ord once and runs editors/neovim/tests/run.sh without GIT_* leaks.
        lua_stdin = f"refs/heads/main {shas['neovim-lua']} refs/heads/main {base_sha}\n"
        res_lua = self.run_hook(".githooks/pre-push", env, lua_stdin, "origin")
        self.assertEqual(res_lua.returncode, 0, res_lua.stdout + res_lua.stderr)
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            ["build --locked -p pqvcs-cli --bin ord"],
        )
        self.assertEqual(neovim_log.read_text(encoding="utf-8").splitlines(), ["run_sh|nvim"])
        self.assertEqual(len(nvim_log.read_text(encoding="utf-8").splitlines()), 1)
        self.assertFalse(check_log.exists())

        # 2. Missing nvim fails closed for both editors/neovim/* and linux-neovim-plugin.yml without building ord.
        no_nvim_bin = make_standalone_minimal_path(
            self.tmp_root,
            "pre_push_neovim_strict_no_nvim",
            include_npm=False,
            include_cargo=True,
        )
        cargo_log.unlink()
        env_no_nvim = dict(
            os.environ,
            PATH=str(no_nvim_bin),
            HOOK_TEST_CARGO_LOG=shell_path(cargo_log),
            HOOK_TEST_NEOVIM_LOG=shell_path(neovim_log),
        )
        env_no_nvim.pop("NVIM_BIN", None)
        env_no_nvim.pop("OS", None)
        if os.name == "nt":
            env_no_nvim["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)

        for label, sha in (("editors/neovim", shas["neovim-lua"]), ("linux-neovim-plugin.yml", shas["neovim-workflow"])):
            with self.subTest(case=label):
                res_missing = self.run_hook(
                    ".githooks/pre-push",
                    env_no_nvim,
                    f"refs/heads/main {sha} refs/heads/main {base_sha}\n",
                    "origin",
                )
                self.assertNotEqual(res_missing.returncode, 0)
                self.assertIn("nvim (or NVIM_BIN) is required for Neovim plugin tests", res_missing.stderr)
                self.assertFalse(cargo_log.exists())

        # 3. editors/neovim/README.md push skips ord build and Neovim tests.
        neovim_log.unlink()
        nvim_log.unlink()
        md_stdin = f"refs/heads/main {shas['neovim-md']} refs/heads/main {base_sha}\n"
        res_md = self.run_hook(".githooks/pre-push", env, md_stdin, "origin")
        self.assertEqual(res_md.returncode, 0, res_md.stdout + res_md.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(neovim_log.exists())

    def test_pre_push_cli_only_non_strict_and_full_prepush_strict(self):
        self.init_hook_repo()
        base_sha = _setup_neovim_plugin_package(
            self.repo,
            include_workspace=True,
            include_visual_tools=True,
            include_ord_mcp=True,
            include_check_sh=True,
        )
        shas = fast_import_branches(
            self.repo,
            [
                (
                    "cli-only",
                    base_sha,
                    {"crates/pqvcs-cli/src/main.rs": "fn main() { let _ = 42; }\n"},
                    "edit cli only",
                ),
            ],
        )
        cli_stdin = f"refs/heads/main {shas['cli-only']} refs/heads/main {base_sha}\n"

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        _write_nvim_stub(bin_dir / "nvim")
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "neovim_cli_cargo.log"
        npm_log = self.tmp_root / "neovim_cli_npm.log"
        nvim_log = self.tmp_root / "neovim_cli_nvim.log"
        neovim_log = self.tmp_root / "neovim_cli_runner.log"
        check_log = self.tmp_root / "neovim_cli_check.log"
        env = with_hook_git_env(
            self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_NPM_LOG=npm_log,
                HOOK_TEST_NVIM_LOG=nvim_log,
                HOOK_TEST_NEOVIM_LOG=neovim_log,
                HOOK_TEST_CHECK_LOG=check_log,
            ),
            self.repo,
        )
        env.pop("NVIM_BIN", None)

        # 1. pqvcs-cli push with ORD_FULL_PREPUSH=0 runs Neovim tests after worker check with a single ord build.
        res_cli = self.run_hook(".githooks/pre-push", dict(env, ORD_FULL_PREPUSH="0"), cli_stdin, "origin")
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        cargo_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(cargo_lines.count("build --locked -p pqvcs-cli --bin ord"), 1, cargo_lines)
        self.assertEqual(neovim_log.read_text(encoding="utf-8").splitlines(), ["run_sh|nvim"])
        self.assertIn("--package pqvcs-cli", check_log.read_text(encoding="utf-8"))

        # 2. pqvcs-cli push with ORD_FULL_PREPUSH=0 skips Neovim with a notice when nvim is absent.
        no_nvim_bin = make_standalone_minimal_path(
            self.tmp_root,
            "pre_push_cli_no_nvim",
            include_npm=False,
            include_cargo=True,
        )
        write_executable(no_nvim_bin / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(no_nvim_bin / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        check_log.unlink()
        neovim_log.unlink()
        env_no_nvim = dict(
            os.environ,
            PATH=str(no_nvim_bin),
            ORD_FULL_PREPUSH="0",
            HOOK_TEST_CARGO_LOG=shell_path(cargo_log),
            HOOK_TEST_CHECK_LOG=shell_path(check_log),
            HOOK_TEST_NEOVIM_LOG=shell_path(neovim_log),
        )
        env_no_nvim.pop("NVIM_BIN", None)
        env_no_nvim.pop("OS", None)
        if os.name == "nt":
            env_no_nvim["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_skip = self.run_hook(".githooks/pre-push", env_no_nvim, cli_stdin, "origin")
        self.assertEqual(res_skip.returncode, 0, res_skip.stdout + res_skip.stderr)
        self.assertIn("skipping Neovim plugin tests locally", res_skip.stdout)
        self.assertIn("enforced in CI", res_skip.stdout)
        self.assertFalse(neovim_log.exists())

        # 3. ORD_FULL_PREPUSH=1 runs Neovim alongside ord-tui, ord-mcp, and editors/vscode in strict mode.
        cargo_log.unlink()
        npm_log.unlink()
        nvim_log.unlink()
        check_log.unlink()
        res_full = self.run_hook(".githooks/pre-push", dict(env, ORD_FULL_PREPUSH="1"), cli_stdin, "origin")
        self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
        full_cargo_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(full_cargo_lines.count("build --locked -p pqvcs-cli --bin ord"), 1, full_cargo_lines)
        self.assertTrue(any("sidecars/ord-tui/Cargo.toml" in line for line in full_cargo_lines))
        self.assertTrue(any("sidecars/ord-mcp/Cargo.toml" in line for line in full_cargo_lines))
        self.assertTrue(npm_log.exists())
        self.assertEqual(neovim_log.read_text(encoding="utf-8").splitlines(), ["run_sh|nvim"])

        # 4. ORD_FULL_PREPUSH=1 fails closed when nvim is missing.
        res_full_missing = self.run_hook(".githooks/pre-push", dict(env_no_nvim, ORD_FULL_PREPUSH="1"), cli_stdin, "origin")
        self.assertNotEqual(res_full_missing.returncode, 0)
        self.assertIn("nvim (or NVIM_BIN) is required for Neovim plugin tests", res_full_missing.stderr)


if __name__ == "__main__":
    unittest.main()
