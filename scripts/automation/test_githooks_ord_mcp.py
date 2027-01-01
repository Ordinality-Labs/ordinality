"""Pre-commit and pre-push hook regression tests for ord-mcp parity and CLI-doc routing."""

from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        GitHooksTestBase,
        git,
        make_standalone_minimal_path,
        shell_path,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )
    from scripts.automation.githooks_visual_tools_test import (
        ORD_TUI_CLI_CONTRACT_TESTS,
        setup_visual_tools_packages,
        write_visual_tools_npm_stub,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        GitHooksTestBase,
        git,
        make_standalone_minimal_path,
        shell_path,
        with_hook_git_env,
        write_executable,
        write_sidecar_cargo_stub,
        write_text,
    )
    from githooks_visual_tools_test import (
        ORD_TUI_CLI_CONTRACT_TESTS,
        setup_visual_tools_packages,
        write_visual_tools_npm_stub,
    )


def _setup_ord_mcp_package(
    repo: Path,
    *,
    include_visual_tools: bool = False,
    include_workspace: bool = False,
    include_check_sh: bool = False,
    include_cli_docs_stub: bool = False,
) -> None:
    if include_visual_tools:
        setup_visual_tools_packages(
            repo,
            include_workspace=include_workspace,
            include_check_sh=include_check_sh,
        )
    else:
        add_base: list[str] = []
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
            add_base.extend(["Cargo.toml", "crates/pqvcs-cli"])
        if include_check_sh:
            write_executable(
                repo / "scripts" / "check.sh",
                '#!/usr/bin/env bash\nprintf \'sh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\n',
            )
            add_base.append("scripts/check.sh")
        if add_base:
            git(repo, "add", *add_base)
            git(repo, "commit", "-m", "add workspace fixtures")

    write_text(
        repo / "sidecars" / "ord-mcp" / "Cargo.toml",
        '[package]\nname = "ord-mcp"\nversion = "0.1.0"\nedition = "2024"\n\n[workspace]\n',
    )
    write_text(repo / "sidecars" / "ord-mcp" / "src" / "main.rs", "fn main() {}\n")
    add_paths = ["sidecars/ord-mcp"]
    if include_cli_docs_stub:
        write_text(
            repo / "scripts" / "check-cli-docs-coverage.py",
            "import os, sys\n"
            "log_path = os.environ.get('HOOK_TEST_DOCS_LOG')\n"
            "if log_path:\n"
            "    args = ' '.join(sys.argv[1:])\n"
            "    with open(log_path, 'a', encoding='utf-8') as f:\n"
            "        f.write(('cli_docs:' + args if args else 'cli_docs') + '\\n')\n"
            "if os.environ.get('HOOK_FAIL_STEP') == 'cli_docs':\n"
            "    sys.stderr.write('simulated cli_docs failure\\n')\n"
            "    sys.exit(1)\n",
        )
        write_text(
            repo / "scripts" / "doc_honesty_scanner.py",
            "import os, sys\n"
            "paths = [line.strip() for line in sys.stdin if line.strip()]\n"
            "log_path = os.environ.get('HOOK_TEST_DOCS_LOG')\n"
            "if log_path:\n"
            "    with open(log_path, 'a', encoding='utf-8') as f:\n"
            "        f.write('doc_honesty_changed:' + ','.join(paths) + '\\n')\n",
        )
        write_text(
            repo / "scripts" / "test_doc_honesty.py",
            "import unittest\nclass Ok(unittest.TestCase):\n    def test_ok(self): pass\n",
        )
        add_paths.extend([
            "scripts/check-cli-docs-coverage.py",
            "scripts/doc_honesty_scanner.py",
            "scripts/test_doc_honesty.py",
        ])
    git(repo, "add", *add_paths)
    git(repo, "commit", "-m", "add ord-mcp package")


class GitHooksOrdMcpTest(GitHooksTestBase):
    def test_pre_commit_ord_mcp_only_runs_fmt_and_clippy_without_workspace_checks(self) -> None:
        self.init_hook_repo()
        _setup_ord_mcp_package(self.repo)
        write_text(self.repo / "sidecars" / "ord-mcp" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "sidecars/ord-mcp/src/main.rs")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        cargo_log = self.tmp_root / "ord_mcp_pre_commit_cargo.log"
        env = with_hook_git_env(self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log), self.repo)

        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("ord-mcp cargo fmt --check", passed.stdout)
        self.assertIn("ord-mcp cargo clippy", passed.stdout)
        self.assertNotIn("rustfmt --check (staged .rs)", passed.stdout)
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            [
                "fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings",
            ],
        )

        cargo_log.unlink()
        failed_fmt = self.run_hook(".githooks/pre-commit", dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="fmt"))
        self.assertNotEqual(failed_fmt.returncode, 0)
        self.assertIn("FAILED [pre-commit]: ord-mcp cargo fmt --check", failed_fmt.stderr)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 1)

        cargo_log.unlink()
        failed_clippy = self.run_hook(".githooks/pre-commit", dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="clippy"))
        self.assertNotEqual(failed_clippy.returncode, 0)
        self.assertIn("FAILED [pre-commit]: ord-mcp cargo clippy", failed_clippy.stderr)

    def test_pre_commit_ord_mcp_markdown_cli_only_and_fail_open(self) -> None:
        self.init_hook_repo()
        _setup_ord_mcp_package(self.repo, include_workspace=True)
        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        cargo_log = self.tmp_root / "ord_mcp_pre_commit_matrix_cargo.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log)

        # 1. Markdown-only edit in sidecars/ord-mcp skips Cargo checks.
        write_text(self.repo / "sidecars" / "ord-mcp" / "README.md", "# ord-mcp\n")
        git(self.repo, "add", "sidecars/ord-mcp/README.md")
        res_md = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_md.returncode, 0, res_md.stdout + res_md.stderr)
        self.assertFalse(cargo_log.exists())

        # 2. CLI-only + sidecars/ord-mcp/README.md commit stays fast and skips ord-mcp Cargo checks.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 2; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        res_cli = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("sidecars/ord-mcp/Cargo.toml", cargo_text)
        self.assertIn("clippy --locked -p pqvcs-cli", cargo_text)

        # 3. Fail-open (ci-scope.sh failure) runs ord-mcp fmt and clippy checks.
        cargo_log.unlink()
        orig_scope = (self.repo / "scripts" / "ci-scope.sh").read_text(encoding="utf-8")
        write_executable(self.repo / "scripts" / "ci-scope.sh", "#!/usr/bin/env bash\nexit 1\n")
        res_fail_open = self.run_hook(".githooks/pre-commit", env)
        write_executable(self.repo / "scripts" / "ci-scope.sh", orig_scope)
        self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertIn("fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check", cargo_text)
        self.assertIn(
            "clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings",
            cargo_text,
        )

    def test_pre_push_ord_mcp_source_runs_checks_fallback_and_cli_docs_routing(self) -> None:
        self.init_hook_repo()
        _setup_ord_mcp_package(self.repo, include_check_sh=True, include_cli_docs_stub=True)
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "sidecars" / "ord-mcp" / "src" / "main.rs", "fn main() { let _ = 42; }\n")
        git(self.repo, "add", "sidecars/ord-mcp/src/main.rs")
        git(self.repo, "commit", "-m", "edit ord-mcp source")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "ord_mcp_pre_push_cargo.log"
        check_log = self.tmp_root / "ord_mcp_pre_push_check.log"
        docs_log = self.tmp_root / "ord_mcp_pre_push_docs.log"
        env = with_hook_git_env(
            self.hook_env(
                bin_dir,
                HOOK_TEST_CARGO_LOG=cargo_log,
                HOOK_TEST_CHECK_LOG=check_log,
                HOOK_TEST_DOCS_LOG=docs_log,
            ),
            self.repo,
        )
        push_stdin = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        res_nextest = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res_nextest.returncode, 0, res_nextest.stdout + res_nextest.stderr)
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            [
                "build --locked -p pqvcs-cli --bin ord",
                "fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings",
                "nextest run --locked --manifest-path sidecars/ord-mcp/Cargo.toml",
            ],
        )
        self.assertIn(
            "cli_docs:--changed-files sidecars/ord-mcp/src/main.rs",
            docs_log.read_text(encoding="utf-8").splitlines(),
        )

        # CLI-doc parity failure blocks push on sidecars/ord-mcp/src/* edits.
        res_docs_fail = self.run_hook(
            ".githooks/pre-push",
            dict(env, HOOK_FAIL_STEP="cli_docs"),
            push_stdin,
            "origin",
        )
        self.assertNotEqual(res_docs_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: CLI user-guide documentation coverage", res_docs_fail.stderr)

        # Without cargo-nextest on PATH, falls back to cargo test --locked.
        no_nextest_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_ord_mcp_no_nextest", include_cargo=True)
        cargo_log_fallback = self.tmp_root / "ord_mcp_pre_push_fallback_cargo.log"
        env_fallback = dict(
            os.environ,
            PATH=str(no_nextest_bin),
            HOOK_TEST_CARGO_LOG=shell_path(cargo_log_fallback),
            HOOK_TEST_CHECK_LOG=shell_path(check_log),
            HOOK_TEST_DOCS_LOG=shell_path(docs_log),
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
                "fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings",
                "test --locked --manifest-path sidecars/ord-mcp/Cargo.toml",
            ],
        )

        # Clippy failure propagates non-zero exit status.
        res_fail = self.run_hook(
            ".githooks/pre-push",
            dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="clippy"),
            push_stdin,
            "origin",
        )
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: ord-mcp cargo clippy", res_fail.stderr)

    def test_pre_push_shared_ord_build_cli_scoped_full_prepush_and_markdown(self) -> None:
        self.init_hook_repo()
        _setup_ord_mcp_package(
            self.repo,
            include_visual_tools=True,
            include_workspace=True,
            include_check_sh=True,
        )
        base_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        write_sidecar_cargo_stub(bin_dir)
        write_visual_tools_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')

        cargo_log = self.tmp_root / "ord_mcp_matrix_pre_push_cargo.log"
        npm_log = self.tmp_root / "ord_mcp_matrix_pre_push_npm.log"
        check_log = self.tmp_root / "ord_mcp_matrix_pre_push_check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_NPM_LOG=npm_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )

        # 1. pqvcs-cli edit builds ord once after worker and runs ord-mcp tests (no fmt/clippy) alongside ord-tui & VS Code.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 9; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        git(self.repo, "commit", "-m", "cli edit triggering ord-mcp")
        cli_sha = git(self.repo, "rev-parse", "HEAD")

        res_cli = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {cli_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        cargo_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(cargo_lines[0], "build --locked -p pqvcs-cli --bin ord")
        self.assertEqual(cargo_lines.count("build --locked -p pqvcs-cli --bin ord"), 1)
        self.assertEqual(
            set(cargo_lines[1:]),
            {
                f"nextest run --locked --manifest-path sidecars/ord-tui/Cargo.toml {ORD_TUI_CLI_CONTRACT_TESTS}",
                "nextest run --locked --manifest-path sidecars/ord-mcp/Cargo.toml",
            },
        )
        worker_banner = "pwsh scripts/check.ps1 -Worker" if os.name == "nt" else "scripts/check.sh --worker"
        self.assertLess(res_cli.stdout.index(worker_banner), res_cli.stdout.index("==> [pre-push] build ord CLI binary"))
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 1)

        # 1b. CLI-only push without cargo-nextest falls back to cargo test for ord-mcp.
        no_nextest_bin = make_standalone_minimal_path(self.tmp_root, "pre_push_ord_mcp_cli_no_nextest", include_cargo=True)
        write_visual_tools_npm_stub(no_nextest_bin)
        write_executable(no_nextest_bin / "pwsh", '#!/bin/sh\nprintf \'pwsh:%s\\n\' "$*" >> "$HOOK_TEST_CHECK_LOG"\nexit 0\n')
        cargo_log_fb = self.tmp_root / "ord_mcp_cli_fb_cargo.log"
        npm_log_fb = self.tmp_root / "ord_mcp_cli_fb_npm.log"
        check_log_fb = self.tmp_root / "ord_mcp_cli_fb_check.log"
        env_fb = dict(
            os.environ,
            PATH=str(no_nextest_bin),
            HOOK_TEST_CARGO_LOG=shell_path(cargo_log_fb),
            HOOK_TEST_NPM_LOG=shell_path(npm_log_fb),
            HOOK_TEST_CHECK_LOG=shell_path(check_log_fb),
        )
        env_fb.pop("OS", None)
        if os.name == "nt":
            env_fb["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_cli_fb = self.run_hook(
            ".githooks/pre-push",
            env_fb,
            f"refs/heads/main {cli_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_cli_fb.returncode, 0, res_cli_fb.stdout + res_cli_fb.stderr)
        fb_lines = cargo_log_fb.read_text(encoding="utf-8").splitlines()
        self.assertEqual(fb_lines[0], "build --locked -p pqvcs-cli --bin ord")
        self.assertEqual(
            set(fb_lines[1:]),
            {
                f"test --locked --manifest-path sidecars/ord-tui/Cargo.toml {ORD_TUI_CLI_CONTRACT_TESTS}",
                "test --locked --manifest-path sidecars/ord-mcp/Cargo.toml",
            },
        )

        # 2. sidecars/ord-mcp/README.md only skips ord CLI build and ord-mcp Cargo checks.
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink()
        write_text(self.repo / "sidecars" / "ord-mcp" / "README.md", "# ord-mcp\n")
        git(self.repo, "add", "sidecars/ord-mcp/README.md")
        git(self.repo, "commit", "-m", "ord-mcp readme only")
        md_sha = git(self.repo, "rev-parse", "HEAD")

        res_md = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {md_sha} refs/heads/main {cli_sha}\n",
            "origin",
        )
        self.assertEqual(res_md.returncode, 0, res_md.stdout + res_md.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(npm_log.exists())
        self.assertFalse(check_log.exists())

        # 3. ORD_FULL_PREPUSH=1 on docs-only push builds ord once and runs full ord-mcp checks.
        res_full = self.run_hook(
            ".githooks/pre-push",
            dict(env, ORD_FULL_PREPUSH="1"),
            f"refs/heads/main {md_sha} refs/heads/main {cli_sha}\n",
            "origin",
        )
        self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
        full_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(full_lines[0], "build --locked -p pqvcs-cli --bin ord")
        self.assertEqual(full_lines.count("build --locked -p pqvcs-cli --bin ord"), 1)
        self.assertIn("fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check", full_lines)
        self.assertIn(
            "clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings",
            full_lines,
        )
        self.assertIn("nextest run --locked --manifest-path sidecars/ord-mcp/Cargo.toml", full_lines)
        self.assertFalse(check_log.exists())

        # 4. Fail-open (empty stdin) builds ord once and runs full ord-mcp checks.
        cargo_log.unlink()
        npm_log.unlink()
        res_fail_open = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
        fail_open_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(fail_open_lines[0], "build --locked -p pqvcs-cli --bin ord")
        self.assertEqual(fail_open_lines.count("build --locked -p pqvcs-cli --bin ord"), 1)
        self.assertIn("fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check", fail_open_lines)
        self.assertIn(
            "clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings",
            fail_open_lines,
        )
        self.assertIn("nextest run --locked --manifest-path sidecars/ord-mcp/Cargo.toml", fail_open_lines)
        self.assertTrue(check_log.exists())

        # 5. Mixed pqvcs-cli + sidecars/ord-mcp/src/main.rs push runs full ord-mcp checks after worker.
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink(missing_ok=True)
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 10; }\n")
        write_text(self.repo / "sidecars" / "ord-mcp" / "src" / "main.rs", "fn main() { let _ = 10; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs", "sidecars/ord-mcp/src/main.rs")
        git(self.repo, "commit", "-m", "mixed cli and ord-mcp edit")
        mixed_sha = git(self.repo, "rev-parse", "HEAD")

        res_mixed = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {mixed_sha} refs/heads/main {md_sha}\n",
            "origin",
        )
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        mixed_lines = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(mixed_lines[0], "build --locked -p pqvcs-cli --bin ord")
        self.assertEqual(mixed_lines.count("build --locked -p pqvcs-cli --bin ord"), 1)
        self.assertIn("fmt --manifest-path sidecars/ord-mcp/Cargo.toml -- --check", mixed_lines)
        self.assertIn(
            "clippy --locked --manifest-path sidecars/ord-mcp/Cargo.toml --all-targets -- -D warnings",
            mixed_lines,
        )
        self.assertIn("nextest run --locked --manifest-path sidecars/ord-mcp/Cargo.toml", mixed_lines)
        self.assertLess(
            res_mixed.stdout.index(worker_banner),
            res_mixed.stdout.index("==> [pre-push] build ord CLI binary"),
        )


if __name__ == "__main__":
    unittest.main()
