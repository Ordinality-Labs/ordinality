"""Scoped Sentry sidecar and Pulumi package hook regression tests."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

try:
    from scripts.automation.githooks_test_support import (
        cargo_stub_script,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from githooks_test_support import (
        cargo_stub_script,
        git,
        link_tool,
        shell_path,
        write_executable,
        write_text,
    )


def _setup_standalone_packages(repo: Path) -> None:
    write_text(
        repo / "sidecars" / "sentry-telemetry" / "Cargo.toml",
        '[package]\nname = "ord-sentry-sidecar"\nversion = "0.1.0"\nedition = "2024"\n\n[workspace]\n',
    )
    write_text(
        repo / "sidecars" / "sentry-telemetry" / "src" / "main.rs",
        "fn main() {}\n",
    )
    for rel_dir in ("infra/pulumi", "infra/pulumi/policy"):
        write_text(
            repo / rel_dir / "package.json",
            '{\n  "name": "test-pulumi",\n  "scripts": {"build": "tsc", "typecheck": "tsc --noEmit"}\n}\n',
        )
        write_text(repo / rel_dir / "index.ts", "export const ok = true;\n")
        write_text(repo / rel_dir / "node_modules" / ".keep", "")


def _write_npm_stub(bin_dir: Path) -> None:
    write_executable(
        bin_dir / "npm",
        "#!/bin/sh\n"
        'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
        "  printf 'git environment leaked into npm\\n' >&2\n"
        "  exit 97\n"
        "fi\n"
        'printf \'%s|%s\\n\' "$PWD" "$*" >> "$HOOK_TEST_NPM_LOG"\n'
        'if [ -n "${HOOK_TEST_FAIL_NPM_SCRIPT:-}" ] && [ "${1:-}" = "run" ] && [ "${2:-}" = "$HOOK_TEST_FAIL_NPM_SCRIPT" ]; then\n'
        "  printf 'simulated npm failure: %s\\n' \"$2\" >&2\n"
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
    )


def _write_sidecar_cargo_stub(bin_dir: Path) -> None:
    write_executable(
        bin_dir / "cargo",
        "#!/bin/sh\n"
        'if [ -n "${GIT_DIR:-}" ] || [ -n "${GIT_WORK_TREE:-}" ] || [ -n "${GIT_INDEX_FILE:-}" ]; then\n'
        "  printf 'git environment leaked into cargo\\n' >&2\n"
        "  exit 98\n"
        "fi\n"
        'printf \'%s\\n\' "$*" >> "$HOOK_TEST_CARGO_LOG"\n'
        'if [ -n "${HOOK_TEST_FAIL_CARGO_SUBCMD:-}" ] && [ "${1:-}" = "$HOOK_TEST_FAIL_CARGO_SUBCMD" ]; then\n'
        "  printf 'simulated cargo failure: %s\\n' \"$1\" >&2\n"
        "  exit 1\n"
        "fi\n"
        'if [ "${1:-}" = "build" ]; then\n'
        '  case " $* " in\n'
        "    *' pqvcs-build-firewall '*)\n"
        '      _tdir="${CARGO_TARGET_DIR:-target}/debug"\n'
        '      mkdir -p "$_tdir"\n'
        '      printf \'#!/bin/sh\\nprintf "firewall %%s\\\\n" "$*" >> "$HOOK_TEST_CARGO_LOG"\\nexit 0\\n\' > "$_tdir/pqvcs-build-firewall"\n'
        '      chmod 755 "$_tdir/pqvcs-build-firewall"\n'
        '      cp "$_tdir/pqvcs-build-firewall" "$_tdir/pqvcs-build-firewall.exe" 2>/dev/null || true\n'
        "      ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n",
    )


def _make_minimal_path(tmp_root: Path, name: str, *, include_npm: bool = False, include_cargo: bool = False) -> Path:
    bin_dir = tmp_root / name
    bin_dir.mkdir(exist_ok=True)
    for tool in ("git", "bash", "sh", "tr", "cat", "uname", "sort", "rm", "mktemp"):
        found = shutil.which(tool)
        if found:
            link_tool(found, bin_dir / tool)
    write_executable(
        bin_dir / "python3",
        f'#!/bin/sh\nexec "{shell_path(sys.executable)}" "$@"\n',
    )
    if include_npm:
        _write_npm_stub(bin_dir)
    if include_cargo:
        _write_sidecar_cargo_stub(bin_dir)
        write_executable(bin_dir / "cargo-deny", "#!/bin/sh\nexit 0\n")
    return bin_dir


class PreCommitStandalonePackagesHooksMixin:
    def test_pre_commit_sentry_sidecar_only_runs_fmt_and_clippy_without_workspace_checks(self):
        self.init_hook_repo()
        _setup_standalone_packages(self.repo)
        git(self.repo, "add", "sidecars/sentry-telemetry", "infra/pulumi/package.json", "infra/pulumi/index.ts", "infra/pulumi/policy/package.json", "infra/pulumi/policy/index.ts")
        git(self.repo, "commit", "-m", "add standalone packages")

        write_text(self.repo / "sidecars" / "sentry-telemetry" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "sidecars/sentry-telemetry/src/main.rs")

        bin_dir = self.make_cargo_stubs()
        _write_sidecar_cargo_stub(bin_dir)
        _write_npm_stub(bin_dir)
        cargo_log = self.tmp_root / "sidecar_pre_commit_cargo.log"
        npm_log = self.tmp_root / "sidecar_pre_commit_npm.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_NPM_LOG=npm_log,
        )
        env["GIT_DIR"] = str(self.repo / ".git")
        env["GIT_WORK_TREE"] = str(self.repo)
        env["GIT_INDEX_FILE"] = str(self.repo / ".git" / "index")

        passed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn("Sentry sidecar cargo fmt --check", passed.stdout)
        self.assertIn("Sentry sidecar cargo clippy", passed.stdout)
        self.assertNotIn("rustfmt --check (staged .rs)", passed.stdout)
        self.assertFalse(npm_log.exists())
        calls = cargo_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            calls,
            [
                "fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check",
                "clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings",
            ],
        )

        # Sidecar fmt failure exits non-zero before clippy.
        cargo_log.unlink()
        env_fmt_fail = dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="fmt")
        failed_fmt = self.run_hook(".githooks/pre-commit", env_fmt_fail)
        self.assertNotEqual(failed_fmt.returncode, 0)
        self.assertIn("FAILED [pre-commit]: Sentry sidecar cargo fmt --check", failed_fmt.stderr)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 1)

        # Sidecar clippy failure exits non-zero.
        cargo_log.unlink()
        env_clippy_fail = dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="clippy")
        failed_clippy = self.run_hook(".githooks/pre-commit", env_clippy_fail)
        self.assertNotEqual(failed_clippy.returncode, 0)
        self.assertIn("FAILED [pre-commit]: Sentry sidecar cargo clippy", failed_clippy.stderr)

    def test_pre_commit_pulumi_only_scopes_packages_and_handles_missing_deps(self):
        self.init_hook_repo(cargo_env_fails=True)
        _setup_standalone_packages(self.repo)
        git(self.repo, "add", "sidecars/sentry-telemetry", "infra/pulumi/package.json", "infra/pulumi/index.ts", "infra/pulumi/policy/package.json", "infra/pulumi/policy/index.ts")
        git(self.repo, "commit", "-m", "add standalone packages")

        bin_dir = self.make_cargo_stubs()
        _write_npm_stub(bin_dir)
        cargo_log = self.tmp_root / "pulumi_pre_commit_cargo.log"
        npm_log = self.tmp_root / "pulumi_pre_commit_npm.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_NPM_LOG=npm_log,
        )
        env["GIT_DIR"] = str(self.repo / ".git")
        env["GIT_WORK_TREE"] = str(self.repo)
        env["GIT_INDEX_FILE"] = str(self.repo / ".git" / "index")

        # 1. Root Pulumi file only -> checks only infra/pulumi and skips Cargo.
        write_text(self.repo / "infra" / "pulumi" / "index.ts", "export const ok = 2;\n")
        git(self.repo, "add", "infra/pulumi/index.ts")
        res_root = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_root.returncode, 0, res_root.stdout + res_root.stderr)
        self.assertIn("Pulumi typecheck (infra/pulumi)", res_root.stdout)
        self.assertIn("Pulumi build (infra/pulumi)", res_root.stdout)
        self.assertNotIn("infra/pulumi/policy", res_root.stdout)
        self.assertFalse(cargo_log.exists())
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 2, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/infra/pulumi|run typecheck"), npm_lines)
        self.assertTrue(npm_lines[1].replace("\\", "/").endswith("/infra/pulumi|run build"), npm_lines)

        # 2. Typecheck and build failures exit non-zero.
        for script_name, expected_step in (
            ("typecheck", "Pulumi typecheck (infra/pulumi)"),
            ("build", "Pulumi build (infra/pulumi)"),
        ):
            with self.subTest(failing_script=script_name):
                res_fail = self.run_hook(
                    ".githooks/pre-commit",
                    dict(env, HOOK_TEST_FAIL_NPM_SCRIPT=script_name),
                )
                self.assertNotEqual(res_fail.returncode, 0)
                self.assertIn(f"FAILED [pre-commit]: {expected_step}", res_fail.stderr)

        # 3. Policy Pulumi file only -> checks only infra/pulumi/policy.
        git(self.repo, "reset", "HEAD", "infra/pulumi/index.ts")
        npm_log.unlink()
        write_text(self.repo / "infra" / "pulumi" / "policy" / "index.ts", "export const ok = 3;\n")
        git(self.repo, "add", "infra/pulumi/policy/index.ts")
        res_policy = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_policy.returncode, 0, res_policy.stdout + res_policy.stderr)
        self.assertIn("Pulumi typecheck (infra/pulumi/policy)", res_policy.stdout)
        self.assertIn("Pulumi build (infra/pulumi/policy)", res_policy.stdout)
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 2, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/infra/pulumi/policy|run typecheck"), npm_lines)
        self.assertTrue(npm_lines[1].replace("\\", "/").endswith("/infra/pulumi/policy|run build"), npm_lines)

        # 4. Missing node_modules fails closed with npm ci instructions without invoking npm.
        shutil.rmtree(self.repo / "infra" / "pulumi" / "policy" / "node_modules")
        npm_log.unlink()
        res_missing_nm = self.run_hook(".githooks/pre-commit", env)
        self.assertNotEqual(res_missing_nm.returncode, 0)
        self.assertIn("infra/pulumi/policy/node_modules is missing", res_missing_nm.stderr)
        self.assertIn("npm ci", res_missing_nm.stderr)
        self.assertFalse(npm_log.exists())

        # 5. Missing npm on PATH fails closed with actionable npm ci message.
        write_text(self.repo / "infra" / "pulumi" / "policy" / "node_modules" / ".keep", "")
        no_npm_bin = _make_minimal_path(self.tmp_root, "pre_commit_no_npm", include_npm=False)
        env_no_npm = os.environ.copy()
        env_no_npm["PATH"] = str(no_npm_bin)
        if os.name == "nt":
            env_no_npm["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_no_npm = self.run_hook(".githooks/pre-commit", env_no_npm)
        self.assertNotEqual(res_no_npm.returncode, 0)
        self.assertIn("npm is required for Pulumi TypeScript checks", res_no_npm.stderr)
        self.assertIn("npm ci", res_no_npm.stderr)

    def test_pre_commit_mixed_core_only_and_fail_open_standalone_packages(self):
        self.init_hook_repo(real_m8_lab=True)
        _setup_standalone_packages(self.repo)
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/pqvcs-cli"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "pqvcs-cli" / "Cargo.toml",
            '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() {}\n")
        git(
            self.repo,
            "add",
            "Cargo.toml",
            "crates/pqvcs-cli",
            "sidecars/sentry-telemetry",
            "infra/pulumi/package.json",
            "infra/pulumi/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/index.ts",
        )
        git(self.repo, "commit", "-m", "add workspace and standalone packages")

        bin_dir = self.make_cargo_stubs()
        _write_sidecar_cargo_stub(bin_dir)
        _write_npm_stub(bin_dir)
        cargo_log = self.tmp_root / "mixed_pre_commit_cargo.log"
        npm_log = self.tmp_root / "mixed_pre_commit_npm.log"
        env = self.hook_env(bin_dir, HOOK_TEST_CARGO_LOG=cargo_log, HOOK_TEST_NPM_LOG=npm_log)

        # 1. Core crate only skips both Sentry sidecar and Pulumi checks.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        res_core = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_core.returncode, 0, res_core.stdout + res_core.stderr)
        self.assertFalse(npm_log.exists())
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertNotIn("sidecars/sentry-telemetry/Cargo.toml", cargo_text)
        self.assertIn("clippy --locked -p pqvcs-cli", cargo_text)

        # 2. Mixed commit runs Pulumi, Sentry sidecar, and core crate checks.
        cargo_log.unlink()
        write_text(self.repo / "sidecars" / "sentry-telemetry" / "src" / "main.rs", "fn main() { let _ = 2; }\n")
        write_text(self.repo / "infra" / "pulumi" / "index.ts", "export const mixed = true;\n")
        git(self.repo, "add", "sidecars/sentry-telemetry/src/main.rs", "infra/pulumi/index.ts")
        res_mixed = self.run_hook(".githooks/pre-commit", env)
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertIn("fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check", cargo_text)
        self.assertIn("clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings", cargo_text)
        self.assertIn("clippy --locked -p pqvcs-cli", cargo_text)
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 2, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/infra/pulumi|run typecheck"))

        # 3. Fail-open (ci-scope failure) runs sidecar and BOTH Pulumi packages.
        cargo_log.unlink()
        npm_log.unlink()
        orig_scope = (self.repo / "scripts" / "ci-scope.sh").read_text(encoding="utf-8")
        write_executable(self.repo / "scripts" / "ci-scope.sh", "#!/usr/bin/env bash\nexit 1\n")
        res_fail_open = self.run_hook(".githooks/pre-commit", env)
        write_executable(self.repo / "scripts" / "ci-scope.sh", orig_scope)
        self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
        cargo_text = cargo_log.read_text(encoding="utf-8")
        self.assertIn("fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check", cargo_text)
        self.assertIn("clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings", cargo_text)
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 4, npm_lines)
        self.assertTrue(any(line.replace("\\", "/").endswith("/infra/pulumi|run typecheck") for line in npm_lines))
        self.assertTrue(any(line.replace("\\", "/").endswith("/infra/pulumi/policy|run build") for line in npm_lines))


class PrePushStandalonePackagesHooksMixin:
    def test_pre_push_sentry_sidecar_only_runs_all_four_checks_with_nextest_and_test_fallback(self):
        self.init_hook_repo()
        _setup_standalone_packages(self.repo)
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf 'sh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        git(
            self.repo,
            "add",
            "scripts/check.sh",
            "sidecars/sentry-telemetry",
            "infra/pulumi/package.json",
            "infra/pulumi/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/index.ts",
        )
        git(self.repo, "commit", "-m", "add standalone packages")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "sidecars" / "sentry-telemetry" / "src" / "main.rs", "fn main() { let _ = 42; }\n")
        git(self.repo, "add", "sidecars/sentry-telemetry/src/main.rs")
        git(self.repo, "commit", "-m", "edit sentry sidecar")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        _write_sidecar_cargo_stub(bin_dir)
        _write_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", "#!/bin/sh\nprintf 'pwsh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n")

        cargo_log = self.tmp_root / "sidecar_pre_push_cargo.log"
        npm_log = self.tmp_root / "sidecar_pre_push_npm.log"
        check_log = self.tmp_root / "sidecar_pre_push_check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_NPM_LOG=npm_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )
        env["GIT_DIR"] = str(self.repo / ".git")
        env["GIT_WORK_TREE"] = str(self.repo)
        env["GIT_INDEX_FILE"] = str(self.repo / ".git" / "index")
        push_stdin = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        # 1. With cargo-nextest on PATH, runs fmt, check, clippy, nextest; skips Pulumi and check.sh.
        res_nextest = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res_nextest.returncode, 0, res_nextest.stdout + res_nextest.stderr)
        self.assertFalse(npm_log.exists())
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log.read_text(encoding="utf-8").splitlines(),
            [
                "fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check",
                "check --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
                "clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings",
                "nextest run --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
            ],
        )

        # 2. Without cargo-nextest on PATH, falls back to cargo test --locked.
        no_nextest_bin = _make_minimal_path(self.tmp_root, "pre_push_no_nextest", include_cargo=True)
        cargo_log_fallback = self.tmp_root / "sidecar_pre_push_fallback_cargo.log"
        env_fallback = os.environ.copy()
        env_fallback.pop("OS", None)
        env_fallback["PATH"] = str(no_nextest_bin)
        if os.name == "nt":
            env_fallback["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        env_fallback["HOOK_TEST_CARGO_LOG"] = shell_path(cargo_log_fallback)
        env_fallback["HOOK_TEST_CHECK_LOG"] = shell_path(check_log)
        res_fallback = self.run_hook(".githooks/pre-push", env_fallback, push_stdin, "origin")
        self.assertEqual(res_fallback.returncode, 0, res_fallback.stdout + res_fallback.stderr)
        self.assertFalse(check_log.exists())
        self.assertEqual(
            cargo_log_fallback.read_text(encoding="utf-8").splitlines(),
            [
                "fmt --manifest-path sidecars/sentry-telemetry/Cargo.toml -- --check",
                "check --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
                "clippy --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml --all-targets -- -D warnings",
                "test --locked --manifest-path sidecars/sentry-telemetry/Cargo.toml",
            ],
        )

        # 3. Failure in sidecar clippy fails pre-push.
        res_fail = self.run_hook(
            ".githooks/pre-push",
            dict(env, HOOK_TEST_FAIL_CARGO_SUBCMD="clippy"),
            push_stdin,
            "origin",
        )
        self.assertNotEqual(res_fail.returncode, 0)
        self.assertIn("FAILED [pre-push]: Sentry sidecar cargo clippy", res_fail.stderr)

    def test_pre_push_pulumi_only_runs_both_packages_and_fails_closed_on_missing_deps(self):
        self.init_hook_repo(cargo_env_fails=True)
        _setup_standalone_packages(self.repo)
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf 'sh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        git(
            self.repo,
            "add",
            "scripts/check.sh",
            "sidecars/sentry-telemetry",
            "infra/pulumi/package.json",
            "infra/pulumi/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/index.ts",
        )
        git(self.repo, "commit", "-m", "add standalone packages")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        write_text(self.repo / "infra" / "pulumi" / "index.ts", "export const ok = 99;\n")
        git(self.repo, "add", "infra/pulumi/index.ts")
        git(self.repo, "commit", "-m", "edit pulumi infra")
        head_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        _write_npm_stub(bin_dir)
        write_executable(bin_dir / "pwsh", "#!/bin/sh\nprintf 'pwsh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n")

        cargo_log = self.tmp_root / "pulumi_pre_push_cargo.log"
        npm_log = self.tmp_root / "pulumi_pre_push_npm.log"
        check_log = self.tmp_root / "pulumi_pre_push_check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_NPM_LOG=npm_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )
        env["GIT_DIR"] = str(self.repo / ".git")
        env["GIT_WORK_TREE"] = str(self.repo)
        env["GIT_INDEX_FILE"] = str(self.repo / ".git" / "index")
        push_stdin = f"refs/heads/main {head_sha} refs/heads/main {base_sha}\n"

        # 1. Runs typecheck and build in BOTH infra/pulumi and infra/pulumi/policy, skips Cargo and check.sh.
        res = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(check_log.exists())
        npm_lines = npm_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(npm_lines), 4, npm_lines)
        self.assertTrue(npm_lines[0].replace("\\", "/").endswith("/infra/pulumi|run typecheck"), npm_lines)
        self.assertTrue(npm_lines[1].replace("\\", "/").endswith("/infra/pulumi|run build"), npm_lines)
        self.assertTrue(npm_lines[2].replace("\\", "/").endswith("/infra/pulumi/policy|run typecheck"), npm_lines)
        self.assertTrue(npm_lines[3].replace("\\", "/").endswith("/infra/pulumi/policy|run build"), npm_lines)

        # 2. Missing policy node_modules fails closed with npm ci instructions.
        shutil.rmtree(self.repo / "infra" / "pulumi" / "policy" / "node_modules")
        res_missing = self.run_hook(".githooks/pre-push", env, push_stdin, "origin")
        self.assertNotEqual(res_missing.returncode, 0)
        self.assertIn("infra/pulumi/policy/node_modules is missing", res_missing.stderr)
        self.assertIn("npm ci", res_missing.stderr)

        # 3. Missing npm on PATH fails closed with actionable npm ci instructions.
        write_text(self.repo / "infra" / "pulumi" / "policy" / "node_modules" / ".keep", "")
        no_npm_bin = _make_minimal_path(self.tmp_root, "pre_push_no_npm", include_npm=False)
        env_no_npm = os.environ.copy()
        env_no_npm["PATH"] = str(no_npm_bin)
        if os.name == "nt":
            env_no_npm["PATH"] += os.pathsep + str(Path(shutil.which("git")).parent)
        res_no_npm = self.run_hook(".githooks/pre-push", env_no_npm, push_stdin, "origin")
        self.assertNotEqual(res_no_npm.returncode, 0)
        self.assertIn("npm is required for Pulumi TypeScript checks", res_no_npm.stderr)
        self.assertIn("npm ci", res_no_npm.stderr)

    def test_pre_push_full_prepush_mixed_fail_open_and_core_only_standalone_packages(self):
        self.init_hook_repo(real_m8_lab=True)
        _setup_standalone_packages(self.repo)
        write_text(
            self.repo / "Cargo.toml",
            '[workspace]\nmembers = ["crates/pqvcs-cli"]\n\n[workspace.package]\nedition = "2021"\n',
        )
        write_text(
            self.repo / "crates" / "pqvcs-cli" / "Cargo.toml",
            '[package]\nname = "pqvcs-cli"\nversion = "0.1.0"\nedition.workspace = true\n',
        )
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() {}\n")
        write_executable(
            self.repo / "scripts" / "check.sh",
            "#!/usr/bin/env bash\nprintf 'sh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\n",
        )
        git(
            self.repo,
            "add",
            "Cargo.toml",
            "crates/pqvcs-cli",
            "scripts/check.sh",
            "sidecars/sentry-telemetry",
            "infra/pulumi/package.json",
            "infra/pulumi/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/index.ts",
        )
        git(self.repo, "commit", "-m", "add workspace and standalone packages")
        base_sha = git(self.repo, "rev-parse", "HEAD")

        bin_dir = self.make_cargo_stubs()
        _write_sidecar_cargo_stub(bin_dir)
        _write_npm_stub(bin_dir)
        write_executable(bin_dir / "cargo-nextest", "#!/bin/sh\nexit 0\n")
        write_executable(bin_dir / "pwsh", "#!/bin/sh\nprintf 'pwsh:%s\\n' \"$*\" >> \"$HOOK_TEST_CHECK_LOG\"\nexit 0\n")

        cargo_log = self.tmp_root / "matrix_pre_push_cargo.log"
        npm_log = self.tmp_root / "matrix_pre_push_npm.log"
        check_log = self.tmp_root / "matrix_pre_push_check.log"
        env = self.hook_env(
            bin_dir,
            HOOK_TEST_CARGO_LOG=cargo_log,
            HOOK_TEST_NPM_LOG=npm_log,
            HOOK_TEST_CHECK_LOG=check_log,
        )

        # 1. Core crate-only push skips Sentry sidecar and Pulumi checks.
        write_text(self.repo / "crates" / "pqvcs-cli" / "src" / "main.rs", "fn main() { let _ = 1; }\n")
        git(self.repo, "add", "crates/pqvcs-cli/src/main.rs")
        git(self.repo, "commit", "-m", "core crate edit")
        core_sha = git(self.repo, "rev-parse", "HEAD")

        res_core = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {core_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_core.returncode, 0, res_core.stdout + res_core.stderr)
        self.assertFalse(cargo_log.exists())
        self.assertFalse(npm_log.exists())
        self.assertIn("--package pqvcs-cli", check_log.read_text(encoding="utf-8"))

        # 2. Core crate-only push WITH ORD_FULL_PREPUSH=1 runs Pulumi, Sentry sidecar, and full check.sh.
        check_log.unlink()
        res_full = self.run_hook(
            ".githooks/pre-push",
            dict(env, ORD_FULL_PREPUSH="1"),
            f"refs/heads/main {core_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_full.returncode, 0, res_full.stdout + res_full.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertIn("ORD_FULL_PREPUSH=1", res_full.stdout)
        self.assertTrue(check_log.exists())

        # 3. Sidecar-only push WITH ORD_FULL_PREPUSH=1 runs both Pulumi and Sentry sidecar checks.
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink()
        write_text(self.repo / "sidecars" / "sentry-telemetry" / "src" / "main.rs", "fn main() { let _ = 7; }\n")
        git(self.repo, "add", "sidecars/sentry-telemetry/src/main.rs")
        git(self.repo, "commit", "-m", "sidecar edit for full prepush")
        sidecar_sha = git(self.repo, "rev-parse", "HEAD")

        res_sidecar_full = self.run_hook(
            ".githooks/pre-push",
            dict(env, ORD_FULL_PREPUSH="1"),
            f"refs/heads/main {sidecar_sha} refs/heads/main {core_sha}\n",
            "origin",
        )
        self.assertEqual(res_sidecar_full.returncode, 0, res_sidecar_full.stdout + res_sidecar_full.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertFalse(check_log.exists())

        # 4. Mixed push (core + sidecar + Pulumi) runs all three.
        cargo_log.unlink()
        npm_log.unlink()
        write_text(self.repo / "infra" / "pulumi" / "index.ts", "export const mixed = 1;\n")
        git(self.repo, "add", "infra/pulumi/index.ts")
        git(self.repo, "commit", "-m", "pulumi edit for mixed push")
        mixed_sha = git(self.repo, "rev-parse", "HEAD")

        res_mixed = self.run_hook(
            ".githooks/pre-push",
            env,
            f"refs/heads/main {mixed_sha} refs/heads/main {base_sha}\n",
            "origin",
        )
        self.assertEqual(res_mixed.returncode, 0, res_mixed.stdout + res_mixed.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertIn("--package pqvcs-cli", check_log.read_text(encoding="utf-8"))

        # 5. Fail-open (empty stdin) runs Pulumi, Sentry sidecar, and check.sh.
        cargo_log.unlink()
        npm_log.unlink()
        check_log.unlink()
        res_fail_open = self.run_hook(".githooks/pre-push", env, "", "origin")
        self.assertEqual(res_fail_open.returncode, 0, res_fail_open.stdout + res_fail_open.stderr)
        self.assertEqual(len(npm_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertEqual(len(cargo_log.read_text(encoding="utf-8").splitlines()), 4)
        self.assertTrue(check_log.exists())
