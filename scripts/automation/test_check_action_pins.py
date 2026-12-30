import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_action_pins as CAP

try:
    from scripts.automation.harness_helpers import write_text
except ModuleNotFoundError:
    from harness_helpers import write_text

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-action-pins.py"
PINNED_SHA = "a" * 40


def load_module():
    return CAP


class CheckActionPinsTest(unittest.TestCase):
    def test_default_dirs_include_github_actions(self) -> None:
        self.assertEqual(
            CAP.DEFAULT_DIRS,
            (
                CAP.ROOT / ".github" / "workflows",
                CAP.ROOT / ".github" / "actions",
                CAP.ROOT / "actions",
            ),
        )

    def test_iter_yaml_files_skips_missing_directories(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            existing = tmp_root / ".github" / "workflows" / "ci.yml"
            write_text(
                existing,
                f"jobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
            )
            missing_github_actions = tmp_root / ".github" / "actions"
            missing_actions = tmp_root / "actions"

            files = CAP.iter_yaml_files(
                [tmp_root / ".github" / "workflows", missing_github_actions, missing_actions]
            )
            self.assertEqual(files, [existing])

    def test_main_enforces_sha_pins_in_github_actions_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            default_dirs = (
                tmp_root / ".github" / "workflows",
                tmp_root / ".github" / "actions",
                tmp_root / "actions",
            )
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                '    directories: ["/", "/.github/actions/demo"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            action_file = tmp_root / ".github" / "actions" / "demo" / "action.yml"
            write_text(
                action_file,
                "name: Demo\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )

            with (
                mock.patch.object(CAP, "ROOT", tmp_root),
                mock.patch.object(CAP, "DEFAULT_DIRS", default_dirs),
            ):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = CAP.main([])
                self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
                self.assertIn("1 external uses directives checked across 1 YAML files", stdout.getvalue())

                write_text(
                    action_file,
                    "name: Demo\n"
                    "runs:\n"
                    "  using: composite\n"
                    "  steps:\n"
                    "    - uses: actions/checkout@v4\n",
                )
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = CAP.main([])
                self.assertEqual(rc, 1)
                self.assertIn("unpinned external action 'actions/checkout@v4'", stderr.getvalue())
                self.assertIn(".github/actions/demo/action.yml", stderr.getvalue().replace("\\", "/"))

    def test_main_succeeds_when_github_actions_dir_is_absent(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            default_dirs = (
                tmp_root / ".github" / "workflows",
                tmp_root / ".github" / "actions",
                tmp_root / "actions",
            )
            write_text(
                tmp_root / ".github" / "workflows" / "ci.yml",
                f"jobs:\n  t:\n    steps:\n      - uses: actions/checkout@{PINNED_SHA}\n",
            )

            with (
                mock.patch.object(CAP, "ROOT", tmp_root),
                mock.patch.object(CAP, "DEFAULT_DIRS", default_dirs),
            ):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = CAP.main([])
                self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
                self.assertIn("1 external uses directives checked across 1 YAML files", stdout.getvalue())

    def _run_main_in_tmp(self, tmp_root: Path, argv: list[str] | None = None) -> tuple[int, str, str]:
        default_dirs = (
            tmp_root / ".github" / "workflows",
            tmp_root / ".github" / "actions",
            tmp_root / "actions",
        )
        with (
            mock.patch.object(CAP, "ROOT", tmp_root),
            mock.patch.object(CAP, "DEFAULT_DIRS", default_dirs),
        ):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = CAP.main(argv or [])
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_dependabot_coverage_passes_for_covered_directories(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                "    directories:\n"
                '      - "/"\n'
                '      - "/actions/sign"\n'
                "    schedule:\n"
                '      interval: "weekly"\n'
                '  - package-ecosystem: "github-actions"\n'
                '    directory: "/.github/actions/helper"\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "sign" / "action.yml",
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )
            write_text(
                tmp_root / ".github" / "actions" / "helper" / "action.yml",
                "name: Helper\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 0, stdout + stderr)
            self.assertIn("2 external uses directives checked across 2 YAML files", stdout)

    def test_dependabot_coverage_fails_for_missing_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "cargo"\n'
                '    directories: ["/actions/sign"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n'
                '  - package-ecosystem: "github-actions"\n'
                '    directories: ["/", "/actions/setup-rust-toolchain"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "sign" / "action.yml",
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )

            rc, _stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 1)
            self.assertIn("actions/sign", stderr)
            self.assertIn(".github/dependabot.yml", stderr)

    def test_dependabot_coverage_fails_when_dependabot_yml_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / "actions" / "sign" / "action.yml",
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )

            rc, _stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 1)
            self.assertIn("actions/sign", stderr)
            self.assertIn(".github/dependabot.yml", stderr)

    def test_dependabot_coverage_supports_glob_matches(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                "    directories: [\n"
                '      "/",\n'
                '      "/actions/*",\n'
                '      "/.github/actions/**", # recursive glob\n'
                "    ]\n"
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "verify-proof" / "action.yml",
                "name: Verify\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/save@{PINNED_SHA}\n",
            )
            write_text(
                tmp_root / ".github" / "actions" / "nested" / "deep" / "action.yml",
                "name: Deep\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 0, stdout + stderr)

            # Single-segment `*` under `/actions/*` must not match nested `actions/nested/deep`.
            write_text(
                tmp_root / "actions" / "nested" / "deep" / "action.yml",
                "name: Nested\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/checkout@{PINNED_SHA}\n",
            )
            rc, _stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 1)
            self.assertIn("actions/nested/deep", stderr)
            self.assertIn(".github/dependabot.yml", stderr)

    def test_dependabot_coverage_skips_composite_actions_without_external_uses(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            write_text(
                tmp_root / ".github" / "dependabot.yml",
                "version: 2\n"
                "updates:\n"
                '  - package-ecosystem: "github-actions"\n'
                '    directories: ["/"]\n'
                "    schedule:\n"
                '      interval: "weekly"\n',
            )
            write_text(
                tmp_root / "actions" / "shell-only" / "action.yml",
                "name: ShellOnly\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                "    - run: echo hello\n"
                "      shell: bash\n"
                "    - uses: ./actions/local-helper\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root)
            self.assertEqual(rc, 0, stdout + stderr)
            self.assertIn("0 external uses directives checked across 1 YAML files", stdout)

    def test_positional_path_mode_preserves_targeted_check_without_dependabot(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            tmp_root = Path(temp)
            action_file = tmp_root / "actions" / "sign" / "action.yml"
            write_text(
                action_file,
                "name: Sign\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                f"    - uses: actions/cache/restore@{PINNED_SHA}\n",
            )

            rc, stdout, stderr = self._run_main_in_tmp(tmp_root, [str(action_file)])
            self.assertEqual(rc, 0, stdout + stderr)
            self.assertIn("1 external uses directives checked across 1 YAML files", stdout)

    def _git(self, repo: Path, *args: str) -> str:
        env = os.environ.copy()
        env.update(
            {
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            }
        )
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    def _init_git_repo_with_actions(self, repo: Path) -> tuple[str, str]:
        self._git(repo, "init")
        write_text(
            repo / "actions" / "verify-proof" / "action.yml",
            "name: Verify\n"
            "inputs:\n"
            "  files:\n"
            "    required: true\n"
            "runs:\n"
            "  using: composite\n"
            "  steps:\n"
            "    - run: echo ok\n"
            "      shell: bash\n",
        )
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "initial preview without trust-anchors or verify-provenance")
        old_sha = self._git(repo, "rev-parse", "HEAD")

        write_text(
            repo / "actions" / "verify-proof" / "action.yml",
            "name: Verify\n"
            "inputs:\n"
            "  files:\n"
            "    required: true\n"
            "  trust-anchors:\n"
            "    required: false\n"
            "  build-from-source:\n"
            "    default: 'false'\n"
            "runs:\n"
            "  using: composite\n"
            "  steps:\n"
            "    - run: echo ok\n"
            "      shell: bash\n",
        )
        write_text(
            repo / "actions" / "verify-provenance" / "action.yml",
            "name: Verify Provenance\n"
            "inputs:\n"
            "  require-trusted:\n"
            "    default: 'true'\n"
            "  build-from-source:\n"
            "    default: 'false'\n"
            "runs:\n"
            "  using: composite\n"
            "  steps:\n"
            "    - run: echo ok\n"
            "      shell: bash\n",
        )
        self._git(repo, "add", ".")
        self._git(repo, "commit", "-m", "add verify-provenance and newer inputs")
        new_sha = self._git(repo, "rev-parse", "HEAD")
        return old_sha, new_sha

    def test_documented_action_pins_pass_when_commit_has_action_and_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            _old_sha, new_sha = self._init_git_repo_with_actions(repo)
            write_text(
                repo / "examples" / "ci" / "verify-proofs.yml",
                "name: verify-proofs\n"
                "jobs:\n"
                "  verify:\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{PINNED_SHA}\n"
                "      - name: Verify\n"
                f"        uses: Ordinality-Labs/ordinality/actions/verify-proof@{new_sha} # main\n"
                "        with:\n"
                "          files: |\n"
                "            proofs/**/*.ocp\n"
                "          trust-anchors: |\n"
                "            .ord/signers\n"
                '          build-from-source: "false"\n',
            )
            write_text(
                repo / "actions" / "verify-provenance" / "README.md",
                f"Use `uses: Ordinality-Labs/ordinality/actions/verify-provenance@{new_sha}`.\n"
                "Illustrative `uses: Ordinality-Labs/ordinality/actions/verify-provenance@\u2026`.\n\n"
                "```yaml\n"
                "jobs:\n"
                "  verify:\n"
                "    steps:\n"
                f"      - uses: Ordinality-Labs/ordinality/actions/verify-provenance@{new_sha}\n"
                "        with:\n"
                '          require-trusted: "true"\n'
                '          build-from-source: "false"\n'
                "```\n",
            )

            pin_count, errors = CAP.validate_documented_action_pins(repo)
            self.assertEqual(errors, [])
            self.assertEqual(pin_count, 3)

    def test_documented_action_pins_reject_missing_action_and_missing_input(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            old_sha, _new_sha = self._init_git_repo_with_actions(repo)
            write_text(
                repo / "examples" / "ci" / "verify-provenance.yml",
                "jobs:\n"
                "  verify:\n"
                "    steps:\n"
                f"      - uses: Ordinality-Labs/ordinality/actions/verify-provenance@{old_sha}\n"
                "        with:\n"
                '          build-from-source: "false"\n',
            )
            write_text(
                repo / "examples" / "ci" / "verify-proofs.yml",
                "jobs:\n"
                "  verify:\n"
                "    steps:\n"
                f"      - uses: Ordinality-Labs/ordinality/actions/verify-proof@{old_sha}\n"
                "        with:\n"
                "          files: proofs/**/*.ocp\n"
                "          trust-anchors: .ord/signers\n"
                '          build-from-source: "false"\n',
            )

            pin_count, errors = CAP.validate_documented_action_pins(repo)
            self.assertEqual(pin_count, 2)
            joined = "\n".join(errors)
            self.assertIn(f"pinned commit '{old_sha}' does not contain 'actions/verify-provenance/action.yml'", joined)
            self.assertIn("input 'trust-anchors' is not declared in 'actions/verify-proof/action.yml'", joined)
            self.assertIn("input 'build-from-source' is not declared in 'actions/verify-proof/action.yml'", joined)

    def test_documented_action_pins_fail_clearly_on_shallow_missing_commit(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            origin = root / "origin"
            origin.mkdir()
            old_sha, _new_sha = self._init_git_repo_with_actions(origin)
            shallow = root / "shallow"
            subprocess.run(
                ["git", "clone", "--depth", "1", f"file://{origin}", str(shallow)],
                capture_output=True,
                text=True,
                check=True,
            )
            write_text(
                shallow / "examples" / "ci" / "verify-proofs.yml",
                "jobs:\n"
                "  verify:\n"
                "    steps:\n"
                f"      - uses: Ordinality-Labs/ordinality/actions/verify-proof@{old_sha}\n"
                "        with:\n"
                "          files: proofs/**/*.ocp\n",
            )

            pin_count, errors = CAP.validate_documented_action_pins(shallow)
            self.assertEqual(pin_count, 1)
            self.assertEqual(len(errors), 1)
            self.assertIn("shallow git checkout", errors[0])
            self.assertIn("fetch-depth: 0", errors[0])


if __name__ == "__main__":
    unittest.main()
