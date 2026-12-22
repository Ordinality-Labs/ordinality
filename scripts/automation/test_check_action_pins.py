import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "check-action-pins.py"
PINNED_SHA = "a" * 40


def load_module():
    spec = importlib.util.spec_from_file_location("check_action_pins", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAP = load_module()


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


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


if __name__ == "__main__":
    unittest.main()
