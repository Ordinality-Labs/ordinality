"""Shared filesystem, git, and hook-template helpers for test_githooks.py."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

_AUTOMATION_DIR = str(Path(__file__).resolve().parent)
if _AUTOMATION_DIR not in sys.path:
    sys.path.insert(0, _AUTOMATION_DIR)

from harness_helpers import (  # noqa: E402
    git,
    write_executable as _write_executable,
    write_text,
)

ROOT = Path(__file__).resolve().parents[2]


def write_executable(path: Path, content: str) -> None:
    _write_executable(path, content, win_cmd_shim=True)


def link_tool(found: str, target: Path) -> None:
    if target.exists():
        return
    if os.name == "nt":
        write_executable(target, f'#!/bin/sh\nexec "{shell_path(found)}" "$@"\n')
    else:
        os.symlink(found, target)


def shell_path(path: Path | str) -> str:
    return str(path).replace("\\", "/")


def copy_hook_support_into(
    repo: Path,
    *,
    real_privacy_guard: bool = False,
    real_naming_guard: bool = False,
    real_action_pins: bool = False,
    real_automation_runner: bool = False,
    real_m8_lab: bool = False,
) -> None:
    for relative in (
        ".githooks/pre-commit",
        ".githooks/pre-push",
        "scripts/ci-scope.sh",
        "scripts/cargo-env.sh",
    ):
        source = ROOT / relative
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    if real_privacy_guard or real_naming_guard:
        guard_git_target = repo / "scripts" / "guard_git.py"
        guard_git_target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "scripts" / "guard_git.py", guard_git_target)

    for relative, use_real in (
        ("scripts/privacy-guard.py", real_privacy_guard),
        ("scripts/naming-guard.py", real_naming_guard),
        ("scripts/check-action-pins.py", real_action_pins),
        ("scripts/automation/run_tests.py", real_automation_runner),
    ):
        target = repo / relative
        if use_real:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, target)
        else:
            write_text(target, "# no-op test stub\n")

    write_text(repo / "scripts" / "m8-lab" / ".gitkeep", "")
    if real_m8_lab:
        write_text(
            repo / "scripts" / "m8-lab" / "test_sample.py",
            "import unittest\n\n\nclass SampleM8LabTest(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1 + 1, 2)\n",
        )


def assert_shared_deps_metadata(test_case, log_text: str, expected_prefix: str) -> None:
    lines = [line.strip() for line in log_text.splitlines() if line.strip()]
    metadata_lines = [line for line in lines if line.startswith("metadata ")]
    test_case.assertEqual(len(metadata_lines), 1, f"expected 1 cargo metadata call, got: {lines}")
    test_case.assertIn("--locked --format-version 1 --all-features", metadata_lines[0])

    fw_lines = [line for line in lines if "run -q --locked -p pqvcs-build-firewall" in line]
    test_case.assertEqual(len(fw_lines), 1, f"expected 1 firewall call, got: {lines}")
    fw_tokens = fw_lines[0].split()
    test_case.assertIn("--metadata-path", fw_tokens, fw_lines[0])
    fw_meta = fw_tokens[fw_tokens.index("--metadata-path") + 1]

    deny_lines = [line for line in lines if line.startswith("deny ")]
    test_case.assertEqual(len(deny_lines), 1, f"expected 1 cargo deny call, got: {lines}")
    test_case.assertIn("--locked --all-features check", deny_lines[0])
    deny_tokens = deny_lines[0].split()
    test_case.assertIn("--metadata-path", deny_tokens, deny_lines[0])
    deny_meta = deny_tokens[deny_tokens.index("--metadata-path") + 1]

    test_case.assertEqual(fw_meta, deny_meta, f"firewall and deny must share metadata path: {lines}")
    test_case.assertIn(expected_prefix, Path(fw_meta).name)
    test_case.assertFalse(Path(fw_meta).exists(), f"temporary metadata file was not cleaned up: {fw_meta}")
