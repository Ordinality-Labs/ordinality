"""Shared filesystem, git, and hook-template helpers for test_githooks.py."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

try:
    from scripts.automation.harness_helpers import (
        git,
        write_executable as _write_executable,
        write_text,
    )
except ModuleNotFoundError:
    from harness_helpers import (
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
