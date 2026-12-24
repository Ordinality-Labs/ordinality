"""Shared constants and filesystem/git helpers for scripts/automation/test_githooks.py."""

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ZERO_OID = "0" * 40
PINNED_SHA = "a" * 40
NOREPLY_EMAIL = "12345+hook-test@users.noreply.github.com"
BAD_EMAIL = "hook-test@example.invalid"
BAD_LINUX_HOME = "/" + "home" + "/" + "jdoe/work"
LEGACY_WORD = "s" + "or"
LEGACY_DOT = "." + LEGACY_WORD
LEGACY_BRAND = "successor-" + "ordinal"


def write_executable(path, content):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
    path.chmod(0o755)
    if os.name == "nt" and content.startswith("#!") and path.suffix == "":
        sh_exe = shutil.which("sh")
        if sh_exe:
            cmd_path = path.with_suffix(".cmd")
            with open(cmd_path, "w", encoding="utf-8", newline="\r\n") as handle:
                handle.write(f'@echo off\n"{sh_exe}" "%~dp0{path.name}" %*\n')


def link_tool(found, target):
    if target.exists():
        return
    if os.name == "nt":
        write_executable(target, f'#!/bin/sh\nexec "{shell_path(found)}" "$@"\n')
    else:
        os.symlink(found, target)


def write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def shell_path(path):
    return str(path).replace("\\", "/")


def git(repo, *args):
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def copy_hook_support_into(
    repo,
    *,
    real_privacy_guard=False,
    real_naming_guard=False,
    real_action_pins=False,
    real_automation_runner=False,
    real_m8_lab=False,
):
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
