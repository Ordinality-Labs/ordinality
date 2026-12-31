"""Integration tests for Git-backed file-size ratchet policy."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "check-file-size-ratchet.py"
BASELINE = Path("scripts/file-size-ratchet-baseline.json")
PROTOTYPE = Path("docs/prototypes/app.js")


class GitFileSizeRatchetTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "subject"
        self.root.mkdir()
        self.git("init", "-q", "-b", "main")
        self.lines = [f"// line {i}\n" for i in range(820)]
        self.write(self.root, PROTOTYPE, "".join(self.lines))
        self.write(self.root, BASELINE, self.baseline(820))
        self.commit("initial trunk")
        self.base = self.git("rev-parse", "HEAD")

    @staticmethod
    def write(root: Path, path: Path, text: str) -> None:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")

    @staticmethod
    def baseline(cap: int) -> str:
        return json.dumps({"max_lines": 800, "allowlist": {PROTOTYPE.as_posix(): cap}})

    def git(self, *args: str, root: Path | None = None) -> str:
        result = subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com", "-c",
             "commit.gpgsign=false", *args],
            cwd=root or self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.strip()

    def commit(self, message: str) -> None:
        self.git("add", "-A")
        self.git("commit", "-qm", message)

    def check(self, *args: str, status: int = 0, root: Path | None = None) -> str:
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(root or self.root), "--check-slack", *args],
            cwd=self.root.parent,
            capture_output=True,
            text=True,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, status, output)
        return output

    def test_parallel_shrinks_land_in_either_order_without_baseline_edits(self) -> None:
        for branch, start in (("first", 20), ("second", 600)):
            self.git("switch", "-q", "-c", branch, self.base)
            self.write(self.root, PROTOTYPE, "".join(self.lines[:start] + self.lines[start + 3:]))
            self.commit(branch)
            self.check("--base-ref", self.base)

        for target, parents in (("merge-a", ("first", "second")), ("merge-b", ("second", "first"))):
            with self.subTest(order=parents):
                self.git("switch", "-q", "-c", target, self.base)
                for branch in parents:
                    self.git("merge", "--no-ff", "--no-edit", branch)
                    self.check("--base-ref", "HEAD^1")
                self.assertEqual(len((self.root / PROTOTYPE).read_text().splitlines()), 814)
                self.assertEqual(self.git("diff", self.base, "--name-only"), PROTOTYPE.as_posix())

    def test_docs_only_regrowth_fails_below_old_cap_without_an_explicit_edit(self) -> None:
        self.write(self.root, PROTOTYPE, "".join(self.lines[:-5]))
        self.commit("shrink prototype without editing baseline")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.write(self.root, PROTOTYPE, "".join(self.lines[:-1]))
        self.commit("regrow prototype")
        self.assertEqual(self.git("diff", "HEAD^1", "--name-only"), PROTOTYPE.as_posix())
        self.assertIn("baseline of 815 lines (+4 lines)", self.check("--base-ref", "HEAD^1", status=1))
        self.assertIn("baseline of 815 lines", self.check(status=1))
        self.write(self.root, BASELINE, self.baseline(819))
        self.check("--base-ref", "HEAD^1")
        self.write(self.root, BASELINE, self.baseline(821))
        self.assertIn("exceeds current 819 lines by 2 lines", self.check("--base-ref", "HEAD^1", status=1))

    def test_shallow_ci_keeps_hard_caps_and_explicit_reference_fails_closed(self) -> None:
        shallow = self.root.parent / "shallow"
        self.git("clone", "--depth", "1", self.root.as_uri(), str(shallow))
        self.write(shallow, PROTOTYPE, "".join(self.lines[:-5]))
        self.check(root=shallow)
        self.assertIn("Cannot resolve", self.check("--base-ref", "HEAD^1", root=shallow, status=1))
        self.write(shallow, PROTOTYPE, "".join(self.lines) + "// oversized\n")
        self.assertIn("baseline of 820 lines", self.check(root=shallow, status=1))

    def test_deleted_legacy_file_requires_removing_its_allowance(self) -> None:
        self.git("rm", str(PROTOTYPE))
        self.commit("delete prototype without editing baseline")
        self.assertIn(
            f"{PROTOTYPE.as_posix()}: stale allowlist entry (cap 820 lines)",
            self.check("--base-ref", "HEAD^1", status=1),
        )
        self.write(self.root, BASELINE, json.dumps({"max_lines": 800, "allowlist": {}}))
        self.check("--base-ref", "HEAD^1")

    def test_trusted_checker_can_scan_an_export_with_its_own_baseline(self) -> None:
        export = self.root.parent / "export"
        self.write(export, PROTOTYPE, "".join(self.lines) + "// oversized\n")
        self.write(export, BASELINE, self.baseline(821))
        self.assertIn(
            "baseline of 820 lines",
            self.check("--baseline", str(self.root / BASELINE), root=export, status=1),
        )
