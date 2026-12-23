"""Unit tests for scripts/check-file-size-ratchet.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "check-file-size-ratchet.py"


def load_ratchet_module():
    spec = importlib.util.spec_from_file_location("check_file_size_ratchet", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FileSizeRatchetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_ratchet_module()

    def _write_lines(self, path: Path, count: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"// line {i}\n" for i in range(count)), encoding="utf-8")

    def _write_baseline(self, root: Path, allowlist: dict[str, int], max_lines: int = 1000) -> Path:
        baseline = root / "scripts" / "file-size-ratchet-baseline.json"
        baseline.parent.mkdir(parents=True, exist_ok=True)
        baseline.write_text(
            json.dumps({"max_lines": max_lines, "allowlist": allowlist}, indent=2) + "\n",
            encoding="utf-8",
        )
        return baseline

    def test_repo_tree_passes_ratchet(self) -> None:
        result = subprocess.run(
            [sys.executable, "-S", str(SCRIPT_PATH)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            f"ratchet failed on repo tree:\nstdout={result.stdout}\nstderr={result.stderr}",
        )
        self.assertIn("File-size ratchet passed", result.stdout)

    def test_rejects_new_synthetic_production_file_over_1000_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {})
            self._write_lines(root / "crates" / "demo" / "src" / "oversized.rs", 1001)

            checked, violations, _ = self.mod.check_ratchet(root, baseline)
            self.assertEqual(checked, 1)
            self.assertEqual(len(violations), 1)
            self.assertIn("crates/demo/src/oversized.rs", violations[0])
            self.assertIn("1001 lines exceeds the 1000-line limit", violations[0])

    def test_rejects_allowlisted_file_growing_above_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "crates/demo/src/legacy.rs"
            baseline = self._write_baseline(root, {rel: 1200})
            self._write_lines(root / rel, 1201)

            checked, violations, allowlisted = self.mod.check_ratchet(root, baseline)
            self.assertEqual(checked, 1)
            self.assertEqual(allowlisted, 1)
            self.assertEqual(len(violations), 1)
            self.assertIn("exceeds recorded baseline of 1200 lines", violations[0])

    def test_allows_allowlisted_file_at_or_below_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = "crates/demo/src/legacy.rs"
            baseline = self._write_baseline(root, {rel: 1200})
            self._write_lines(root / rel, 1190)

            checked, violations, allowlisted = self.mod.check_ratchet(root, baseline)
            self.assertEqual(checked, 1)
            self.assertEqual(allowlisted, 1)
            self.assertEqual(violations, [])

    def test_ignores_dedicated_test_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {})
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "tests.rs", 2500)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "git_tests.rs", 1500)
            self._write_lines(root / "crates" / "demo" / "src" / "foo" / "backend_tests.rs", 1500)
            self._write_lines(root / "crates" / "demo" / "tests" / "integration.rs", 2000)
            self._write_lines(root / "scripts" / "automation" / "test_big.py", 1500)

            checked, violations, _ = self.mod.check_ratchet(root, baseline)
            self.assertEqual(checked, 0)
            self.assertEqual(violations, [])

    def test_scoped_paths_check_only_selected_production_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._write_baseline(root, {})
            self._write_lines(root / "crates" / "good" / "src" / "lib.rs", 50)
            self._write_lines(root / "crates" / "bad" / "src" / "lib.rs", 1005)
            self._write_lines(root / "crates" / "good" / "tests" / "big_test.rs", 1500)
            (root / "README.md").write_text("# readme\n", encoding="utf-8")

            # Scoped to good/src/lib.rs + test file + README passes even though bad/src/lib.rs is oversized.
            checked, violations, _ = self.mod.check_ratchet(
                root,
                baseline,
                paths=[
                    "crates/good/src/lib.rs",
                    "crates/good/tests/big_test.rs",
                    "README.md",
                ],
            )
            self.assertEqual(checked, 1)
            self.assertEqual(violations, [])

            # Scoped to bad directory catches the oversized production file.
            checked_bad, violations_bad, _ = self.mod.check_ratchet(
                root,
                baseline,
                paths=["crates/bad"],
            )
            self.assertEqual(checked_bad, 1)
            self.assertEqual(len(violations_bad), 1)
            self.assertIn("crates/bad/src/lib.rs", violations_bad[0])

    def test_write_baseline_rejects_explicit_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_lines(root / "crates" / "demo" / "src" / "lib.rs", 10)
            result = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(SCRIPT_PATH),
                    "--root",
                    str(root),
                    "--write-baseline",
                    "crates/demo/src/lib.rs",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("--write-baseline cannot be combined with explicit path arguments", result.stderr)

    def test_scoped_missing_path_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_baseline(root, {})
            result = subprocess.run(
                [
                    sys.executable,
                    "-S",
                    str(SCRIPT_PATH),
                    "--root",
                    str(root),
                    "crates/demo/src/missing.rs",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("path not found", result.stderr)


if __name__ == "__main__":
    unittest.main()
