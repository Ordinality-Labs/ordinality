"""Byte-identical output: each corpus_tool run, repeated in a fresh process, hashes the same.

Runs on every OS in CI (Linux and Windows static lanes), so the claim is proven on both.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE / "corpus_tool.py"


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _run(*args: str) -> bytes:
    done = subprocess.run(
        [sys.executable, str(TOOL), *args],
        check=True,
        capture_output=True,
        cwd=HERE,
    )
    return done.stdout


class ByteIdenticalOutput(unittest.TestCase):
    def test_synthetic_generator_output_hash_matches_across_two_runs(self):
        with tempfile.TemporaryDirectory() as d:
            first = Path(d) / "first.json"
            second = Path(d) / "second.json"
            _run("synthetic", "--out", str(first))
            _run("synthetic", "--out", str(second))
            self.assertEqual(_sha384(first.read_bytes()), _sha384(second.read_bytes()))

    def test_replay_stdout_hash_matches_across_two_runs(self):
        first = _run("replay", "--allow-mismatch")
        second = _run("replay", "--allow-mismatch")
        self.assertTrue(first)
        self.assertEqual(_sha384(first), _sha384(second))


if __name__ == "__main__":
    unittest.main()
