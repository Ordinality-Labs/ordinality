#!/usr/bin/env python3
"""Direct stdlib unit tests for docs/wire_cursor_common.py."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

_DOCS_DIR = str(Path(__file__).resolve().parents[1])
if _DOCS_DIR not in sys.path:
    sys.path.insert(0, _DOCS_DIR)

import wire_cursor_common as wcc  # noqa: E402


class WireCursorCommonTests(unittest.TestCase):
    def test_offset_error_attributes_and_message(self) -> None:
        err = wcc.OffsetError("Truncated", "header.tag", 12)
        self.assertEqual(err.kind, "Truncated")
        self.assertEqual(err.field, "header.tag")
        self.assertEqual(err.offset, 12)
        self.assertEqual(str(err), "Truncated at header.tag byte 12")

    def test_byte_cursor_initialization(self) -> None:
        c1 = wcc.ByteCursor(b"\x01\x02\x03")
        self.assertEqual(c1.data, b"\x01\x02\x03")
        self.assertEqual(c1.pos, 0)
        self.assertEqual(c1.base, 0)

        c2 = wcc.ByteCursor(b"\xaa", base=42)
        self.assertEqual(c2.data, b"\xaa")
        self.assertEqual(c2.pos, 0)
        self.assertEqual(c2.base, 42)

    def test_sha384_digest_returns_48_raw_bytes(self) -> None:
        data = b"wire-cursor-test"
        digest = wcc.sha384_digest(data)
        self.assertIsInstance(digest, bytes)
        self.assertEqual(len(digest), 48)
        self.assertEqual(digest, hashlib.sha384(data).digest())


if __name__ == "__main__":
    unittest.main()
