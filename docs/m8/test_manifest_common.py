#!/usr/bin/env python3
"""Direct stdlib unit tests for docs/m8/manifest_common.py."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_M8_DIR = str(Path(__file__).resolve().parent)
if _M8_DIR not in sys.path:
    sys.path.insert(0, _M8_DIR)

import manifest_common as mc  # noqa: E402


class CustomManifestError(ValueError):
    pass


class ManifestCommonTests(unittest.TestCase):
    def test_require_raises_custom_error_class(self) -> None:
        mc.require(True, "ok", CustomManifestError)
        with self.assertRaises(CustomManifestError) as raised:
            mc.require(False, "broken invariant", CustomManifestError)
        self.assertEqual(str(raised.exception), "broken invariant")

    def test_load_json_and_load_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = Path("nested/manifest.json")
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_text(json.dumps({"ok": True}), encoding="utf-8")

            self.assertEqual(mc.load_json(target, CustomManifestError), {"ok": True})
            self.assertEqual(mc.load_manifest(root, rel, CustomManifestError), {"ok": True})

            with self.assertRaises(CustomManifestError):
                mc.load_json(root / "missing.json", CustomManifestError)

            bad = root / "bad.json"
            bad.write_text("{bad", encoding="utf-8")
            with self.assertRaises(CustomManifestError):
                mc.load_json(bad, CustomManifestError)

    def test_sha384_bytes_returns_hex_digest(self) -> None:
        data = b"manifest-common-test"
        self.assertEqual(mc.sha384_bytes(data), hashlib.sha384(data).hexdigest())

    def test_validate_relative_path_rejects_unsafe_paths(self) -> None:
        self.assertEqual(
            mc.validate_relative_path("docs/m8/file.json", "ctx", CustomManifestError),
            "docs/m8/file.json",
        )
        for bad_path in ("", None, "/etc/passwd", "../escape.json", "a/../../b", r"docs\m8\file.json"):
            with self.assertRaises(CustomManifestError):
                mc.validate_relative_path(bad_path, "ctx", CustomManifestError, label="pin path")

    def test_bind_manifest_helpers_preserves_error_type(self) -> None:
        helpers = mc.bind_manifest_helpers(
            manifest_rel=Path("m.json"),
            error_cls=CustomManifestError,
            path_label="pin path",
        )
        with self.assertRaises(CustomManifestError):
            helpers["fail"]("boom")
        with self.assertRaises(CustomManifestError):
            helpers["require"](False, "failed")
        with self.assertRaises(CustomManifestError):
            helpers["_validate_relative_path"]("/abs", "ctx")


if __name__ == "__main__":
    unittest.main()
