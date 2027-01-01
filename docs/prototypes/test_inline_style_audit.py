#!/usr/bin/env python3
"""Unit tests for docs/prototypes/prototype_inline_style_audit.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

try:
    from docs.prototypes.prototype_audit import audit_inline_styles as audit_inline_styles_reexport
    from docs.prototypes.prototype_inline_style_audit import PROTOTYPE_DIR, audit_inline_styles
except ModuleNotFoundError:
    from prototype_audit import audit_inline_styles as audit_inline_styles_reexport  # type: ignore[import-not-found,no-redef]
    from prototype_inline_style_audit import PROTOTYPE_DIR, audit_inline_styles  # type: ignore[import-not-found,no-redef]


class InlineStyleAuditTest(unittest.TestCase):
    def test_inline_style_audit_passes_shipped_files_and_rejects_regressions(self) -> None:
        self.assertIs(audit_inline_styles_reexport, audit_inline_styles)
        shipped = audit_inline_styles(PROTOTYPE_DIR)
        self.assertTrue(shipped["passed"], f"Expected zero inline style errors, got: {shipped['errors']}")
        self.assertGreater(shipped["files_checked"], 1)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "index.html").write_text(
                '<!DOCTYPE html><html lang="en"><body><div class="text-xs">ok</div></body></html>\n',
                encoding="utf-8",
            )
            (tmp_dir / "ok.js").write_text(
                "var style = window.getComputedStyle(el);\n"
                "el.style.display = 'none';\n"
                "const html = '<span class=\"mono text-xs\">ok</span>';\n",
                encoding="utf-8",
            )
            clean = audit_inline_styles(tmp_dir)
            self.assertTrue(clean["passed"], clean["errors"])

            (tmp_dir / "bad.js").write_text(
                "const a = '<span style=\"font-size: 12px;\">x</span>';\n"
                "const b = '<style>.x{color:red}</style>';\n"
                "el.setAttribute('style', 'color: red');\n"
                "el.style.cssText = 'color: red';\n",
                encoding="utf-8",
            )
            bad = audit_inline_styles(tmp_dir)
            self.assertFalse(bad["passed"])
            self.assertEqual(bad["error_count"], 4)
            joined = "\n".join(bad["errors"])
            for rule in ("inline_style_attr", "inline_style_tag", "set_attribute_style", "css_text_mutation"):
                self.assertIn(rule, joined)


if __name__ == "__main__":
    unittest.main()
