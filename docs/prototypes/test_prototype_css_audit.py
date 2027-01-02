#!/usr/bin/env python3
"""Unit tests for CSS token hygiene, @media cascade, and expanded border contrast audits."""

from __future__ import annotations

import unittest
from pathlib import Path

from docs.prototypes.prototype_audit import APP_STYLE_FILES, PROTOTYPE_DIR, audit
from docs.prototypes.prototype_border_contrast_audit import audit_control_border_contrast
from docs.prototypes.prototype_css_audit import audit_css_media_cascade, audit_css_token_hygiene


def _load_style_sources() -> tuple[str, dict[str, str]]:
    tokens_text = (PROTOTYPE_DIR / "tokens.css").read_text(encoding="utf-8")
    style_sources = {
        name: (PROTOTYPE_DIR / name).read_text(encoding="utf-8")
        for name in APP_STYLE_FILES
        if name != "tokens.css"
    }
    return tokens_text, style_sources


class TestPrototypeCssAudit(unittest.TestCase):
    def test_shipped_stylesheets_pass_token_hygiene_cascade_and_border_contrast(self) -> None:
        tokens_text, style_sources = _load_style_sources()
        self.assertEqual(audit_css_token_hygiene(tokens_text, style_sources), [])
        self.assertEqual(audit_css_media_cascade(style_sources), [])
        self.assertEqual(audit_control_border_contrast(tokens_text, style_sources), [])
        report = audit()
        self.assertTrue(report["passed"], report)

    def test_bare_hex_and_rgba_outside_tokens_fail_audit(self) -> None:
        tokens_text, _ = _load_style_sources()
        bad_css = {
            "sample.css": (
                ".chip { color: #1d4ed8; }\n"
                ".hoverable:hover { background: rgba(33, 81, 218, 0.08); }\n"
            )
        }
        errors = audit_css_token_hygiene(tokens_text, bad_css)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("#1d4ed8" in err for err in errors), errors)
        self.assertTrue(any("rgba(33, 81, 218, 0.08)" in err for err in errors), errors)

    def test_drifted_var_fallback_fails_audit(self) -> None:
        tokens_text, _ = _load_style_sources()
        drifted_css = {
            "sample.css": ".banner { background: var(--surface-low, #f1f5f9); color: var(--accent, #2563eb); }\n"
        }
        errors = audit_css_token_hygiene(tokens_text, drifted_css)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("--surface-low" in err for err in errors), errors)
        self.assertTrue(any("--accent" in err for err in errors), errors)

        matching_css = {
            "sample.css": ".banner { background: var(--surface-low, #F2F4F6); color: var(--accent, #2151DA); }\n"
        }
        self.assertEqual(audit_css_token_hygiene(tokens_text, matching_css), [])

    def test_low_contrast_btn_border_fails_border_contrast_audit(self) -> None:
        tokens_text, style_sources = _load_style_sources()
        target_stylesheet = "workbench-extensions.css"
        target_decl = "border-color: var(--danger-border);"
        original_css = style_sources[target_stylesheet]
        self.assertIn(target_decl, original_css)

        regressed = dict(style_sources)
        regressed[target_stylesheet] = original_css.replace(
            target_decl,
            "border-color: #fca5a5;",
            1,
        )
        self.assertNotEqual(regressed[target_stylesheet], original_css)

        errors = audit_control_border_contrast(tokens_text, regressed)
        self.assertGreaterEqual(len(errors), 3, errors)
        self.assertTrue(all(".btn.is-sync-gated" in err for err in errors), errors)
        self.assertTrue(all(target_stylesheet in err for err in errors), errors)

    def test_low_contrast_interactive_card_row_tree_and_badge_buttons_fail_border_contrast_audit(self) -> None:
        tokens_text, style_sources = _load_style_sources()

        cases = (
            (
                "view-offline-proofs.css",
                ".proof-check-row",
                "padding: var(--space-2) var(--space-2-5);\n  background: var(--panel);\n  border: 1px solid var(--control-border);",
                "padding: var(--space-2) var(--space-2-5);\n  background: var(--panel);\n  border: 1px solid var(--border-strong);",
            ),
            (
                "workbench-views.css",
                "#view-action-log .tree-node-agent",
                "#view-action-log .tree-node-agent {\n  padding: var(--space-2);\n  border: 1px solid var(--control-border);",
                "#view-action-log .tree-node-agent {\n  padding: var(--space-2);\n  border: 1px solid var(--hairline);",
            ),
            (
                "styles.css",
                "button.badge.badge-ok",
                "button.badge.badge-ok { border-color: var(--ok-control-border); }",
                "button.badge.badge-ok { border-color: var(--ok-border); }",
            ),
        )
        for stylesheet, selector, original_decl, regressed_decl in cases:
            with self.subTest(stylesheet=stylesheet, selector=selector):
                original_css = style_sources[stylesheet]
                self.assertIn(original_decl, original_css)
                regressed = dict(style_sources)
                regressed[stylesheet] = original_css.replace(original_decl, regressed_decl, 1)
                self.assertNotEqual(regressed[stylesheet], original_css)

                errors = audit_control_border_contrast(tokens_text, regressed)
                self.assertGreaterEqual(len(errors), 3, errors)
                self.assertTrue(any(selector in err for err in errors), errors)
                self.assertTrue(all(stylesheet in err for err in errors), errors)

    def test_low_contrast_history_item_fails_border_contrast_audit_while_static_badge_passes(self) -> None:
        tokens_text, _ = _load_style_sources()
        regressed_site_css = {
            "site/site.css": (
                ".history-item { border: 1px solid var(--hairline); background: var(--panel); }\n"
                ".badge-ok { border-color: var(--ok-border); background: var(--ok-tint); }\n"
            )
        }
        errors = audit_control_border_contrast(
            tokens_text,
            regressed_site_css,
            required_selectors=(".history-item",),
        )
        self.assertGreaterEqual(len(errors), 3, errors)
        self.assertTrue(all(".history-item" in err for err in errors), errors)
        self.assertFalse(any(".badge-ok" in err for err in errors), errors)

    def test_low_contrast_portal_form_inputs_fail_border_contrast_audit(self) -> None:
        tokens_text, _ = _load_style_sources()
        bad_portal_css = {
            "site/site-portal.css": (
                '.form-field input[type="text"],\n'
                '.form-field input[type="email"],\n'
                '.form-field input[type="number"] {\n'
                "  border: 1px solid var(--hairline);\n"
                "}\n"
                '.form-field input[type="text"]:hover:not(:disabled) {\n'
                "  border-color: var(--hairline);\n"
                "}\n"
            )
        }
        errors = audit_control_border_contrast(tokens_text, bad_portal_css, required_selectors=())
        for sel in (
            '.form-field input[type="text"]',
            '.form-field input[type="email"]',
            '.form-field input[type="number"]',
            '.form-field input[type="text"]:hover:not(:disabled)',
        ):
            self.assertTrue(any(sel in err for err in errors), (sel, errors))

        good_portal_css = {
            "site/site-portal.css": (
                '.form-field input[type="text"],\n'
                '.form-field input[type="email"],\n'
                '.form-field input[type="number"] {\n'
                "  border: 1px solid var(--control-border);\n"
                "}\n"
                '.form-field input[type="text"]:hover:not(:disabled) {\n'
                "  border-color: var(--control-border-hover);\n"
                "}\n"
                '.form-field input[type="text"]:disabled {\n'
                "  border-color: var(--control-disabled-border);\n"
                "}\n"
            )
        }
        self.assertEqual(
            audit_control_border_contrast(tokens_text, good_portal_css, required_selectors=()),
            [],
        )

    def test_base_rule_overriding_earlier_media_block_fails_cascade_audit(self) -> None:
        bad_css = {
            "styles.css": (
                "@media (min-width: 961px) { .resolved-pane { min-height: 0; overflow: hidden; } }\n"
                ".resolved-pane { flex: 1; min-height: 240px; }\n"
            )
        }
        errors = audit_css_media_cascade(bad_css)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(".resolved-pane", errors[0])
        self.assertIn("min-height", errors[0])

        fixed_css = {
            "styles.css": (
                "@media (min-width: 961px) { .resolved-pane { min-height: 0; overflow: hidden; } }\n"
                ".resolved-pane { flex: 1; }\n"
                "@media (max-width: 960px) { .resolved-pane { min-height: 240px; } }\n"
            )
        }
        self.assertEqual(audit_css_media_cascade(fixed_css), [])

    def test_undefined_var_reference_fails_while_local_and_js_vars_pass(self) -> None:
        tokens_text, _ = _load_style_sources()
        bad_css = {
            "sample.css": (
                ".panel {\n"
                "  background: var(--missing-token);\n"
                "}\n"
            )
        }
        errors = audit_css_token_hygiene(tokens_text, bad_css, extra_defined_tokens=())
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("sample.css:2:", errors[0])
        self.assertIn("--missing-token", errors[0])

        valid_css = {
            "sample.css": (
                ".panel {\n"
                "  --local-fill: var(--surface);\n"
                "  background: var(--local-fill);\n"
                "  top: var(--dynamic-offset, 12px);\n"
                "}\n"
            )
        }
        self.assertEqual(
            audit_css_token_hygiene(
                tokens_text,
                valid_css,
                extra_defined_tokens=("--dynamic-offset",),
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
