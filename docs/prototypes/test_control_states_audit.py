#!/usr/bin/env python3
"""Unit tests for docs/prototypes/prototype_control_states_audit.py."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

try:
    from docs.prototypes.prototype_control_states_audit import (
        PROTOTYPE_DIR,
        REQUIRED_PRIMITIVES,
        REQUIRED_STATE_TOKENS,
        SITE_DIR,
        WORKBENCH_LAYER_ORDER,
        audit_control_states,
    )
except ModuleNotFoundError:
    from prototype_control_states_audit import (  # type: ignore[import-not-found,no-redef]
        PROTOTYPE_DIR,
        REQUIRED_PRIMITIVES,
        REQUIRED_STATE_TOKENS,
        SITE_DIR,
        WORKBENCH_LAYER_ORDER,
        audit_control_states,
    )


class ControlStatesAuditTest(unittest.TestCase):
    def _copy_fixture_dirs(self, tmp: str) -> tuple[Path, Path]:
        root = Path(tmp)
        proto_copy = root / "docs" / "prototypes"
        proto_copy.mkdir(parents=True, exist_ok=True)
        for css_file in PROTOTYPE_DIR.glob("*.css"):
            shutil.copy2(css_file, proto_copy / css_file.name)
        shutil.copy2(PROTOTYPE_DIR / "index.html", proto_copy / "index.html")
        site_copy = root / "site"
        site_copy.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SITE_DIR / "site.css", site_copy / "site.css")
        shutil.copy2(SITE_DIR / "workbench-masthead.css", site_copy / "workbench-masthead.css")
        shutil.copy2(SITE_DIR / "layout.html", site_copy / "layout.html")
        shutil.copy2(SITE_DIR / "build.mjs", site_copy / "build.mjs")
        shutil.copy2(SITE_DIR / "build_workbench.mjs", site_copy / "build_workbench.mjs")
        return proto_copy, site_copy

    def test_repo_achieves_100_percent_state_completeness(self) -> None:
        report = audit_control_states(PROTOTYPE_DIR, SITE_DIR)
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["error_count"], 0)
        self.assertEqual(report["completeness_percent"], 100.0)
        self.assertEqual(report["controls_complete"], report["controls_audited"])
        self.assertGreaterEqual(report["controls_audited"], len(REQUIRED_PRIMITIVES) + 100)
        self.assertEqual(report["slots_filled"], report["slots_total"])

    def test_rejects_missing_state_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            tokens_css = proto_copy / "tokens.css"
            tokens_css.write_text(
                tokens_css.read_text(encoding="utf-8").replace("--control-disabled-bg", "--removed-token"),
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("--control-disabled-bg" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_missing_control_states_link_or_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            layout_html = site_copy / "layout.html"
            layout_html.write_text(
                layout_html.read_text(encoding="utf-8")
                .replace('  <link rel="stylesheet" href="/assets/control-states.css">\n', "")
                .replace("{{styles}}", ""),
                encoding="utf-8",
            )
            styles_css = proto_copy / "styles.css"
            styles_css.write_text(
                styles_css.read_text(encoding="utf-8").replace('@import "./control-states.css";', ""),
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("site/layout.html" in err and "control-states.css" in err for err in report["errors"]),
                report["errors"],
            )
            self.assertTrue(
                any("docs/prototypes/styles.css" in err and "control-states.css" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_duplicate_control_states_import_in_site_css(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            site_css = site_copy / "site.css"
            site_css.write_text(
                '@import "./control-states.css";\n' + site_css.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("site/site.css" in err and "must not @import control-states.css" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_non_zero_specificity_selector_in_control_states_css(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            control_states_css = proto_copy / "control-states.css"
            control_states_css.write_text(
                control_states_css.read_text(encoding="utf-8")
                + "\n:is(.sandbox-btn):disabled { color: var(--control-disabled-fg); }\n",
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("zero-specificity :where()" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_unmapped_interactive_control_missing_states(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            site_css = site_copy / "site.css"
            site_css.write_text(
                site_css.read_text(encoding="utf-8")
                + "\n.unmapped-action-btn { background: var(--panel); }\n"
                + ".unmapped-action-btn:hover { background: var(--control-hover-bg); }\n",
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertLess(report["completeness_percent"], 100.0)
            self.assertTrue(
                any(".unmapped-action-btn" in err and "disabled" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_disabled_without_aria_disabled_or_not_allowed_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            styles_css = proto_copy / "styles.css"
            styles_css.write_text(
                styles_css.read_text(encoding="utf-8")
                + "\n.partial-disabled-btn:hover { background: var(--control-hover-bg); }\n"
                + ".partial-disabled-btn:focus-visible { outline: 2px solid var(--cobalt); }\n"
                + ".partial-disabled-btn:active { background: var(--control-active-bg); }\n"
                + ".partial-disabled-btn:disabled { opacity: 0.5; }\n",
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any(".partial-disabled-btn" in err and "disabled" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_newly_introduced_unlayered_workbench_stylesheet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            new_css = proto_copy / "new-unlayered-view.css"
            new_css.write_text(
                ".new-panel { background: var(--panel); }\n",
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("new-unlayered-view.css" in err and "@layer workbench-base" in err for err in report["errors"]),
                report["errors"],
            )
            self.assertTrue(
                any("new-unlayered-view.css" in err and "unlayered top-level CSS rule" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_unlayered_rule_in_existing_workbench_stylesheet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            controls_css = proto_copy / "workbench-controls.css"
            controls_css.write_text(
                controls_css.read_text(encoding="utf-8")
                + "\n.workspace-switch-btn { background: transparent; }\n",
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("workbench-controls.css" in err and "unlayered top-level CSS rule" in err for err in report["errors"]),
                report["errors"],
            )

    def test_rejects_missing_workbench_layer_order_declaration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proto_copy, site_copy = self._copy_fixture_dirs(tmp)
            index_html = proto_copy / "index.html"
            index_html.write_text(
                index_html.read_text(encoding="utf-8").replace(
                    '<link rel="stylesheet" href="./workbench-layers.css">', ""
                ),
                encoding="utf-8",
            )
            layers_css = proto_copy / "workbench-layers.css"
            layers_css.write_text(
                layers_css.read_text(encoding="utf-8").replace(WORKBENCH_LAYER_ORDER, ""),
                encoding="utf-8",
            )
            build_wb = site_copy / "build_workbench.mjs"
            build_wb.write_text(
                build_wb.read_text(encoding="utf-8").replace(WORKBENCH_LAYER_ORDER, ""),
                encoding="utf-8",
            )
            report = audit_control_states(proto_copy, site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(
                any("docs/prototypes/index.html" in err and "workbench-layers.css" in err for err in report["errors"]),
                report["errors"],
            )
            self.assertTrue(
                any("docs/prototypes/workbench-layers.css" in err and WORKBENCH_LAYER_ORDER in err for err in report["errors"]),
                report["errors"],
            )
            self.assertTrue(
                any("site/build_workbench.mjs" in err and WORKBENCH_LAYER_ORDER in err for err in report["errors"]),
                report["errors"],
            )


if __name__ == "__main__":
    unittest.main()
