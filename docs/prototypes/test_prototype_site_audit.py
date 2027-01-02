#!/usr/bin/env python3
"""Unit tests for the site/ flat-workbench and offline-asset audit pass."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from docs.prototypes import prototype_site_audit as psa
    from docs.prototypes.prototype_audit import EXTERNAL_CDN_PATTERNS, PROTOTYPE_DIR
    from docs.prototypes.prototype_site_audit import SITE_DIR, audit_site_assets
except ModuleNotFoundError:
    import prototype_site_audit as psa  # type: ignore[import-not-found,no-redef]
    from prototype_audit import EXTERNAL_CDN_PATTERNS, PROTOTYPE_DIR  # type: ignore[import-not-found,no-redef]
    from prototype_site_audit import SITE_DIR, audit_site_assets  # type: ignore[import-not-found,no-redef]

_EMPTY_CLI_CONTRACT: dict[str, object] = {"passed": True, "error_count": 0, "errors": []}


class PrototypeSiteAuditTest(unittest.TestCase):
    _shipped_site_report: dict[str, object]

    @classmethod
    def setUpClass(cls) -> None:
        cls._shipped_site_report = audit_site_assets(
            SITE_DIR, PROTOTYPE_DIR / "tokens.css", EXTERNAL_CDN_PATTERNS
        )

    def _copy_site(self, tmp: str) -> Path:
        site_copy = Path(tmp) / "site"
        shutil.copytree(
            SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
        )
        return site_copy

    def _audit_site_clutter_only(self, site_copy: Path) -> dict[str, object]:
        with mock.patch.object(psa, "_run_site_cli_contract_audit", return_value=_EMPTY_CLI_CONTRACT):
            return audit_site_assets(site_copy, PROTOTYPE_DIR / "tokens.css", EXTERNAL_CDN_PATTERNS)

    def test_shipped_site_passes_zero_clutter_and_shared_tokens_audit(self) -> None:
        report = self._shipped_site_report
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["error_count"], 0)
        self.assertGreater(report["files_checked"], 0)

    def test_rejects_css_gradient_in_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            css = site_copy / "site.css"
            css.write_text(
                css.read_text(encoding="utf-8")
                + "\n.hero { background: linear-gradient(90deg, #fff, #000); }\n",
                encoding="utf-8",
            )
            report = self._audit_site_clutter_only(site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(any("site_css_gradient" in err for err in report["errors"]))

    def test_rejects_box_shadow_and_text_shadow_in_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            css = site_copy / "site.css"
            css.write_text(
                css.read_text(encoding="utf-8")
                + "\n.panel { box-shadow: 0 4px 12px #000; text-shadow: 0 0 8px #f00; }\n",
                encoding="utf-8",
            )
            report = self._audit_site_clutter_only(site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(any("site_css_box_shadow" in err for err in report["errors"]))
            self.assertTrue(any("site_css_text_shadow" in err for err in report["errors"]))

    def test_rejects_css_and_js_animations_in_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            css = site_copy / "site.css"
            css.write_text(
                css.read_text(encoding="utf-8")
                + "\n@keyframes fade { from { opacity: 0; } to { opacity: 1; } }\n"
                + ".hero { animation: fade 0.3s ease; }\n",
                encoding="utf-8",
            )
            js = site_copy / "site.js"
            js.write_text(
                js.read_text(encoding="utf-8")
                + "\ndocument.body.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 200 });\n"
                + "requestAnimationFrame(() => {});\n",
                encoding="utf-8",
            )
            report = self._audit_site_clutter_only(site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(any("site_css_keyframes" in err for err in report["errors"]))
            self.assertTrue(any("site_css_animation" in err for err in report["errors"]))
            self.assertTrue(any("site_js_animate" in err for err in report["errors"]))
            self.assertTrue(any("site_js_raf_loop" in err for err in report["errors"]))

    def test_rejects_canvas_and_external_cdn_links_in_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            home = site_copy / "home.html"
            home.write_text(
                home.read_text(encoding="utf-8") + '\n<canvas id="limit"></canvas>\n',
                encoding="utf-8",
            )
            layout = site_copy / "layout.html"
            layout.write_text(
                layout.read_text(encoding="utf-8").replace(
                    "{{styles}}",
                    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">\n'
                    "  {{styles}}",
                ),
                encoding="utf-8",
            )
            report = self._audit_site_clutter_only(site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(any("site_html_canvas" in err for err in report["errors"]))
            self.assertTrue(any("external_cdn_url" in err for err in report["errors"]))
            self.assertTrue(any("external_link_asset" in err for err in report["errors"]))

    def test_rejects_missing_or_duplicated_tokens_in_site(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            layout = site_copy / "layout.html"
            layout.write_text(
                layout.read_text(encoding="utf-8").replace("{{styles}}", ""),
                encoding="utf-8",
            )
            css = site_copy / "site.css"
            css.write_text(
                ":root { --canvas: #080e1b; }\n" + css.read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            report = self._audit_site_clutter_only(site_copy)
            self.assertFalse(report["passed"])
            self.assertTrue(any("tokens.css" in err for err in report["errors"]))
            self.assertTrue(any("duplicates canonical" in err for err in report["errors"]))

    def test_rejects_drifted_cli_flags_and_json_envelope_in_site_assets_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            site_js = site_copy / "site.js"
            site_js.write_text(
                site_js.read_text(encoding="utf-8")
                + "\nconst driftedSiteDemo = {\n"
                + "  cmd: 'ord proof warrant --allow --json',\n"
                + "  out: '{\"schema_version\":\"ordinality.cli.v1\",\"command\":\"proof.warrant\",\"result\":{}}'\n"
                + "};\n",
                encoding="utf-8",
            )
            report = audit_site_assets(site_copy, PROTOTYPE_DIR / "tokens.css", EXTERNAL_CDN_PATTERNS)
            self.assertFalse(report["passed"])
            self.assertTrue(any("--allow" in err for err in report["errors"]), report["errors"])
            self.assertTrue(any("schema_version" in err for err in report["errors"]), report["errors"])

    def test_cli_site_only_flag_passes_and_emits_json(self) -> None:
        import contextlib
        import io
        import json

        try:
            import docs.prototypes.prototype_audit as pa
        except ModuleNotFoundError:
            import prototype_audit as pa  # type: ignore[import-not-found,no-redef]

        with mock.patch.object(pa, "audit_site_assets", return_value=self._shipped_site_report):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = pa.main(["--site-only"])
            self.assertEqual(rc, 0, stdout.getvalue() + stderr.getvalue())
            self.assertIn("SITE AUDIT:", stdout.getvalue())

            json_stdout = io.StringIO()
            json_stderr = io.StringIO()
            with contextlib.redirect_stdout(json_stdout), contextlib.redirect_stderr(json_stderr):
                json_rc = pa.main(["--site-only", "--json"])
            self.assertEqual(json_rc, 0, json_stdout.getvalue() + json_stderr.getvalue())
            payload = json.loads(json_stdout.getvalue())
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["error_count"], 0)
            self.assertGreater(payload["files_checked"], 0)

    def test_main_site_only_fails_when_audit_site_assets_reports_error(self) -> None:
        from unittest import mock

        try:
            import docs.prototypes.prototype_audit as pa
        except ModuleNotFoundError:
            import prototype_audit as pa  # type: ignore[import-not-found,no-redef]

        failing_report = {
            "passed": False,
            "files_checked": 1,
            "error_count": 1,
            "errors": ["site/site.css:1: site_css_gradient"],
            "hits": [],
        }
        with mock.patch.object(pa, "audit_site_assets", return_value=failing_report):
            self.assertEqual(pa.main(["--site-only"]), 1)
            self.assertEqual(pa.main(["--site-only", "--json"]), 1)

    def test_core_suite_audit_requires_action_log_mobile_grid_collapse(self) -> None:
        from docs.prototypes.prototype_audit import (
            APP_SCRIPT_FILES,
            audit_core_suite_structure,
            read_prototype_sources,
        )

        html_text = (PROTOTYPE_DIR / "index.html").read_text(encoding="utf-8")
        app_js_text = read_prototype_sources(APP_SCRIPT_FILES)
        valid_css = """
        .sr-only {}
        .skip-link {}
        .skip-link:focus {}
        .skip-link:focus-visible {}
        @media (max-width: 960px) {
          .workbench-grid,
          .al-workbench-grid {
            grid-template-columns: minmax(0, 1fr);
          }
        }
        """
        self.assertEqual(audit_core_suite_structure(html_text, app_js_text, valid_css), [])

        missing_al_css = valid_css.replace(".al-workbench-grid", ".log-grid")
        errors = audit_core_suite_structure(html_text, app_js_text, missing_al_css)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(".al-workbench-grid", errors[0])

    def test_standalone_prototypes_reject_drift_and_homebrew_leaks(self) -> None:
        from docs.prototypes.prototype_site_audit import audit_standalone_prototypes

        self.assertTrue(self._shipped_site_report["passed"], self._shipped_site_report)
        with mock.patch.object(
            psa.subprocess,
            "run",
            side_effect=AssertionError("cached standalone site build must not re-spawn node site/build.mjs"),
        ):
            self.assertEqual(
                audit_standalone_prototypes(SITE_DIR, PROTOTYPE_DIR, EXTERNAL_CDN_PATTERNS),
                [],
            )
            with tempfile.TemporaryDirectory() as tmp:
                tmp_root = Path(tmp)
                proto_copy = tmp_root / "prototypes"
                proto_copy.mkdir()
                for name in ("HowItWorks.html", "TryIt.html"):
                    shutil.copy2(PROTOTYPE_DIR / name, proto_copy / name)
                try_path = proto_copy / "TryIt.html"
                try_path.write_text(
                    try_path.read_text(encoding="utf-8")
                    + "\n<!-- drifted -->\n<pre><code>brew install ordinality</code></pre>\n"
                    + '<a href="https://github.com/Ordinality-Labs/ordinality/blob/main/docs/index.md">Docs</a>\n',
                    encoding="utf-8",
                )
                errors = audit_standalone_prototypes(SITE_DIR, proto_copy, EXTERNAL_CDN_PATTERNS)
                self.assertTrue(any("drifted from site/build.mjs" in err for err in errors), errors)
                self.assertTrue(any("copyable Homebrew command" in err for err in errors), errors)
                self.assertTrue(any("raw docs/index.md URL found in repo-blob mode" in err for err in errors), errors)

    def test_prototype_audit_receipt_validates_and_fails_closed(self) -> None:
        import json

        from docs.prototypes.prototype_audit_receipt import (
            try_load_verified_prototype_audit_receipt,
            write_prototype_audit_receipt,
        )

        valid_report: dict[str, object] = {
            "passed": True,
            "core_view_prototype_coverage": {"covered": 12, "total": 12, "percent": 100.0},
            "cli_commands": {"passed": True, "checked_command_count": 1},
            "site_audit": {"passed": True, "error_count": 0},
        }
        with tempfile.TemporaryDirectory() as tmp:
            receipt_path = Path(tmp) / "prototype-audit.json"
            self.assertIsNone(
                try_load_verified_prototype_audit_receipt(PROTOTYPE_DIR, receipt_path=receipt_path, timeout_secs=0.0)
            )
            self.assertTrue(write_prototype_audit_receipt(valid_report, PROTOTYPE_DIR, receipt_path=receipt_path))
            loaded = try_load_verified_prototype_audit_receipt(PROTOTYPE_DIR, receipt_path=receipt_path)
            self.assertEqual(loaded, valid_report)

            # Tampered status or wrong repo_root must fail closed.
            tampered = json.loads(receipt_path.read_text(encoding="utf-8"))
            tampered["status"] = "failed"
            receipt_path.write_text(json.dumps(tampered), encoding="utf-8")
            self.assertIsNone(
                try_load_verified_prototype_audit_receipt(PROTOTYPE_DIR, receipt_path=receipt_path)
            )

            # Failing report must not write a receipt and must remove stale ones.
            failing_report = dict(valid_report, passed=False)
            self.assertFalse(write_prototype_audit_receipt(failing_report, PROTOTYPE_DIR, receipt_path=receipt_path))
            self.assertFalse(receipt_path.exists())

    def test_validate_cli_v1_json_block_accepts_pending_and_rejects_inconsistent_pending(self) -> None:
        from docs.prototypes.prototype_site_audit import _validate_cli_v1_json_block

        pending_ok = (
            '{"schema":"ordinality.cli.v1","command":"proof verify","ok":false,'
            '"status":"pending","verified_offline":false}'
        )
        self.assertEqual(_validate_cli_v1_json_block(pending_ok, "pending"), [])

        pending_bad = (
            '{"schema":"ordinality.cli.v1","command":"proof verify","ok":false,'
            '"status":"pending","verified_offline":true}'
        )
        errs = _validate_cli_v1_json_block(pending_bad, "pending_bad")
        self.assertTrue(any("verified_offline" in err for err in errs), errs)

    def test_workbench_proof_contract_matches_rust_verifier(self) -> None:
        from docs.prototypes.test_workbench_proof_contract_parity import (
            run_repo_workbench_proof_contract_audit,
        )

        errors = run_repo_workbench_proof_contract_audit()
        self.assertEqual(errors, [], "\n".join(errors))


if __name__ == "__main__":
    unittest.main()
