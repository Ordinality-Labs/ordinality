"""Unit tests for scripts/site_try_smoke.py."""

from __future__ import annotations

import unittest
from pathlib import Path

from scripts import site_try_smoke


ROOT = Path(__file__).resolve().parent.parent.parent
TRY_HTML = ROOT / "site" / "try.html"
DOCS_HTML = ROOT / "site" / "docs.html"


class SiteTrySmokeTests(unittest.TestCase):
    def test_extracts_quickstart_and_verify_snippets_for_linux_and_windows(self) -> None:
        snippets = site_try_smoke.extract_snippets(TRY_HTML.read_text(encoding="utf-8"))
        for section in ("quickstart", "verify"):
            for system in ("linux", "windows"):
                self.assertIn((section, system), snippets)

        verify_linux = snippets[("verify", "linux")]
        verify_windows = snippets[("verify", "windows")]
        for snippet in (verify_linux, verify_windows):
            self.assertIn("PQVCS_KEY_DIR", snippet)
            self.assertIn("init --no-git", snippet)
            self.assertIn("proof create", snippet)
            self.assertIn("proof verify change.ocp --trust-anchors signers --json", snippet)
            self.assertNotIn("--evaluation-time", snippet)
            self.assertNotIn("positive-agent-change.ocp", snippet)

    def test_trust_anchor_validation_passes_on_repo_site_html(self) -> None:
        errors = site_try_smoke.validate_trust_anchors(
            TRY_HTML.read_text(encoding="utf-8"),
            DOCS_HTML.read_text(encoding="utf-8"),
        )
        self.assertEqual(errors, [])

    def test_trust_anchor_validation_fails_when_flag_removed(self) -> None:
        try_html = TRY_HTML.read_text(encoding="utf-8").replace(" --trust-anchors signers", "")
        docs_html = DOCS_HTML.read_text(encoding="utf-8")
        errors = site_try_smoke.validate_trust_anchors(try_html, docs_html)
        self.assertTrue(errors, "expected validation error when --trust-anchors is removed")
        self.assertTrue(any("site/try.html" in err for err in errors))

    def test_parse_verify_json_finds_verdict_after_prior_stdout_lines(self) -> None:
        stdout = (
            "initialized ord repository at /tmp/demo/repo\n"
            "proof /tmp/demo/repo/change.ocp\n"
            '{"schema":"ordinality.cli.v1","command":"proof verify","ok":true,"data":{"accepted":true,"code":"OK"}}\n'
        )
        payload = site_try_smoke.parse_verify_json(stdout)
        self.assertIs(payload["ok"], True)
        data = payload["data"]
        assert isinstance(data, dict)
        self.assertIs(data["accepted"], True)
        self.assertEqual(data["code"], "OK")


if __name__ == "__main__":
    unittest.main()
