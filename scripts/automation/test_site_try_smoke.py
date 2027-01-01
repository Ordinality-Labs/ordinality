"""Unit tests for scripts/site_try_smoke.py."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from scripts import generate_try_fixtures, site_try_smoke


ROOT = Path(__file__).resolve().parent.parent.parent
TRY_HTML = ROOT / "site" / "try.html"
DOCS_HTML = ROOT / "site" / "docs.html"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


class SiteTrySmokeTests(unittest.TestCase):
    def test_extracts_quickstart_and_verify_snippets_for_all_platforms(self) -> None:
        snippets = site_try_smoke.extract_snippets(TRY_HTML.read_text(encoding="utf-8"))
        for section in ("quickstart", "verify"):
            for system in ("macos", "linux", "windows"):
                self.assertIn((section, system), snippets)

        for system in ("macos", "linux", "windows"):
            snippet = snippets[("verify", system)]
            self.assertIn("ORD_KEY_DIR", snippet)
            self.assertIn("init --no-git", snippet)
            self.assertIn("proof create", snippet)
            self.assertIn("proof verify change.ocp --trust-anchors signers --json", snippet)
            self.assertNotIn("--evaluation-time", snippet)
            self.assertNotIn("positive-agent-change.ocp", snippet)

        for section in ("quickstart", "verify"):
            for system in ("macos", "linux"):
                prepared = site_try_smoke.prepare_linux_snippet(
                    snippets[(section, system)],
                    Path("/tmp/test-ord"),
                )
                self.assertIn("ORD='/tmp/test-ord'", prepared)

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

    def test_check_workflow_wires_site_try_smoke_into_linux_cli_smoke(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def extract_job_body(job_name: str) -> str:
            match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(match, f"missing {job_name} job in {CHECK_WORKFLOW}")
            assert match is not None
            return match.group(1)

        linux_build_body = extract_job_body("linux_build")
        self.assertNotIn("scripts/site_try_smoke.py", linux_build_body)

        cli_smoke_body = extract_job_body("linux_cli_smoke")
        self.assertIn('python3 scripts/site_try_smoke.py --ord "$ORD_BIN"', cli_smoke_body)
        self.assertIn(
            'python3 scripts/generate_try_fixtures.py --ord "$ORD_BIN" --check',
            cli_smoke_body,
        )

    def test_generate_try_fixtures_parses_all_23_commands_and_metadata(self) -> None:
        generate_try_fixtures.verify_metadata_json_eligibility(
            generate_try_fixtures.DEFAULT_METADATA_RS
        )
        commands = generate_try_fixtures.parse_try_commands(TRY_HTML)
        self.assertEqual(len(commands), 23)
        modes = {cmd: generate_try_fixtures.classify_json_mode(cmd, ex) for cmd, ex in commands}
        self.assertEqual(modes["agent"], "json")
        self.assertEqual(modes["proof-protect"], "help")
        self.assertEqual(modes["restore"], "help")
        self.assertEqual(modes["proof-warrant"], "help")
        self.assertEqual(modes["init"], "json")
        self.assertEqual(modes["status"], "json")
        self.assertEqual(modes["git-mapping"], "json")

    def test_companion_fallback_fixtures_match_real_cli_contracts(self) -> None:
        from scripts import try_companion_fixtures

        fixtures = try_companion_fixtures.COMPANION_PROBE_FIXTURES
        self.assertNotIn("editors-vscode", fixtures)
        self.assertNotIn("editors-neovim", fixtures)

        sign_claims = fixtures["pqvcs-sign"]["json"]["data"]["claims"]
        self.assertEqual(
            set(sign_claims.keys()),
            {"name", "repository", "revision", "tag", "run", "signed_at_utc", "signed_at_ms"},
        )
        self.assertEqual(len(fixtures["pqvcs-sign"]["json"]["data"]["key_id"]), 96)

        for key, schema in (("ord-tui", "ordinality.tui.v1"), ("ord-mcp", "ordinality.mcp.v1")):
            entry = fixtures[key]
            self.assertEqual(entry["json"]["schema"], schema)
            self.assertEqual(entry["json"]["command"], "version")
            self.assertEqual(entry["json"]["data"], {"product": key, "version": "0.1.0"})
            self.assertEqual(entry["diff"], f"{key} 0.1.0")


if __name__ == "__main__":
    unittest.main()
