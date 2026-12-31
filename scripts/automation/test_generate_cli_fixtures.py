"""Unit tests for scripts/generate_cli_fixtures.py."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from scripts import generate_cli_fixtures

ROOT = Path(__file__).resolve().parent.parent.parent
TRY_HTML = ROOT / "site" / "try.html"
METADATA_RS = ROOT / "crates" / "pqvcs-cli" / "src" / "cli" / "metadata.rs"
CLI_FIXTURES = ROOT / "site" / "cli-fixtures.json"
CHECK_WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"


class GenerateCliFixturesTests(unittest.TestCase):
    def test_parses_all_23_commands_and_identifies_help_and_non_json(self) -> None:
        commands = generate_cli_fixtures.parse_try_commands(TRY_HTML.read_text(encoding="utf-8"))
        self.assertEqual(len(commands), 23)
        by_cmd = dict(commands)

        non_json = generate_cli_fixtures.parse_non_json_commands(
            METADATA_RS.read_text(encoding="utf-8")
        )
        self.assertEqual(non_json, {"agent", "proof-protect"})

        help_cmds = {
            cmd for cmd, example in commands if generate_cli_fixtures.is_help_invocation(example)
        }
        self.assertEqual(help_cmds, {"restore", "proof-warrant", "proof-protect"})
        self.assertFalse(generate_cli_fixtures.is_help_invocation(by_cmd["init"]))
        self.assertFalse(generate_cli_fixtures.is_help_invocation(by_cmd["status"]))

    def test_committed_fixtures_match_real_cli_schemas_and_null_help_json(self) -> None:
        fixtures = json.loads(CLI_FIXTURES.read_text(encoding="utf-8"))
        commands = [
            cmd for cmd, _ in generate_cli_fixtures.parse_try_commands(TRY_HTML.read_text(encoding="utf-8"))
        ]
        self.assertEqual(list(fixtures.keys()), commands)

        for cmd in ("agent", "restore", "proof-warrant", "proof-protect"):
            self.assertIsNone(fixtures[cmd]["json"], f"{cmd} must have json: null")
            self.assertTrue(
                isinstance(fixtures[cmd].get("jsonNotice"), str)
                and fixtures[cmd]["jsonNotice"].strip(),
                f"{cmd} must have non-empty jsonNotice",
            )

        for cmd in ("init", "init-no-git"):
            data = fixtures[cmd]["json"]["data"]
            self.assertEqual(
                set(data.keys()),
                {
                    "schema",
                    "root",
                    "op_id",
                    "colocated",
                    "git_colocation",
                    "signing_profile",
                    "hash",
                    "device_key_id",
                    "tracked_files",
                },
            )

        status_data = fixtures["status"]["json"]["data"]
        for key in ("working_copy", "working_copy_prefix", "parent", "parent_prefix", "changes", "conflicts"):
            self.assertIn(key, status_data)

        log_data = fixtures["log"]["json"]["data"]
        self.assertEqual(log_data["schema"], "pqvcs/log/v1")
        self.assertEqual(log_data["mode"], "revisions")
        self.assertTrue(isinstance(log_data["revisions"], list) and log_data["revisions"])
        self.assertIsInstance(log_data["revisions"][0], dict)
        self.assertIn("change_id", log_data["revisions"][0])
        self.assertIn("revision", log_data["revisions"][0])

    def test_check_workflow_wires_fixture_verification_into_linux_cli_smoke(self) -> None:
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

        cli_smoke_body = extract_job_body("linux_cli_smoke")
        self.assertIn(
            'python3 scripts/generate_cli_fixtures.py --ord "$ORD_BIN" --check',
            cli_smoke_body,
        )
        site_body = extract_job_body("linux_site")
        self.assertNotIn("generate_cli_fixtures.py", site_body)


if __name__ == "__main__":
    unittest.main()
