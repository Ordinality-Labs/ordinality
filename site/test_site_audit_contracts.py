"""Unit tests for Rust-derived CLI contract, fixture spec, and orphaned fixture gates."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class SiteAuditContractTests(unittest.TestCase):
    def _copy_site(self, tmp: str) -> Path:
        site_copy = Path(tmp) / "site"
        shutil.copytree(
            site_audit.SITE_DIR,
            site_copy,
            ignore=shutil.ignore_patterns("dist", "__pycache__", ".wrangler"),
        )
        return site_copy

    def test_try_fixtures_rejects_invalid_command_tag_from_command_name_rs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["status"]["json"]["command"] = "blame"
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")
            errors = site_audit.audit_try_fixtures(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(
                any("invalid command tag 'blame'" in e for e in errors),
                errors,
            )

    def test_standalone_prototypes_rejects_fabricated_wf_proof_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            proto_copy = Path(tmp) / "docs" / "prototypes"
            shutil.copytree(
                site_audit.REPO_ROOT / "docs" / "prototypes",
                proto_copy,
                ignore=shutil.ignore_patterns("__pycache__"),
            )
            errors = site_audit.audit_standalone_prototypes(site_copy, site_audit.REPO_ROOT, strict=True)
            self.assertTrue(
                any("HowItWorks.html#wf-proof-json" in e and "fabricated key" in e for e in errors),
                errors,
            )

    def test_fixture_specs_enforce_required_fields_types_error_kinds_and_button_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            fixtures_path = site_copy / "try-fixtures.generated.json"
            fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
            fixtures["status"]["json"]["data"].pop("changes", None)
            fixtures["save"]["json"]["data"]["summary"] = {"added": "one", "modified": 0, "deleted": 0}
            fixtures["proof-verify"]["json"] = {
                "schema": "ordinality.cli.v1",
                "command": "proof verify",
                "ok": False,
                "error": {
                    "kind": "invented_kind",
                    "message": "failed",
                    "code": "ERR_BOGUS_CODE",
                },
            }
            fixtures_path.write_text(json.dumps(fixtures, indent=2), encoding="utf-8")

            errors = site_audit.audit_cli_sandbox_parity(site_copy, site_audit.REPO_ROOT, strict=True)
            self.assertTrue(any("fixture 'status' missing required Rust data field" in e for e in errors), errors)
            self.assertTrue(any("fixture 'save' data.summary must contain integer" in e for e in errors), errors)
            self.assertTrue(any("error.kind 'invented_kind' is not a canonical" in e for e in errors), errors)
            self.assertTrue(any("error.code 'ERR_BOGUS_CODE' is not a canonical" in e for e in errors), errors)
            self.assertTrue(any("fixture 'proof-create' button passes --warrant" in e for e in errors), errors)

    def test_orphaned_fixtures_flags_unreferenced_cli_fixtures_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = self._copy_site(tmp)
            (site_copy / "cli-fixtures.json").write_text('{"init": {}}\n', encoding="utf-8")
            errors = site_audit.audit_orphaned_fixtures(site_copy, strict=True)
            self.assertTrue(
                any("site/cli-fixtures.json: orphaned fixture file" in e for e in errors),
                errors,
            )


if __name__ == "__main__":
    unittest.main()
