#!/usr/bin/env python3
"""Regression tests for dynamic browser simulator schema parity and error-kind checks."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import site_audit


class TrySimulatorAuditTests(unittest.TestCase):
    def test_rejects_uppercase_error_kind_in_cli_v1_envelope(self) -> None:
        bad_err = {
            "schema": "ordinality.cli.v1",
            "command": "undo",
            "ok": False,
            "error": {"kind": "NOT_FOUND", "message": "No run found."},
        }
        errs = site_audit._validate_cli_v1_envelope(bad_err, "test-uppercase-kind")
        self.assertTrue(any("lowercase snake_case" in e for e in errs), errs)

        good_err = {
            "schema": "ordinality.cli.v1",
            "command": "undo",
            "ok": False,
            "error": {"kind": "unknown_run", "message": "No run found."},
        }
        self.assertEqual(site_audit._validate_cli_v1_envelope(good_err, "test-snake-kind"), [])

    def test_rejects_drifted_dynamic_simulator_payloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            site_copy = Path(tmp) / "site"
            shutil.copytree(
                site_audit.SITE_DIR,
                site_copy,
                ignore=shutil.ignore_patterns("dist", "__pycache__", "*.pyc"),
            )
            engine_path = site_copy / "site-try-engine.js"
            text = engine_path.read_text(encoding="utf-8")
            drifted = (
                text.replace(
                    "data: { from: fromRev, to: toRev, to_tree: toTree, files, summary }",
                    "data: { revision: fromRev, files }",
                )
                .replace(
                    "mode: 'operations',\n            operations",
                    "mode: 'operations',\n            revisions: []",
                    1,
                )
                .replace(
                    "paths,\n        working_copy_changes",
                    "restored_paths: paths,\n        working_copy_changes",
                    1,
                )
                .replace("kind: 'unknown_run'", "kind: 'NOT_FOUND'", 1)
                .replace("kind: 'unsupported_in_sandbox'", "kind: 'UNSUPPORTED_IN_SANDBOX'", 1)
            )
            self.assertNotEqual(text, drifted)
            engine_path.write_text(drifted, encoding="utf-8")
            errors = site_audit.audit_try_simulator_engine(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("diff_dirty" in e and "'revision'" in e for e in errors), errors)
            self.assertTrue(any("log_ops" in e and "'revisions'" in e for e in errors), errors)
            self.assertTrue(any("restore_dry_run" in e and "'restored_paths'" in e for e in errors), errors)
            self.assertTrue(any("err_undo_missing" in e and "lowercase snake_case" in e for e in errors), errors)
            self.assertTrue(any("err_unsupported" in e and "lowercase snake_case" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
