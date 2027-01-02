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
                .replace("kind: 'unsupported_in_sandbox'", "kind: 'UNSUPPORTED_IN_SANDBOX'")
            )
            self.assertNotEqual(text, drifted)
            engine_path.write_text(drifted, encoding="utf-8")
            errors = site_audit.audit_try_simulator_engine(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("diff_dirty" in e and "'revision'" in e for e in errors), errors)
            self.assertTrue(any("log_ops" in e and "'revisions'" in e for e in errors), errors)
            self.assertTrue(any("restore_dry_run" in e and "'restored_paths'" in e for e in errors), errors)
            self.assertTrue(any("err_undo_missing" in e and "lowercase snake_case" in e for e in errors), errors)
            self.assertTrue(any("err_unsupported" in e and "lowercase snake_case" in e for e in errors), errors)

    def test_rejects_drifted_status_undo_log_diff_patch_and_eval_time(self) -> None:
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
                text.replace("'evaluation-time', ", "", 1)
                .replace("base.data.git = null;", "base.data.git.status = 'off';", 1)
                .replace("if (includePatch) entry.patch = ch.diff || `+ (${ch.kind} ${ch.path})`;", "", 1)
                .replace("trust: { status: 'untrusted', revocation_reason: null },", "", 1)
                .replace("if (!hasDryRun && isJson && !hasYes) {", "if (false) {", 1)
                .replace("base.data.op_id = appliedOpId;", "base.data.op_id = null;", 1)
            )
            self.assertNotEqual(text, drifted)
            engine_path.write_text(drifted, encoding="utf-8")
            errors = site_audit.audit_try_simulator_engine(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("status_standalone" in e and "git: null" in e for e in errors), errors)
            self.assertTrue(any("diff_dirty" in e and "'patch'" in e for e in errors), errors)
            self.assertTrue(any("log_revisions" in e and "'trust'" in e for e in errors), errors)
            self.assertTrue(any("undo_needs_yes" in e for e in errors), errors)
            self.assertTrue(any("undo_apply" in e and "'op_id'" in e for e in errors), errors)
            self.assertTrue(any("parse_eval_time" in e for e in errors), errors)

    def test_rejects_drifted_save_flags_status_undo_and_proof(self) -> None:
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
                text.replace("if (pending.length === 0 && !allowEmpty) {", "if (false) {", 1)
                .replace("op_id: null,\n          action: 'save',", "op_id: 'sha384:bad',\n          revision: 'sha384:bad',", 1)
                .replace("else if (short === 'y') {\n          flags.yes = true;", "else if (short === 'y') {\n          flags.y = true;", 1)
                .replace("if (!runPrefix) {", "if (false) {", 1)
                .replace("'undo run'", "'undo'", 1)
                .replace("line_endings: ch.line_endings || 'none'", "extra: true", 1)
                .replace("if (!hasWarrant) {", "if (false) {", 1)
                .replace("kind: 'io', message: `Proof bundle ${target} not found.`", "kind: 'path_not_found', message: `Proof bundle ${target} not found.`", 1)
            )
            self.assertNotEqual(text, drifted)
            engine_path.write_text(drifted, encoding="utf-8")
            errors = site_audit.audit_try_simulator_engine(site_copy, site_audit.REPO_ROOT)
            self.assertTrue(any("save_empty_err" in e for e in errors), errors)
            self.assertTrue(any("save_dry_run" in e and "'revision'" in e for e in errors), errors)
            self.assertTrue(any("parse_undo_short_y" in e for e in errors), errors)
            self.assertTrue(any("undo_bare_err" in e for e in errors), errors)
            self.assertTrue(any("log_ops_after_undo" in e and "undo run" in e for e in errors), errors)
            self.assertTrue(any("status_modified" in e and "line_endings" in e for e in errors), errors)
            self.assertTrue(any("proof_create_human" in e for e in errors), errors)
            self.assertTrue(any("err_proof_show_missing" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
