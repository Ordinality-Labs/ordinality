#!/usr/bin/env python3
"""Direct stdlib unit tests for scripts/qualify_common.py."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = str(REPO / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import qualify_common as qc  # noqa: E402


class QualifyCommonTests(unittest.TestCase):
    def test_duplicate_json_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dup.json"
            path.write_text('{"a": 1, "a": 2}', encoding="utf-8")
            with self.assertRaises(qc.HarnessFailure) as raised:
                qc.load_json_file(path, "ERR_TEST_DUP")
            self.assertEqual(raised.exception.code, "ERR_TEST_DUP")
            self.assertIn("duplicate JSON object key", raised.exception.message)
            self.assertTrue(raised.exception.path.endswith(".a"))

    def test_non_standard_json_constant_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "nan.json"
            path.write_text('{"value": NaN}', encoding="utf-8")
            with self.assertRaises(qc.HarnessFailure) as raised:
                qc.load_json_file(path, "ERR_TEST_CONST")
            self.assertEqual(raised.exception.code, "ERR_TEST_CONST")
            self.assertIn("non-standard JSON numeric constant", raised.exception.message)

    def test_missing_and_invalid_json_files_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            with self.assertRaises(qc.HarnessFailure) as raised:
                qc.load_json_file(missing, "ERR_TEST_MISSING")
            self.assertEqual(raised.exception.code, "ERR_TEST_MISSING")

            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(qc.HarnessFailure) as raised:
                qc.load_json_file(bad, "ERR_TEST_SYNTAX")
            self.assertEqual(raised.exception.code, "ERR_TEST_SYNTAX")

    def test_secret_scanning_and_safe_error_redaction(self) -> None:
        # Allowed references and digests pass
        qc.scan_for_secrets(
            {"credentialRef": "secretref://m7q/demo", "tokenDigest": "sha384:" + "0" * 96},
            secret_error_code="ERR_TEST_SECRET",
        )
        # Sensitive key with value fails
        with self.assertRaises(qc.HarnessFailure) as raised:
            qc.scan_for_secrets({"clientSecret": "raw-value"}, secret_error_code="ERR_TEST_SECRET")
        self.assertEqual(raised.exception.code, "ERR_TEST_SECRET")

        # Secret value pattern fails
        token = "ghp_" + "a" * 24
        with self.assertRaises(qc.HarnessFailure) as raised:
            qc.scan_for_secrets({"note": token}, secret_error_code="ERR_TEST_SECRET")
        self.assertEqual(raised.exception.code, "ERR_TEST_SECRET")

        # safe_error_json redacts secret-bearing error path/message
        err = qc.HarnessFailure("ERR_M7_MANIFEST", f"bad token {token}", f"$.{token}")
        redacted = qc.safe_error_json(
            err,
            error_schema="pqvcs/m7-qualification-error/v1",
            secret_error_code="ERR_M7_SECRET_IN_OUTPUT",
            m8_error_schema="pqvcs/m8-check-error/v1",
        )
        self.assertEqual(redacted["schema"], "pqvcs/m7-qualification-error/v1")
        self.assertEqual(redacted["error"]["message"], "validation failure detail redacted")
        self.assertEqual(redacted["error"]["path"], "$")
        qc.scan_for_secrets(redacted, secret_error_code="ERR_M7_SECRET_IN_OUTPUT")

        # M8 error code selects M8 error schema when m8_error_schema is provided
        m8_err = qc.HarnessFailure("ERR_M8_REGISTRY", "bad registry", "$.cases")
        m8_json = qc.safe_error_json(
            m8_err,
            error_schema="pqvcs/m7-qualification-error/v1",
            secret_error_code="ERR_M7_SECRET_IN_OUTPUT",
            m8_error_schema="pqvcs/m8-check-error/v1",
        )
        self.assertEqual(m8_json["schema"], "pqvcs/m8-check-error/v1")

    def test_validators_and_bound_defaults(self) -> None:
        bound = qc.bind_validators(
            default_code="ERR_DOMAIN_DEFAULT",
            error_schema="pqvcs/test-error/v1",
            secret_error_code="ERR_DOMAIN_SECRET",
        )
        self.assertEqual(bound["require_object"]({"k": 1}, "$"), {"k": 1})
        self.assertEqual(bound["require_array"]([1], "$"), [1])
        self.assertEqual(bound["require_string"]("ok", "$"), "ok")
        self.assertIs(bound["require_bool"](True, "$"), True)
        self.assertEqual(bound["require_int"](3, "$", minimum=1), 3)
        digest = "sha384:" + "a" * 96
        self.assertEqual(bound["require_digest"](digest, "$"), digest)
        bound["require_exact_keys"]({"a": 1, "b": 2}, {"a", "b"}, "$")

        # Default code is used when omitted
        with self.assertRaises(qc.HarnessFailure) as raised:
            bound["require_object"]([], "$")
        self.assertEqual(raised.exception.code, "ERR_DOMAIN_DEFAULT")

        # Positional override code still works
        with self.assertRaises(qc.HarnessFailure) as raised:
            bound["require_object"]([], "$", "ERR_OVERRIDE")
        self.assertEqual(raised.exception.code, "ERR_OVERRIDE")

        # Unknown keys are rejected
        with self.assertRaises(qc.HarnessFailure) as raised:
            bound["reject_unknown_keys"]({"a": 1, "extra": 2}, {"a"}, "$")
        self.assertEqual(raised.exception.path, "$.extra")

        # Booleans are not accepted as integers
        with self.assertRaises(qc.HarnessFailure):
            bound["require_int"](True, "$")

    def test_sha384_helpers(self) -> None:
        raw = b"ordinality-test"
        expected = "sha384:" + hashlib.sha384(raw).hexdigest()
        self.assertEqual(qc.sha384_bytes(raw), expected)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data.bin"
            path.write_bytes(raw)
            self.assertEqual(qc.sha384_file(path), expected)
        payload = {"b": 2, "a": 1}
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(qc.sha384_json(payload), "sha384:" + hashlib.sha384(canonical).hexdigest())

    def test_coded_path_error_and_expect_condition(self) -> None:
        err = qc.CodedPathError("ERR_CODE", "boom", "$.field")
        self.assertEqual(str(err), "ERR_CODE: boom at $.field")
        self.assertEqual(err.code, "ERR_CODE")
        self.assertEqual(err.message, "boom")
        self.assertEqual(err.path, "$.field")

        errors: list[str] = []
        qc.expect_condition(errors, True, "should not append")
        qc.expect_condition(errors, False, "failed check")
        self.assertEqual(errors, ["failed check"])


if __name__ == "__main__":
    unittest.main()
