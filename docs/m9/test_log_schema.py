#!/usr/bin/env python3
"""Schema cases for the `ord log --json` output (`pqvcs/log/v1`).

Run: python docs/m9/test_log_schema.py
"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent

from scripts.validate_artifact_schemas import (
    load_json_strict,
    validate_instance,
    validate_metaschema,
)

LOG_SCHEMA = HERE / "schemas" / "log-v1.schema.json"


def log_revision(with_stat: bool = False) -> dict:
    row = {
        "change_id": "a" * 32,
        "revision": "sha384:" + "b" * 96,
        "parents": [],
        "effective_parents": [],
        "time": 1700000000,
        "timestamp": "2023-11-14T22:13:20Z",
        "signer": "alice",
        "signer_key_id": "sha384:" + "c" * 96,
        "agent_run": None,
        "trust": {"status": "trusted", "revocation_reason": None},
        "tag": None,
        "description": "initial",
        "working_copy": True,
        "has_conflict": False,
        "branches": ["main"],
        "remotes": [],
        "tags": [],
        "files": None,
        "stat": None,
    }
    if with_stat:
        row["files"] = [
            {
                "path": "hello.txt",
                "status": "added",
                "code": "A",
                "binary": False,
                "insertions": 2,
                "deletions": 0,
            }
        ]
        row["stat"] = {"files_changed": 1, "insertions": 2, "deletions": 0}
    return row


def log_revisions(rows: list[dict]) -> dict:
    return {
        "schema": "ordinality.cli.v1",
        "command": "log",
        "ok": True,
        "data": {
            "schema": "pqvcs/log/v1",
            "mode": "revisions",
            "revisions": rows,
        },
    }


def log_operation(git_sync: dict | None = None) -> dict:
    return {
        "op_id": "sha384:" + "d" * 96,
        "position": 1,
        "time": 1700000000,
        "timestamp": "2023-11-14T22:13:20Z",
        "op_type": "commit",
        "signer": "alice",
        "signer_key_id": "sha384:" + "c" * 96,
        "agent_run": None,
        "workload": None,
        "input_view": "sha384:" + "e" * 96,
        "output_view": "sha384:" + "f" * 96,
        "second_input": None,
        "created": ["sha384:" + "b" * 96],
        "undone": False,
        "git_sync": git_sync,
    }


def log_operations(rows: list[dict]) -> dict:
    return {
        "schema": "ordinality.cli.v1",
        "command": "log",
        "ok": True,
        "data": {
            "schema": "pqvcs/log/v1",
            "mode": "operations",
            "operations": rows,
        },
    }


class LogSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(LOG_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="log"), [])

    def test_valid_revision_and_operation_logs_pass(self) -> None:
        self.assertEqual(self.errors(log_revisions([])), [])
        self.assertEqual(self.errors(log_revisions([log_revision()])), [])
        self.assertEqual(self.errors(log_revisions([log_revision(with_stat=True)])), [])
        renamed = {
            **log_revision(),
            "files": [
                {
                    "path": "d.rs",
                    "old_path": "c.rs",
                    "status": "renamed",
                    "code": "R",
                    "binary": None,
                    "insertions": None,
                    "deletions": None,
                }
            ],
        }
        self.assertEqual(self.errors(log_revisions([renamed])), [])
        self.assertEqual(self.errors(log_operations([])), [])
        self.assertEqual(self.errors(log_operations([log_operation()])), [])
        self.assertEqual(
            self.errors(
                log_operations(
                    [
                        log_operation(
                            git_sync={
                                "commits": 2,
                                "refs_since_previous_sync": ["refs/heads/main"],
                            }
                        )
                    ]
                )
            ),
            [],
        )

    def test_trust_signature_and_line_ranges_pass(self) -> None:
        for trust in (
            {"status": "trusted", "revocation_reason": None},
            {"status": "revoked", "revocation_reason": "key compromised"},
            {"status": "revoked", "revocation_reason": None},
            {"status": "untrusted", "revocation_reason": None},
            {"status": "unknown", "revocation_reason": None},
        ):
            with self.subTest(trust=trust):
                rev = {**log_revision(), "trust": trust}
                self.assertEqual(self.errors(log_revisions([rev])), [])

        for signature in (
            {
                "status": "verified",
                "algorithm": "ml-dsa-87",
                "key_id": "c" * 64,
                "delegated_by": None,
                "error": None,
            },
            {
                "status": "verified",
                "algorithm": "ml-dsa-87",
                "key_id": "c" * 64,
                "delegated_by": "d" * 64,
                "error": None,
            },
            {
                "status": "invalid",
                "algorithm": None,
                "key_id": None,
                "delegated_by": None,
                "error": "signature mismatch",
            },
            {
                "status": "unsigned",
                "algorithm": None,
                "key_id": None,
                "delegated_by": None,
                "error": None,
            },
        ):
            with self.subTest(signature=signature):
                rev = {**log_revision(), "signature": signature}
                self.assertEqual(self.errors(log_revisions([rev])), [])

        line_ranges_rev = {
            **log_revision(),
            "line_ranges": [
                {
                    "path": "src/new.rs",
                    "old_path": "src/old.rs",
                    "similarity": 95,
                    "ranges": [
                        {
                            "start_line": 1,
                            "end_line": 3,
                            "old_start_line": 1,
                            "old_end_line": 2,
                        },
                        {
                            "start_line": 10,
                            "end_line": 10,
                            "old_start_line": None,
                            "old_end_line": None,
                        },
                    ],
                    "hunks": [
                        {
                            "header": "@@ -0,0 +1,2 @@",
                            "old_start": 0,
                            "old_count": 0,
                            "new_start": 1,
                            "new_count": 2,
                            "lines": [
                                {"kind": "context", "content": "fn main() {", "has_newline": True},
                                {"kind": "delete", "content": "    old();", "has_newline": True},
                                {"kind": "add", "content": "    new();", "has_newline": False},
                            ],
                        }
                    ],
                }
            ],
        }
        self.assertEqual(self.errors(log_revisions([line_ranges_rev])), [])

    def test_invalid_trust_signature_and_line_ranges_are_refused(self) -> None:
        missing_trust = log_revisions([log_revision()])
        del missing_trust["data"]["revisions"][0]["trust"]
        self.assertTrue(self.errors(missing_trust))

        bad_trust_status = log_revisions([log_revision()])
        bad_trust_status["data"]["revisions"][0]["trust"]["status"] = "expired"
        self.assertTrue(self.errors(bad_trust_status))

        extra_trust = log_revisions([log_revision()])
        extra_trust["data"]["revisions"][0]["trust"]["extra"] = True
        self.assertTrue(self.errors(extra_trust))

        bad_sig_status = log_revisions(
            [
                {
                    **log_revision(),
                    "signature": {
                        "status": "forged",
                        "algorithm": None,
                        "key_id": None,
                        "delegated_by": None,
                        "error": None,
                    },
                }
            ]
        )
        self.assertTrue(self.errors(bad_sig_status))

        extra_sig = log_revisions(
            [
                {
                    **log_revision(),
                    "signature": {
                        "status": "unsigned",
                        "algorithm": None,
                        "key_id": None,
                        "delegated_by": None,
                        "error": None,
                        "extra": 1,
                    },
                }
            ]
        )
        self.assertTrue(self.errors(extra_sig))

        base_lr = {
            "path": "hello.txt",
            "ranges": [
                {
                    "start_line": 1,
                    "end_line": 1,
                    "old_start_line": None,
                    "old_end_line": None,
                }
            ],
            "hunks": [
                {
                    "header": "@@ -0,0 +1,1 @@",
                    "old_start": 0,
                    "old_count": 0,
                    "new_start": 1,
                    "new_count": 1,
                    "lines": [
                        {"kind": "add", "content": "hello", "has_newline": True},
                    ],
                }
            ],
        }

        bad_kind = copy.deepcopy(base_lr)
        bad_kind["hunks"][0]["lines"][0]["kind"] = "replace"
        self.assertTrue(self.errors(log_revisions([{**log_revision(), "line_ranges": [bad_kind]}])))

        bad_sim = copy.deepcopy(base_lr)
        bad_sim["similarity"] = 101
        self.assertTrue(self.errors(log_revisions([{**log_revision(), "line_ranges": [bad_sim]}])))

        for label, mutator in (
            ("file", lambda lr: lr.__setitem__("extra", 1)),
            ("range", lambda lr: lr["ranges"][0].__setitem__("extra", 1)),
            ("hunk", lambda lr: lr["hunks"][0].__setitem__("extra", 1)),
            ("line", lambda lr: lr["hunks"][0]["lines"][0].__setitem__("extra", 1)),
        ):
            with self.subTest(extra_in=label):
                mutated = copy.deepcopy(base_lr)
                mutator(mutated)
                self.assertTrue(
                    self.errors(log_revisions([{**log_revision(), "line_ranges": [mutated]}]))
                )

    def test_unknown_mode_status_and_extra_fields_are_refused(self) -> None:
        bad = log_revisions([log_revision()])
        bad["data"]["mode"] = "graph"
        self.assertTrue(self.errors(bad))

        for field, value in (
            ("status", "copied"),
            ("code", "X"),
            ("old_path", None),
            ("old_path", 123),
            ("extra", True),
        ):
            with self.subTest(field=field, value=value):
                bad_file = log_revisions([log_revision(with_stat=True)])
                bad_file["data"]["revisions"][0]["files"][0][field] = value
                self.assertTrue(self.errors(bad_file))

        extra = log_revisions([log_revision()])
        extra["data"]["revisions"][0]["extra"] = 1
        self.assertTrue(self.errors(extra))

    def test_version_and_envelope_are_pinned(self) -> None:
        for path, value in (
            (("data", "schema"), "pqvcs/log/v2"),
            (("schema",), "ordinality.cli.v2"),
            (("command",), "show"),
            (("ok",), False),
        ):
            with self.subTest(path=path):
                instance = copy.deepcopy(log_revisions([log_revision()]))
                target = instance
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertTrue(self.errors(instance))


if __name__ == "__main__":
    unittest.main()
