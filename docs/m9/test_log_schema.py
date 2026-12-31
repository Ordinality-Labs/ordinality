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
