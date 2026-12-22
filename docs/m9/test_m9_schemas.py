#!/usr/bin/env python3
"""Schema cases for the M9 JSON outputs (`SCHEMAS` in docs/m9/tasks.md).

Runs offline with the stdlib validator in `scripts/validate_artifact_schemas.py`.
Run: python docs/m9/test_m9_schemas.py
"""

from __future__ import annotations

import copy
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from validate_artifact_schemas import (  # noqa: E402
    load_json_strict,
    validate_instance,
    validate_metaschema,
)

INVENTORY_SCHEMA = HERE / "schemas" / "rehearsal-inventory-v1.schema.json"
TYPES_RS = REPO_ROOT / "crates" / "pqvcs-cli" / "src" / "rehearse" / "types.rs"


def inventory(candidates: list[dict], total: int | None = None) -> dict:
    total = len(candidates) if total is None else total
    return {
        "schema": "ordinality.cli.v1",
        "command": "rehearse inventory",
        "ok": True,
        "data": {
            "schema": "pqvcs/rehearsal-inventory/v1",
            "limit": 256,
            "total": total,
            "truncated": total > len(candidates),
            "omitted": max(0, total - len(candidates)),
            "candidates": candidates,
        },
    }


def available() -> dict:
    return {
        "source": "git-ref",
        "name": "refs/heads/feature",
        "head": "a" * 40,
        "base": "b" * 40,
        "state": "available",
        "reason": None,
        "next_step": None,
    }


def missing() -> dict:
    return {
        "source": "github-pr",
        "name": "#8 lost",
        "head": "c" * 40,
        "base": None,
        "state": "missing-objects",
        "reason": "commit cccccccccccc is not in the local object store",
        "next_step": "git fetch origin pull/8/head",
    }


class InventorySchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(INVENTORY_SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="inventory"), [])

    def test_valid_inventories_pass(self) -> None:
        self.assertEqual(self.errors(inventory([])), [])
        self.assertEqual(self.errors(inventory([available(), missing()])), [])
        self.assertEqual(self.errors(inventory([available()], total=5)), [])

    def test_every_state_is_accepted_with_a_reason(self) -> None:
        for state in (
            "missing-objects",
            "shallow",
            "format-mismatch",
            "unsupported",
            "unreadable",
            "unknown",
        ):
            with self.subTest(state=state):
                row = {**missing(), "state": state}
                self.assertEqual(self.errors(inventory([row])), [])

    def test_unavailable_candidate_needs_a_reason(self) -> None:
        row = {**missing(), "reason": None}
        self.assertTrue(self.errors(inventory([row])))

    def test_available_candidate_has_a_head_and_no_reason(self) -> None:
        self.assertTrue(self.errors(inventory([{**available(), "head": None}])))
        self.assertTrue(self.errors(inventory([{**available(), "reason": "x"}])))

    def test_unknown_state_source_and_fields_are_refused(self) -> None:
        self.assertTrue(self.errors(inventory([{**available(), "state": "clean"}])))
        self.assertTrue(self.errors(inventory([{**available(), "source": "svn"}])))
        self.assertTrue(self.errors(inventory([{**available(), "extra": 1}])))
        row = available()
        del row["next_step"]
        self.assertTrue(self.errors(inventory([row])))

    def test_version_and_envelope_are_pinned(self) -> None:
        for path, value in (
            (("data", "schema"), "pqvcs/rehearsal-inventory/v2"),
            (("schema",), "ordinality.cli.v2"),
            (("command",), "rehearse"),
            (("ok",), False),
        ):
            with self.subTest(path=path):
                instance = copy.deepcopy(inventory([available()]))
                target = instance
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertTrue(self.errors(instance))

    def test_bound_cannot_exceed_1024(self) -> None:
        instance = inventory([available()])
        instance["data"]["limit"] = 1025
        self.assertTrue(self.errors(instance))

    def test_schema_states_match_the_rust_labels(self) -> None:
        source = TYPES_RS.read_text(encoding="utf-8")
        labels = re.findall(r'Self::\w+ => "([a-z-]+)"', source)
        states = self.schema["$defs"]["candidate"]["properties"]["state"]["enum"]
        sources = self.schema["$defs"]["candidate"]["properties"]["source"]["enum"]
        self.assertEqual(sorted(labels), sorted(states + sources))


if __name__ == "__main__":
    unittest.main()
