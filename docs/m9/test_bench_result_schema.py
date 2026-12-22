#!/usr/bin/env python3
"""Schema check for `pqvcs-bench-compare` output (SCRUM-353).

Run: python docs/m9/test_bench_result_schema.py
"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "scripts"))

from validate_artifact_schemas import (  # noqa: E402
    load_json_strict,
    validate_instance,
    validate_metaschema,
)

SCHEMA = HERE / "schemas" / "m9-bench-result-v1.schema.json"
EVIDENCE = HERE / "evidence"


def result() -> dict:
    return {
        "schema": "pqvcs/m9-bench-result/v1",
        "note": "These are measurements, not targets met.",
        "host": {"os": "windows x86_64", "cpu_model": "x", "cpu_cores": 8},
        "fixture": {"seed": 1, "files": 200, "commits": 20, "dirty_files": 5, "git_head": "a" * 40},
        "cache_state": "warm",
        "signing_profile": "default",
        "iterations": 3,
        "tools": [
            {"name": "git", "available": True, "version": "git version 2"},
            {"name": "jj", "available": False, "skipped_reason": "not runnable"},
        ],
        "results": [
            {"workload": "status", "tool": "git", "status": "measured", "samples": 3, "median_us": 5, "p95_us": 9},
            {"workload": "status", "tool": "jj", "status": "skipped", "reason": "jj unavailable"},
        ],
        "first_five_minutes": {
            "steps": [{"step": "status", "command": "ord status", "micros": 4}],
            "total_us": 4,
        },
    }


class BenchResultSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = load_json_strict(SCHEMA)

    def errors(self, instance: dict) -> list[str]:
        return validate_instance(instance, self.schema)

    def test_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(validate_metaschema(self.schema, source="bench-result"), [])

    def test_valid_result_passes(self) -> None:
        self.assertEqual(self.errors(result()), [])
        self.assertEqual(self.errors({**result(), "first_five_minutes": None}), [])

    def test_measured_row_needs_numbers_and_skipped_row_a_reason(self) -> None:
        bad = copy.deepcopy(result())
        del bad["results"][0]["p95_us"]
        self.assertTrue(self.errors(bad))
        bad = copy.deepcopy(result())
        del bad["results"][1]["reason"]
        self.assertTrue(self.errors(bad))

    def test_unavailable_tool_needs_a_reason(self) -> None:
        bad = copy.deepcopy(result())
        del bad["tools"][1]["skipped_reason"]
        self.assertTrue(self.errors(bad))

    def test_committed_evidence_matches_the_schema(self) -> None:
        for path in sorted(EVIDENCE.glob("bench-*.json")):
            with self.subTest(path=path.name):
                self.assertEqual(self.errors(load_json_strict(path)), [])

    def test_unknown_fields_are_refused(self) -> None:
        self.assertTrue(self.errors({**result(), "target_met": True}))


if __name__ == "__main__":
    unittest.main()
