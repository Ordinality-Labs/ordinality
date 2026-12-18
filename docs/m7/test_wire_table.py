#!/usr/bin/env python3
"""Tests for the generated M7 candidate wire table."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import gen_wire_table  # noqa: E402
import wire_table_data  # noqa: E402


class WireTableTest(unittest.TestCase):
    def test_generated_markdown_and_json_are_byte_fresh(self):
        self.assertEqual((HERE / "candidate-wire-table.md").read_text(), gen_wire_table.render_md())
        self.assertEqual((HERE / "candidate-wire-table.json").read_text(), gen_wire_table.render_json())

    def test_schema_and_separation_from_m4(self):
        doc = json.loads((HERE / "candidate-wire-table.json").read_text())
        self.assertEqual("m7-candidate-wire-table/v1", doc["schema"])
        self.assertIn("not an M4 amendment", doc["status"])
        ids = [fmt["id"] for fmt in doc["formats"]]
        self.assertNotIn("change-proof/v1", ids)
        self.assertIn("change-proof/v2", ids)
        self.assertIn("rostertransition/v1", ids)
        self.assertIn("witnessstate/v2", ids)
        self.assertIn("witnessevidence/v1", ids)

    def test_candidate_tags_are_nul_terminated_and_unique(self):
        tags = [fmt["tag"] for fmt in wire_table_data.FORMATS]
        self.assertEqual(len(tags), len(set(tags)))
        for item in tags:
            if item.startswith("none "):
                continue
            self.assertTrue(item.startswith("pqvcs/"), item)
            self.assertTrue(item.endswith("\\0"), item)

    def test_design_bounds_are_present(self):
        self.assertEqual(262_144, wire_table_data.BOUNDS["signedTransitionPayloadBytes"])
        self.assertEqual(262_144, wire_table_data.BOUNDS["canonicalRosterBytes"])
        self.assertEqual(4_096, wire_table_data.BOUNDS["targetBytes"])
        self.assertEqual(64, wire_table_data.BOUNDS["operatorsPerRoster"])
        self.assertEqual(32, wire_table_data.BOUNDS["trackedHeads"])
        self.assertEqual(128, wire_table_data.BOUNDS["gossipItemsPerHead"])
        self.assertEqual(64, wire_table_data.BOUNDS["transitionsPerVerificationPath"])

    def test_v2_digest_domain_rules_are_separate_and_explicit(self):
        text = (HERE / "candidate-wire-table.md").read_text()
        self.assertIn("pqvcs/change-proof/publication-digest/v2\\0", text)
        self.assertIn("pqvcs/change-proof/envelope-digest/v2\\0", text)
        self.assertIn("trailing transport checksum remains SHA-384", text)
        self.assertIn("no thirteenth section", text)
        self.assertIn("publication.evidenceDescriptor", text)

    def test_required_negative_coverage_is_named(self):
        coverage = "\n".join(wire_table_data.REFUSAL_CASES)
        for needle in (
            "epoch gap",
            "circular chain dependency",
            "cut mismatch",
            "retired-key",
            "strict quorum",
            "protected write refusal",
            "v1 bytes sent to a v2 reader",
            "publication-digest/v1",
        ):
            self.assertIn(needle, coverage)


if __name__ == "__main__":
    unittest.main()
