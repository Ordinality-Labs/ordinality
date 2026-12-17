#!/usr/bin/env python3
"""Smoke tests for the M5 wave-0 proof fixture corpus."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import proof_fixture_reader as reader  # noqa: E402

FIXTURE_DIR = Path(__file__).resolve().parent / "proof-fixtures"


class ProofFixtureCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixtures = reader.load_corpus(FIXTURE_DIR)

    def test_expected_fixture_inventory(self) -> None:
        self.assertEqual(
            sorted(self.fixtures),
            [
                "mutant-action-type",
                "mutant-capsule-bytes",
                "mutant-durability-receipt",
                "mutant-integration-result",
                "mutant-policy-bytes",
                "mutant-previous-state",
                "mutant-publication-mapping",
                "mutant-repository-id",
                "mutant-warrant-scope",
                "positive-agent-change",
            ],
        )

    def test_all_fixtures_parse_and_reencode_deterministically(self) -> None:
        for name, fixture in sorted(self.fixtures.items()):
            with self.subTest(fixture=name):
                encoded = reader.canonical_json(fixture)
                again = reader.strict_json(encoded, name)
                self.assertEqual(again, fixture)
                self.assertEqual(reader.canonical_json(again), encoded)

    def test_refusal_mapping_is_stable_and_namespaced(self) -> None:
        expected = {
            "mutant-repository-id": "ERR_PCC_REPOSITORY_MISMATCH",
            "mutant-previous-state": "ERR_PCC_STALE_PREVIOUS",
            "mutant-policy-bytes": "ERR_PCC_POLICY_MISMATCH",
            "mutant-warrant-scope": "ERR_ACW_SCOPE",
            "mutant-action-type": "ERR_ACW_ACTION_MISMATCH",
            "mutant-integration-result": "ERR_PCC_INTEGRATION_MISMATCH",
            "mutant-durability-receipt": "ERR_PCC_DURABILITY_MISMATCH",
            "mutant-publication-mapping": "ERR_PCC_PUBLICATION_MISMATCH",
            "mutant-capsule-bytes": "ERR_PCC_CAPSULE_MISMATCH",
        }
        actual = {
            name: fixture["fixture"]["expected"]["code"]
            for name, fixture in self.fixtures.items()
            if name != "positive-agent-change"
        }
        self.assertEqual(actual, expected)
        self.assertTrue(all(code.startswith(("ERR_PCC_", "ERR_ACW_")) for code in actual.values()))

    def test_mutants_are_exactly_one_leaf_from_positive(self) -> None:
        positive = self.fixtures["positive-agent-change"]["bundle"]
        for name, fixture in sorted(self.fixtures.items()):
            if name == "positive-agent-change":
                continue
            with self.subTest(fixture=name):
                diffs = reader.leaf_diffs(positive, fixture["bundle"], "bundle")
                self.assertEqual(diffs, [fixture["fixture"]["mutation"]["field"]])

    def test_digest_domains_and_capsule_shape(self) -> None:
        positive = self.fixtures["positive-agent-change"]["bundle"]
        self.assertEqual(sorted(positive["result"]["digests"]), sorted(reader.DIGEST_DOMAINS))
        capsule = positive["capsule"]
        decoded = reader.decode_capsule(bytes.fromhex(capsule["bytesHex"]))
        self.assertEqual([row["kind"] for row in decoded["sections"]], list(range(1, 13)))
        self.assertEqual(len(capsule["capsuleDigestHex"]), 96)


if __name__ == "__main__":
    unittest.main()
