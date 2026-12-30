#!/usr/bin/env python3
"""Inventory and pin-refusal tests for M8-0.1."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

from docs.m8 import compatibility_manifest as cm


def load_manifest() -> dict:
    return cm.load_manifest(REPO)


class CompatibilityManifestPositiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = load_manifest()

    def test_repository_manifest_and_all_pins_validate(self) -> None:
        cm.validate_manifest(self.manifest, REPO)

    def test_inventory_counts_and_boundary_are_explicit(self) -> None:
        self.assertEqual(96, len(self.manifest["inputPins"]))
        self.assertEqual(37, len(self.manifest["oraclePins"]))
        self.assertEqual(110, len(self.manifest["tagInventory"]["entries"]))
        self.assertEqual(76, self.manifest["corpora"]["wireVectors"]["objectCount"])
        self.assertEqual(47, self.manifest["corpora"]["wireVectors"]["caseCount"])
        self.assertEqual(28, self.manifest["corpora"]["rosterTransitionVectors"]["caseCount"])
        self.assertEqual(15, self.manifest["caseClassification"]["wireCounts"]["codec"])
        self.assertEqual(32, self.manifest["caseClassification"]["wireCounts"]["semantic"])
        self.assertEqual(3, self.manifest["caseClassification"]["rosterTransitionCounts"]["codec"])
        self.assertEqual(25, self.manifest["caseClassification"]["rosterTransitionCounts"]["semantic"])
        self.assertTrue(self.manifest["boundary"]["syntheticOnly"])
        self.assertFalse(self.manifest["boundary"]["externalTenantData"])
        self.assertFalse(self.manifest["boundary"]["formatFreeze"])
        self.assertFalse(self.manifest["boundary"]["g2ApprovalClaimed"])

    def test_two_package_limits_and_kernel_open_points_are_recorded(self) -> None:
        discrepancy = self.manifest["limits"]["packageDiscrepancy"]
        self.assertEqual(262_144, discrepancy["candidateUnitBytes"])
        self.assertEqual(1_048_576, discrepancy["standaloneHistoricalDecoderBytes"])
        self.assertEqual([262_144, 262_145, 1_048_576, 1_048_577], discrepancy["boundaryProbeValues"])
        self.assertEqual(
            {
                "kernel-open-log-key-cert-scope",
                "kernel-open-identity-position",
                "kernel-open-fastcdc-reference",
            },
            {row["id"] for row in self.manifest["kernelOpenPoints"]},
        )

    def test_new_m8_files_use_lf_line_endings(self) -> None:
        for path in (
            REPO / "docs/m8/compatibility-manifest.json",
            REPO / "docs/m8/compatibility_manifest.py",
            REPO / "docs/m8/test_compatibility_manifest.py",
        ):
            self.assertNotIn(b"\r\n", path.read_bytes(), path)


class CompatibilityManifestNegativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.valid = load_manifest()

    def mutated(self) -> dict:
        return copy.deepcopy(self.valid)

    def assert_manifest_error(self, manifest: dict, needle: str) -> None:
        with self.assertRaises(cm.ManifestError) as caught:
            cm.validate_manifest(manifest, REPO)
        self.assertIn(needle, str(caught.exception))

    def test_refuses_missing_pin_target(self) -> None:
        manifest = self.mutated()
        manifest["inputPins"][0]["path"] = "docs/m7/definitely-missing-input.json"
        self.assert_manifest_error(manifest, "missing pin target")

    def test_refuses_changed_pin_digest(self) -> None:
        manifest = self.mutated()
        digest = manifest["inputPins"][0]["sha384"]
        replacement = "0" if digest[-1] != "0" else "1"
        manifest["inputPins"][0]["sha384"] = digest[:-1] + replacement
        self.assert_manifest_error(manifest, "changed pin digest")

    def test_refuses_changed_pin_byte_length(self) -> None:
        manifest = self.mutated()
        manifest["inputPins"][0]["bytes"] += 1
        self.assert_manifest_error(manifest, "changed pin byte length")

    def test_refuses_path_traversal_in_pin(self) -> None:
        manifest = self.mutated()
        manifest["inputPins"][0]["path"] = "../outside-repo"
        self.assert_manifest_error(manifest, "parent traversal")

    def test_refuses_duplicate_pin_id(self) -> None:
        manifest = self.mutated()
        manifest["inputPins"].append(copy.deepcopy(manifest["inputPins"][0]))
        self.assert_manifest_error(manifest, "duplicate pin id")

    def test_refuses_unpinned_roster_vector_file(self) -> None:
        manifest = self.mutated()
        manifest["inputPins"] = [
            pin for pin in manifest["inputPins"]
            if pin["id"] != "roster-transition-vector/accept-epoch-1"
        ]
        self.assert_manifest_error(manifest, "input pin inventory count changed")

    def test_refuses_changed_oracle_pin(self) -> None:
        manifest = self.mutated()
        digest = manifest["oraclePins"][0]["sha384"]
        replacement = "0" if digest[-1] != "0" else "1"
        manifest["oraclePins"][0]["sha384"] = digest[:-1] + replacement
        self.assert_manifest_error(manifest, "changed pin digest")

    def test_refuses_case_misclassification(self) -> None:
        manifest = self.mutated()
        row = manifest["caseClassification"]["wireCases"][0]
        row["class"] = "semantic" if row["class"] == "codec" else "codec"
        self.assert_manifest_error(manifest, " class")

    def test_refuses_tag_inventory_removal(self) -> None:
        manifest = self.mutated()
        manifest["tagInventory"]["entries"] = manifest["tagInventory"]["entries"][1:]
        self.assert_manifest_error(manifest, "tag inventory")

    def test_refuses_untracked_active_kernel_tag(self) -> None:
        manifest = self.mutated()
        entry = next(row for row in manifest["tagInventory"]["entries"] if row["wireTag"] == "pqvcs/tag/v1")
        entry["wireTag"] = "pqvcs/untracked-placeholder/v1"
        self.assert_manifest_error(manifest, "active kernel DomainTag::ALL entry missing")

    def test_refuses_disabled_active_kernel_tag(self) -> None:
        manifest = self.mutated()
        entry = next(row for row in manifest["tagInventory"]["entries"] if row["wireTag"] == "pqvcs/tag/v1")
        entry["status"] = "disabled-reserved-refused"
        entry["readReplay"] = "disabled"
        manifest["tagInventory"]["statusCounts"]["enabled-local"] -= 1
        manifest["tagInventory"]["statusCounts"]["disabled-reserved-refused"] += 1
        self.assert_manifest_error(manifest, "active kernel DomainTag::ALL entry cannot be disabled/refused")

    def test_refuses_package_limit_rewrite(self) -> None:
        manifest = self.mutated()
        manifest["limits"]["packageDiscrepancy"]["candidateUnitBytes"] = 1_048_576
        self.assert_manifest_error(manifest, "candidate package ceiling")

    def test_refuses_freeze_claim(self) -> None:
        manifest = self.mutated()
        manifest["boundary"]["formatFreeze"] = True
        self.assert_manifest_error(manifest, "boundary.formatFreeze")

    def test_refuses_verification_command_rewrite(self) -> None:
        manifest = self.mutated()
        manifest["verification"]["PINS"] = "python -m unittest discover"
        self.assert_manifest_error(manifest, "PINS command")


if __name__ == "__main__":
    unittest.main()
