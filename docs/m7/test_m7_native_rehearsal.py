#!/usr/bin/env python3
"""Contract checks for the M7-3.5 native Linux rehearsal harness."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HARNESS_PATH = REPO / "scripts" / "m7-native-rehearsal.py"
MANIFEST_PATH = REPO / "docs" / "m7" / "qualification-case-manifest.json"

spec = importlib.util.spec_from_file_location("m7_native_rehearsal", HARNESS_PATH)
if spec is None or spec.loader is None:
    raise RuntimeError("cannot load scripts/m7-native-rehearsal.py")
harness = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = harness
spec.loader.exec_module(harness)


class NativeRehearsalContractTests(unittest.TestCase):
    def test_harness_is_valid_lf_python(self) -> None:
        data = HARNESS_PATH.read_bytes()
        self.assertNotIn(b"\r\n", data)
        self.assertTrue(data.endswith(b"\n"))
        compile(data, str(HARNESS_PATH), "exec")

    def test_registered_cases_match_the_frozen_manifest(self) -> None:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        manifest_cases = {case["caseId"]: case for case in manifest["cases"] if case["suite"] == "native"}
        cases = harness.rehearsal_cases("python3 scripts/m7-offline.py run", Path("/tmp/unused-m7-native-archive"))
        self.assertEqual([case.case_id for case in cases], list(manifest_cases))
        for case in cases:
            manifest_case = manifest_cases[case.case_id]
            self.assertEqual(case.title, manifest_case["title"])
            self.assertEqual(list(case.assertions), [assertion["id"] for assertion in manifest_case["assertions"]])

    def test_targeted_rehearsal_commands_are_exact(self) -> None:
        cases = {case.case_id: case for case in harness.rehearsal_cases("runner", Path("/tmp/unused-m7-native-archive"))}
        first_commands = [step.argv for step in cases["M7Q-NATIVE-001"].steps]
        self.assertEqual(first_commands[0][-2:], (str(harness.ROOT / "scripts" / "m7-offline.py"), "probe"))
        self.assertTrue(any("m5-demo-contract.sh" in argv[1] for argv in first_commands))
        self.assertTrue(any("m6-local-baseline.sh" in argv[1] for argv in first_commands))

        filters = {
            step.step_id: step.argv[-3]
            for case in cases.values()
            for step in case.steps
            if step.argv[:2] == ("cargo", "test")
        }
        self.assertEqual(filters["hosted-disabled-unenrolled-cli"], "hosted_disable_sync_preserves_local_cli_and_offline_proof_verification")
        self.assertEqual(filters["m6-complete-exit-journey"], "m6_journey_complete_exit_path_rehearsal")
        self.assertEqual(filters["m6-pilot-walkthrough"], "m6_pilot_internal_synthetic_walkthrough_records_g2_evidence")
        self.assertEqual(filters["m7-protected-service-journey"], "protected_agent_journey_across_two_roster_rotation_cuts")
        self.assertEqual(filters["m7-exit-cutoff-restart-drill"], "m7exit_cutoff_before_expiry_exit_drill")
        self.assertEqual(filters["m6-export-replay-matrix"], "m6_export_")

    def test_linux_only_boundary_is_explicit(self) -> None:
        text = HARNESS_PATH.read_text(encoding="utf-8")
        self.assertIn("native Linux", text)
        self.assertIn("ERR_M7_NATIVE_REHEARSAL_PLATFORM", text)
        self.assertIn("synthetic local fixtures only", text)
        self.assertIn("no G1 external tenant data", text)
        self.assertIn("no G2 approval claim", text)


if __name__ == "__main__":
    unittest.main()
