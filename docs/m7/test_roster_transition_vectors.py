#!/usr/bin/env python3
"""Contract tests for the frozen M7 roster-transition vector corpus."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_roster_transition_vectors as generator  # noqa: E402
import roster_transition_reader as reader  # noqa: E402

ROOT = Path(__file__).with_name("roster-transition-vectors")


def load_manifest() -> dict:
    return json.loads((ROOT / "manifest.json").read_text())


def case_pins(manifest: dict, case: dict) -> dict:
    pins = copy.deepcopy(manifest["pins"])
    pins["policy"] = copy.deepcopy(case["policy"])
    pins["policySignerKeyIds"] = list(case["policySignerKeyIds"])
    pins["profiles"] = list(case.get("profiles", pins["profiles"]))
    return pins


class RosterTransitionVectorTests(unittest.TestCase):
    def test_corpus_is_frozen_and_nonempty(self) -> None:
        self.assertEqual(generator.write_corpus(check=True), 0)
        manifest = load_manifest()
        self.assertEqual(manifest["schema"], "pqvcs-m7-roster-transition-vectors/v1")
        self.assertGreaterEqual(len(manifest["cases"]), 12)
        statuses = [case["expect"]["status"] for case in manifest["cases"]]
        self.assertGreaterEqual(statuses.count("accept"), 3)
        self.assertGreaterEqual(statuses.count("reject"), 9)
        wire_table = json.loads((ROOT.parent / "roster-transition-wire-table.json").read_text())
        record = wire_table["records"]["rostertransition/v1"]
        self.assertEqual(wire_table["ownedTags"], ["pqvcs/rostertransition/v1\u0000"])
        self.assertEqual(record["vectorManifest"], "docs/m7/roster-transition-vectors/manifest.json")
        self.assertEqual(record["limits"]["transitionsPerVerificationPath"], 64)

    def test_transition_bytes_decode_and_reencode_canonically(self) -> None:
        manifest = load_manifest()
        for case in manifest["cases"]:
            with self.subTest(case=case["id"]):
                package_bytes = (ROOT / case["file"]).read_bytes()
                if case["expect"]["status"] != "accept":
                    continue
                package = reader.decode_package(package_bytes)
                self.assertEqual(reader.encode_transition(package["transition"]), package["payload"])
                self.assertEqual(reader.sha384(package["payload"]).hex(), reader.sha384(package["payload"]).hex())
                self.assertEqual(package["positions"]["payload"], 4)

    def test_accept_and_refusal_vectors_match_exactly(self) -> None:
        manifest = load_manifest()
        genesis_bytes = (ROOT / manifest["genesis"]["rosterFile"]).read_bytes()
        self.assertEqual(reader.sha384(genesis_bytes).hex(), manifest["genesis"]["rosterSha384"])
        states = {"genesis": reader.genesis_state(genesis_bytes, manifest["pins"])}
        accepts = 0
        rejects = 0
        for case in manifest["cases"]:
            with self.subTest(case=case["id"]):
                package_bytes = (ROOT / case["file"]).read_bytes()
                pins = case_pins(manifest, case)
                base_state = copy.deepcopy(states[case["base"]])
                base_state.update(copy.deepcopy(case.get("stateOverride", {})))
                try:
                    new_state = reader.verify_transition(
                        package_bytes,
                        base_state,
                        pins,
                        copy.deepcopy(case["facts"]),
                    )
                except reader.VectorError as exc:
                    rejects += 1
                    expected = case["expect"]
                    self.assertEqual(expected["status"], "reject")
                    self.assertEqual(exc.kind, expected["kind"])
                    self.assertEqual(exc.field, expected["field"])
                    self.assertEqual(exc.offset, expected["offset"])
                else:
                    accepts += 1
                    expected = case["expect"]
                    self.assertEqual(expected["status"], "accept")
                    self.assertEqual(new_state["transitionId"].hex(), expected["transitionId"])
                    self.assertEqual(new_state["rosterDigest"].hex(), expected["toRoster"])
                    self.assertEqual(reader.sha384(new_state["rosterBytes"]).hex(), expected["rosterSha384"])
                    states[case["id"]] = new_state
        self.assertEqual(accepts, 3)
        self.assertEqual(rejects, len(manifest["cases"]) - accepts)

    def test_positive_chain_and_default_profile_are_both_present(self) -> None:
        manifest = load_manifest()
        ids = [case["id"] for case in manifest["cases"]]
        self.assertEqual(ids[:3], ["accept-epoch-1", "accept-epoch-2", "accept-epoch-1-default-profile"])
        first, second, default = (ROOT / f"{name}.bin" for name in ids[:3])
        first_payload = reader.decode_package(first.read_bytes())["payload"]
        second_payload = reader.decode_package(second.read_bytes())["payload"]
        default_payload = reader.decode_package(default.read_bytes())["payload"]
        self.assertNotEqual(reader.sha384(first_payload), reader.sha384(second_payload))
        self.assertNotEqual(reader.sha384(first_payload), reader.sha384(default_payload))
        strict = reader.decode_package(first.read_bytes())["transition"]["header"]
        composite = reader.decode_package(default.read_bytes())["transition"]["header"]
        self.assertEqual(strict["profile"], "strict")
        self.assertEqual(composite["profile"], "default")


if __name__ == "__main__":
    unittest.main()
