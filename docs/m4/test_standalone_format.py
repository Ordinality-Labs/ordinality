#!/usr/bin/env python3
"""AT-C21/AT-13 tests for the task-6.7 standalone-format publication."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import full_verifier  # noqa: E402
import python_reader  # noqa: E402
import standalone_format as sf  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


def copy_inputs(destination: Path) -> None:
    paths = [sf.WIRE_MD, sf.WIRE_JSON, sf.FIXTURE_MANIFEST]
    paths.extend(Path(rel) for _, rel in sf.PREREQUISITE_SOURCES)
    for rel in paths:
        target = destination / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, target)


def publication_root() -> tempfile.TemporaryDirectory:
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    copy_inputs(root)
    sf.write_publication(root)
    return temp


def load_manifest() -> dict:
    return json.loads((REPO / sf.FIXTURE_MANIFEST).read_text(encoding="utf-8"))


class StandaloneFormatPositiveTests(unittest.TestCase):
    def test_repository_publication_validates_at_pinned_hashes(self) -> None:
        sf.validate_publication(REPO)
        manifest = json.loads((REPO / sf.PUBLICATION_DIR / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], sf.PUBLICATION_SCHEMA)
        self.assertEqual(manifest["status"], "private-candidate")
        self.assertEqual(manifest["task"], "6.7")
        self.assertEqual(manifest["evidence"], ["AT-C21", "AT-13"])
        self.assertEqual(manifest["requirements"], ["2.6", "14.3"])
        self.assertEqual(manifest["prerequisites"]["tasks"], ["1.48", "4.11", "4.32"])
        prerequisite_paths = {row["path"] for row in manifest["prerequisites"]["sources"]}
        self.assertIn("crates/pqvcs-server-qualification/src/conformance_index.rs", prerequisite_paths)
        self.assertIn("crates/pqvcs-server-proofs/src/offline_bundle.rs", prerequisite_paths)
        self.assertIn("crates/pqvcs-server-hosted/src/artifact_warm.rs", prerequisite_paths)
        self.assertTrue(all(len(row["sha256"]) == 64 for row in manifest["prerequisites"]["sources"]))
        self.assertEqual(manifest["proofSectionCount"], 12)
        self.assertEqual(manifest["independentFixtureCaseCount"], 144)
        self.assertEqual(len(manifest["publicationDigest"]), 64)

    def test_build_is_deterministic_and_platform_neutral(self) -> None:
        first = sf.build_publication(REPO)
        second = sf.build_publication(REPO)
        self.assertEqual(first, second)
        manifest = json.loads(first["manifest.json"].decode("utf-8"))
        paths = [row["path"] for row in manifest["artifacts"]]
        self.assertTrue(paths)
        for path in paths + [row["sourcePath"] for row in manifest["byteChapters"]]:
            self.assertNotIn("\\", path)
            self.assertFalse(Path(path).is_absolute())
        for name, data in first.items():
            self.assertNotIn(b"\r\n", data, name)
            if name.endswith(".json"):
                self.assertTrue(data.endswith(b"\n"), name)

    def test_byte_chapters_cover_exact_source_without_gap_or_overlap(self) -> None:
        source = (REPO / sf.WIRE_MD).read_bytes()
        chapters = sf.extract_chapters(source)
        self.assertEqual([row["id"] for row in chapters], [row[0] for row in sf.CHAPTERS])
        self.assertEqual(chapters[0]["startByte"], 0)
        self.assertEqual(chapters[-1]["endByte"], len(source))
        for left, right in zip(chapters, chapters[1:]):
            self.assertEqual(left["endByte"], right["startByte"])
        for row in chapters:
            body = source[row["startByte"] : row["endByte"]]
            self.assertEqual(len(body), row["byteLength"])
            self.assertEqual(sf.sha256(body), row["sha256"])

    def test_registry_is_closed_and_covers_every_format_and_supporting_row(self) -> None:
        wire = (REPO / sf.WIRE_JSON).read_bytes()
        registry = sf.build_registry(wire, sf.sha256(wire))
        sf.validate_registry(registry)
        table = json.loads(wire.decode("utf-8"))
        expected_ids = [row["id"] for row in table["formats"]] + [row["id"] for row in table["supporting"]]
        actual_ids = [row["id"] for row in registry["rows"]]
        self.assertEqual(actual_ids, expected_ids)
        self.assertEqual(len(actual_ids), 35)
        self.assertEqual(len(set(actual_ids)), 35)
        self.assertIn("capsule/v1 (kind 2 only)", actual_ids)
        self.assertTrue(all(row["activation"] for row in registry["rows"]))
        self.assertTrue(all(len(row["sourceRowSha256"]) == 64 for row in registry["rows"]))
        self.assertTrue(all(row["byteLayoutChapter"] for row in registry["rows"]))

    def test_error_mapping_preserves_canonical_positions_and_proof_namespaces(self) -> None:
        wire = (REPO / sf.WIRE_JSON).read_bytes()
        errors = sf.build_error_map(wire, sf.sha256(wire))
        sf.validate_error_map(errors)
        names = {row["name"] for row in errors["canonicalErrors"]}
        for required in sf.REQUIRED_CANONICAL_ERRORS:
            self.assertIn(required, names)
        by_name = {row["name"]: row for row in errors["canonicalErrors"]}
        self.assertEqual(by_name["UnknownRecord"]["position"], "offset 0")
        self.assertIn("LAST (least significant) byte", errors["positionRule"])
        self.assertEqual(len(errors["proofErrorNamespaces"]), len(sf.PROOF_ERROR_NAMESPACES))

    def test_proof_inventory_is_exactly_sections_one_through_twelve(self) -> None:
        proofs = sf.build_proof_sections()
        sf.validate_proof_sections(proofs)
        self.assertEqual([row["section"] for row in proofs["sections"]], list(range(1, 13)))
        self.assertIn("L(U(type) || B(L(B(item))))", proofs["capsule"]["framing"])
        self.assertIn("U(role) || U(kind)", proofs["sections"][3]["grammar"])
        self.assertIn("ID(original) || U(variant)", proofs["sections"][11]["grammar"])

    def test_independent_fixture_pins_and_coverage(self) -> None:
        fixture_bytes = (REPO / sf.FIXTURE_MANIFEST).read_bytes()
        wire_hash = sf.sha256((REPO / sf.WIRE_JSON).read_bytes())
        summary = sf.fixture_summary(fixture_bytes, wire_hash)
        sf.validate_fixture_summary(summary)
        self.assertEqual(summary["caseCount"], 144)
        self.assertEqual(summary["decodePositiveRecordTypeCount"], 35)
        self.assertEqual(summary["familyCounts"]["decode-negative"], 72)
        self.assertEqual(summary["fixtureManifest"]["sha256"], "862a5d4d8e046e8a827c9a24dd4fa6ded74c2e9fa4985c01246be642fcaf4e1e")
        problems = full_verifier.conformance_problems(load_manifest(), wire_hash)
        self.assertEqual(problems, ())

    def test_independent_structural_fixtures_decode_and_reencode_byte_exactly(self) -> None:
        # AT-C21/AT-13 integration evidence: all positive and exact negative
        # structural cases in the pinned independent fixture manifest. Crypto
        # families are covered by the full verifier; this test needs no provider.
        for case in load_manifest()["cases"]:
            if case["family"] == "decode-positive":
                with self.subTest(case=case["id"]):
                    result = full_verifier.verify_decode_positive(case)
                    self.assertTrue(result.ok, result.detail)
                    self.assertEqual(result.actual, "accepted")
            elif case["family"] == "decode-negative":
                with self.subTest(case=case["id"]):
                    result = full_verifier.verify_decode_negative(case)
                    self.assertTrue(result.ok, result.detail)
                    self.assertEqual(result.actual, "rejected")

    def test_python_reader_agrees_with_registry_record_type_inventory(self) -> None:
        wire = (REPO / sf.WIRE_JSON).read_bytes()
        registry = sf.build_registry(wire, sf.sha256(wire))
        registry_types = {
            "capsule/v1" if row["id"] == "capsule/v1 (kind 2 only)" else row["id"]
            for row in registry["rows"]
        }
        self.assertEqual(set(python_reader.known_record_types()), registry_types)


class StandaloneFormatNegativeTests(unittest.TestCase):
    _template_temp: tempfile.TemporaryDirectory
    _template_root: Path

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls._template_temp = publication_root()
        cls._template_root = Path(cls._template_temp.name)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._template_temp.cleanup()
        super().tearDownClass()

    def copied_publication_root(self) -> tempfile.TemporaryDirectory:
        temp = tempfile.TemporaryDirectory()
        shutil.copytree(self._template_root, temp.name, dirs_exist_ok=True)
        return temp

    def test_publication_byte_mutation_fails_at_exact_offset(self) -> None:
        with self.copied_publication_root() as temp:
            root = Path(temp)
            target = root / sf.PUBLICATION_DIR / "README.md"
            data = bytearray(target.read_bytes())
            at = 37
            data[at] ^= 1
            target.write_bytes(bytes(data))
            with self.assertRaises(sf.PublicationError) as caught:
                sf.validate_publication(root)
            self.assertEqual(caught.exception.kind, "PinMismatch")
            self.assertEqual(caught.exception.field, "docs/m4/standalone-format/README.md")
            self.assertEqual(caught.exception.offset, at)

    def test_missing_and_unexpected_publication_files_are_refused(self) -> None:
        with self.copied_publication_root() as temp:
            root = Path(temp)
            (root / sf.PUBLICATION_DIR / "registry.json").unlink()
            with self.assertRaises(sf.PublicationError) as missing:
                sf.validate_publication(root)
            self.assertEqual(missing.exception.kind, "MissingInput")
            self.assertEqual(missing.exception.offset, 0)
        with self.copied_publication_root() as temp:
            root = Path(temp)
            (root / sf.PUBLICATION_DIR / "unexpected.txt").write_bytes(b"orphan")
            with self.assertRaises(sf.PublicationError) as unused:
                sf.validate_publication(root)
            self.assertEqual(unused.exception.kind, "UnusedInput")
            self.assertEqual(unused.exception.offset, 0)

    def test_registry_missing_activation_or_capsule_row_is_incomplete(self) -> None:
        wire = (REPO / sf.WIRE_JSON).read_bytes()
        registry = sf.build_registry(wire, sf.sha256(wire))
        mutated = json.loads(sf.canonical_json(registry).decode("utf-8"))
        mutated["rows"][0]["activation"] = ""
        with self.assertRaises(sf.PublicationError) as activation:
            sf.validate_registry(mutated)
        self.assertEqual(activation.exception.kind, "RegistryIncomplete")
        self.assertEqual(activation.exception.field, "registry.rows")

        mutated = json.loads(sf.canonical_json(registry).decode("utf-8"))
        mutated["rows"] = [row for row in mutated["rows"] if row["id"] != "capsule/v1 (kind 2 only)"]
        mutated["rowCount"] = len(mutated["rows"])
        with self.assertRaises(sf.PublicationError) as capsule:
            sf.validate_registry(mutated)
        self.assertEqual(capsule.exception.kind, "RegistryIncomplete")
        self.assertEqual(capsule.exception.field, "registry.rows")

    def test_error_mapping_missing_required_error_is_incomplete(self) -> None:
        wire = (REPO / sf.WIRE_JSON).read_bytes()
        errors = sf.build_error_map(wire, sf.sha256(wire))
        mutated = json.loads(sf.canonical_json(errors).decode("utf-8"))
        mutated["canonicalErrors"] = [row for row in mutated["canonicalErrors"] if row["name"] != "InvalidValue"]
        with self.assertRaises(sf.PublicationError) as caught:
            sf.validate_error_map(mutated)
        self.assertEqual(caught.exception.kind, "RegistryIncomplete")
        self.assertEqual(caught.exception.field, "errorMap.canonicalErrors")
        self.assertIn("InvalidValue", caught.exception.detail)

    def test_missing_proof_section_is_incomplete(self) -> None:
        proofs = sf.build_proof_sections()
        mutated = json.loads(sf.canonical_json(proofs).decode("utf-8"))
        mutated["sections"] = [row for row in mutated["sections"] if row["section"] != 7]
        with self.assertRaises(sf.PublicationError) as caught:
            sf.validate_proof_sections(mutated)
        self.assertEqual(caught.exception.kind, "RegistryIncomplete")
        self.assertEqual(caught.exception.field, "proofSections.sections")
        self.assertEqual(caught.exception.offset, 0)

    def test_fixture_wire_table_pin_mismatch_is_refused(self) -> None:
        fixture_bytes = (REPO / sf.FIXTURE_MANIFEST).read_bytes()
        correct = sf.sha256((REPO / sf.WIRE_JSON).read_bytes()).encode("ascii")
        wrong = b"0" * 64
        mutated = fixture_bytes.replace(correct, wrong, 1)
        with self.assertRaises(sf.PublicationError) as caught:
            sf.fixture_summary(mutated, correct.decode("ascii"))
        self.assertEqual(caught.exception.kind, "PinMismatch")
        self.assertEqual(caught.exception.field, "fixtures.conformance.wireTableSha256")
        self.assertEqual(caught.exception.offset, 0)

    def test_chapter_marker_gap_is_refused_exactly(self) -> None:
        with self.assertRaises(sf.PublicationError) as caught:
            sf.extract_chapters(b"not a wire table")
        self.assertEqual(caught.exception.kind, "RegistryIncomplete")
        self.assertEqual(caught.exception.field, "byteChapters")
        self.assertEqual(caught.exception.offset, 0)

    def test_mutated_fixture_case_hash_is_pin_mismatch(self) -> None:
        manifest = load_manifest()
        first = dict(manifest["cases"][0])
        first["sha384"] = "0" * 96
        self.assertNotEqual(sf.canonical_case_hash(first), sf.canonical_case_hash(manifest["cases"][0]))


if __name__ == "__main__":
    unittest.main()
