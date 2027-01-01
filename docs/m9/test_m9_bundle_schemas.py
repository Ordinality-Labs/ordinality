#!/usr/bin/env python3
"""Schema cases for resolution cache bundle CLI outputs and repair package handoff."""

from __future__ import annotations

import copy
import hashlib
import json
import unittest
from pathlib import Path

from docs.m9.test_m9_schemas import (
    HERE,
    REPAIR_PACKAGE_SCHEMA,
    REPO_ROOT,
    RESOLVE_SCHEMA,
    repair_package,
    resolve_envelope,
)
from scripts.validate_artifact_schemas import (
    load_json_strict,
    loads_json_strict,
    validate_instance,
    validate_metaschema,
)

RESOLUTION_CACHE_BUNDLE_SCHEMA = (
    HERE / "schemas" / "resolution-cache-bundle-v1.schema.json"
)
GOLDEN_VECTORS_DIR = (
    REPO_ROOT
    / "crates"
    / "pqvcs-kernel"
    / "vectors"
    / "resolution-cache-bundle"
)
BUNDLE_DIGEST_DOMAIN = b"pqvcs/resolution-cache-bundle/v1\x00"


def compute_canonical_bundle_digest(bundle: dict) -> str:
    """Independently compute the domain-separated canonical SHA-384 bundle digest."""
    canonical_entries = [
        {
            "key": entry["key"],
            "created_at": entry["created_at"],
            "kind": entry["kind"],
            "target": entry["target"],
            "path_hex": entry["path_hex"],
        }
        for entry in bundle["entries"]
    ]
    canonical_objects = [
        {
            "id": obj["id"],
            "bytes_hex": obj["bytes_hex"],
        }
        for obj in bundle["objects"]
    ]
    payload = {
        "schema": bundle["schema"],
        "entries": canonical_entries,
        "objects": canonical_objects,
    }
    encoded = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    digest_hex = hashlib.sha384(BUNDLE_DIGEST_DOMAIN + encoded).hexdigest()
    return f"sha384:{digest_hex}"


def compute_file_sha384(raw_bytes: bytes) -> str:
    """Compute raw SHA-384 digest over the serialized bundle file bytes."""
    return f"sha384:{hashlib.sha384(raw_bytes).hexdigest()}"


class ResolutionBundleSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.resolve_schema = load_json_strict(RESOLVE_SCHEMA)
        self.package_schema = load_json_strict(REPAIR_PACKAGE_SCHEMA)
        self.bundle_schema = load_json_strict(RESOLUTION_CACHE_BUNDLE_SCHEMA)

    def test_bundle_schema_is_valid_draft_2020_12(self) -> None:
        self.assertEqual(
            validate_metaschema(
                self.bundle_schema, source="resolution-cache-bundle-v1"
            ),
            [],
        )

    def test_golden_vectors_match_schema_and_dual_digests(self) -> None:
        manifest = load_json_strict(GOLDEN_VECTORS_DIR / "manifest.json")
        self.assertEqual(manifest["schema"], "pqvcs/resolution-cache-bundle/v1")
        vectors = manifest["vectors"]
        self.assertGreaterEqual(len(vectors), 2)

        seen_names: set[str] = set()
        seen_kinds: set[str] = set()
        saw_null_path_hex = False
        saw_non_null_path_hex = False

        for meta in vectors:
            seen_names.add(meta["name"])
            raw_bytes = (GOLDEN_VECTORS_DIR / meta["file"]).read_bytes()
            self.assertTrue(
                raw_bytes.endswith(b"\n"),
                f"{meta['file']} must end with a trailing LF",
            )
            bundle = loads_json_strict(raw_bytes.decode("utf-8"))
            self.assertEqual(
                validate_instance(bundle, self.bundle_schema),
                [],
                f"{meta['file']} failed schema validation",
            )

            self.assertEqual(len(bundle["entries"]), meta["entries"])
            self.assertEqual(len(bundle["objects"]), meta["objects"])

            # Verify ascending sort order on entries and objects.
            entry_keys = [e["key"] for e in bundle["entries"]]
            self.assertEqual(entry_keys, sorted(entry_keys))
            object_ids = [o["id"] for o in bundle["objects"]]
            self.assertEqual(object_ids, sorted(object_ids))

            for entry in bundle["entries"]:
                seen_kinds.add(entry["kind"])
                if entry["path_hex"] is None:
                    saw_null_path_hex = True
                else:
                    saw_non_null_path_hex = True

            # Independently verify canonical digest and raw file_sha384.
            computed_digest = compute_canonical_bundle_digest(bundle)
            computed_file_sha384 = compute_file_sha384(raw_bytes)
            self.assertEqual(computed_digest, bundle["digest"])
            self.assertEqual(computed_digest, meta["digest"])
            self.assertEqual(computed_file_sha384, meta["file_sha384"])
            self.assertNotEqual(computed_digest, computed_file_sha384)

        self.assertIn("empty", seen_names)
        self.assertIn("multi-entry", seen_names)
        self.assertTrue(
            {"absent", "file", "directory", "submodule"}.issubset(seen_kinds)
        )
        self.assertTrue(saw_null_path_hex)
        self.assertTrue(saw_non_null_path_hex)

    def test_bundle_schema_rejects_malformed_cases(self) -> None:
        base = load_json_strict(GOLDEN_VECTORS_DIR / "multi-entry.bundle.json")
        self.assertEqual(validate_instance(base, self.bundle_schema), [])

        # 1. Unknown top-level field.
        unknown_top = copy.deepcopy(base)
        unknown_top["extra"] = True
        self.assertTrue(validate_instance(unknown_top, self.bundle_schema))

        # 2. Unknown entry field.
        unknown_entry = copy.deepcopy(base)
        unknown_entry["entries"][0]["extra"] = 1
        self.assertTrue(validate_instance(unknown_entry, self.bundle_schema))

        # 3. Unknown object field.
        unknown_obj = copy.deepcopy(base)
        unknown_obj["objects"][0]["extra"] = "bad"
        self.assertTrue(validate_instance(unknown_obj, self.bundle_schema))

        # 4. Forbidden `conflict` kind.
        conflict_kind = copy.deepcopy(base)
        conflict_kind["entries"][0]["kind"] = "conflict"
        conflict_kind["entries"][0]["target"] = "sha384:" + "a" * 96
        self.assertTrue(validate_instance(conflict_kind, self.bundle_schema))

        # 5. Non-null target on `absent`.
        absent_non_null = copy.deepcopy(base)
        for entry in absent_non_null["entries"]:
            if entry["kind"] == "absent":
                entry["target"] = "sha384:" + "a" * 96
                break
        self.assertTrue(validate_instance(absent_non_null, self.bundle_schema))

        # 6. Null target on `file`.
        file_null_target = copy.deepcopy(base)
        for entry in file_null_target["entries"]:
            if entry["kind"] == "file":
                entry["target"] = None
                break
        self.assertTrue(validate_instance(file_null_target, self.bundle_schema))

        # 7. Uppercase hex in digest, key, target, path_hex, and bytes_hex.
        upper_digest = copy.deepcopy(base)
        upper_digest["digest"] = "sha384:" + "A" * 96
        self.assertTrue(validate_instance(upper_digest, self.bundle_schema))

        upper_key = copy.deepcopy(base)
        upper_key["entries"][0]["key"] = "A" * 96
        self.assertTrue(validate_instance(upper_key, self.bundle_schema))

        upper_target = copy.deepcopy(base)
        for entry in upper_target["entries"]:
            if entry["kind"] == "file":
                entry["target"] = "sha384:" + "B" * 96
                break
        self.assertTrue(validate_instance(upper_target, self.bundle_schema))

        upper_path_hex = copy.deepcopy(base)
        upper_path_hex["entries"][0]["path_hex"] = "ABCD"
        self.assertTrue(validate_instance(upper_path_hex, self.bundle_schema))

        upper_bytes_hex = copy.deepcopy(base)
        upper_bytes_hex["objects"][0]["bytes_hex"] = "AABB"
        self.assertTrue(validate_instance(upper_bytes_hex, self.bundle_schema))

        # 8. Oversized path_hex (> 8192 hex chars / 4096 bytes) and empty path_hex.
        long_path_hex = copy.deepcopy(base)
        long_path_hex["entries"][0]["path_hex"] = "aa" * 4097
        self.assertTrue(validate_instance(long_path_hex, self.bundle_schema))

        empty_path_hex = copy.deepcopy(base)
        empty_path_hex["entries"][0]["path_hex"] = ""
        self.assertTrue(validate_instance(empty_path_hex, self.bundle_schema))

    def test_resolve_cache_export_and_import_valid(self) -> None:
        export_doc = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "cache_export",
                "path": "/tmp/bundle.json",
                "bundle_schema": "pqvcs/resolution-cache-bundle/v1",
                "digest": "sha384:" + "a" * 96,
                "entries": 2,
                "objects": 3,
                "skipped": 0,
            }
        )
        import_doc = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "cache_import",
                "dry_run": False,
                "overwrite": True,
                "path": "/tmp/bundle.json",
                "bundle_schema": "pqvcs/resolution-cache-bundle/v1",
                "digest": "sha384:" + "b" * 96,
                "entries": 2,
                "imported": 2,
                "overwritten": 1,
                "skipped": 0,
                "expired": 0,
                "objects_staged": 3,
            }
        )
        self.assertEqual(validate_instance(export_doc, self.resolve_schema), [])
        self.assertEqual(validate_instance(import_doc, self.resolve_schema), [])

    def test_resolve_cache_bundle_rejects_bad_digest(self) -> None:
        bad_export = resolve_envelope(
            {
                "schema": "pqvcs/resolve/v1",
                "mode": "cache_export",
                "path": "/tmp/bundle.json",
                "bundle_schema": "pqvcs/resolution-cache-bundle/v1",
                "digest": "not-a-sha384",
                "entries": 0,
                "objects": 0,
                "skipped": 0,
            }
        )
        self.assertTrue(validate_instance(bad_export, self.resolve_schema))

    def test_repair_package_accepts_optional_resolution_bundle_sha384(self) -> None:
        base_pkg = repair_package()
        self.assertEqual(validate_instance(base_pkg, self.package_schema), [])

        with_bundle = copy.deepcopy(base_pkg)
        with_bundle["data"]["digests"]["resolution_bundle_sha384"] = (
            "sha384:" + "c" * 96
        )
        self.assertEqual(validate_instance(with_bundle, self.package_schema), [])

        bad_bundle = copy.deepcopy(base_pkg)
        bad_bundle["data"]["digests"]["resolution_bundle_sha384"] = "sha256:bad"
        self.assertTrue(validate_instance(bad_bundle, self.package_schema))


if __name__ == "__main__":
    unittest.main()
