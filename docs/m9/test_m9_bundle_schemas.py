#!/usr/bin/env python3
"""Schema cases for resolution cache bundle CLI outputs and repair package handoff."""

from __future__ import annotations

import copy
import unittest
from pathlib import Path

from docs.m9.test_m9_schemas import (
    REPAIR_PACKAGE_SCHEMA,
    RESOLVE_SCHEMA,
    repair_package,
    resolve_envelope,
)
from scripts.validate_artifact_schemas import load_json_strict, validate_instance


class ResolutionBundleSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.resolve_schema = load_json_strict(RESOLVE_SCHEMA)
        self.package_schema = load_json_strict(REPAIR_PACKAGE_SCHEMA)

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
