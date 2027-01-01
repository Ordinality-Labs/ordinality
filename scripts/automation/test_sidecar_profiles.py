#!/usr/bin/env python3
"""Contract tests for standalone sidecar Cargo profiles and release ELF strip checks."""

from __future__ import annotations

import pathlib
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


class SidecarProfilesContractTests(unittest.TestCase):
    def test_sidecar_manifests_match_root_cargo_profiles(self) -> None:
        sidecar_manifests = (
            ROOT / "sidecars" / "ord-mcp" / "Cargo.toml",
            ROOT / "sidecars" / "ord-tui" / "Cargo.toml",
            ROOT / "sidecars" / "sentry-telemetry" / "Cargo.toml",
        )
        for manifest in sidecar_manifests:
            with self.subTest(manifest=str(manifest.relative_to(ROOT))):
                profiles = tomllib.loads(manifest.read_text(encoding="utf-8")).get("profile", {})

                dev = profiles.get("dev", {})
                self.assertEqual(dev.get("debug"), 0)
                self.assertEqual(dev.get("strip"), "symbols")
                self.assertEqual(dev.get("codegen-units"), 16)
                self.assertIs(dev.get("debug-assertions"), True)
                self.assertIs(dev.get("overflow-checks"), True)
                self.assertEqual(dev.get("build-override", {}).get("codegen-units"), 16)
                self.assertEqual(dev.get("package", {}).get("*", {}).get("debug"), 0)

                dev_debug = profiles.get("dev-debug", {})
                self.assertEqual(dev_debug.get("inherits"), "dev")
                self.assertEqual(dev_debug.get("debug"), "line-tables-only")
                self.assertEqual(dev_debug.get("strip"), "none")

                test = profiles.get("test", {})
                self.assertEqual(test.get("debug"), 0)
                self.assertEqual(test.get("strip"), "symbols")
                self.assertEqual(test.get("codegen-units"), 16)
                self.assertEqual(test.get("build-override", {}).get("codegen-units"), 16)

                test_debug = profiles.get("test-debug", {})
                self.assertEqual(test_debug.get("inherits"), "test")
                self.assertEqual(test_debug.get("debug"), "line-tables-only")
                self.assertEqual(test_debug.get("strip"), "none")

                release = profiles.get("release", {})
                self.assertEqual(release.get("strip"), "symbols")
                self.assertEqual(release.get("lto"), "thin")
                self.assertEqual(release.get("codegen-units"), 1)

    def test_release_and_preview_workflows_verify_sidecar_elf_stripping(self) -> None:
        workflows = (
            ROOT / ".github" / "workflows" / "preview-release.yml",
            ROOT / ".github" / "workflows" / "release.yml",
        )
        for workflow in workflows:
            with self.subTest(workflow=workflow.name):
                text = workflow.read_text(encoding="utf-8")
                self.assertIn("sidecars/ord-tui/target/${TARGET}/release/ord-tui", text)
                self.assertIn("sidecars/ord-mcp/target/${TARGET}/release/ord-mcp", text)


if __name__ == "__main__":
    unittest.main()
