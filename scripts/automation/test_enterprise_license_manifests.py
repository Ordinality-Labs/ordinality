"""Contract tests ensuring enterprise appliance crates declare LICENSE-COMMERCIAL, not Apache-2.0."""

from __future__ import annotations

import json
import os
import subprocess
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ROOT_MANIFEST = REPO_ROOT / "Cargo.toml"
COMMERCIAL_LICENSE_REL = "../../LICENSE-COMMERCIAL"

try:
    from scripts.automation import run_tests
except ModuleNotFoundError:
    import run_tests


def load_enterprise_crates(root_manifest: Path = ROOT_MANIFEST) -> list[str]:
    data = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
    licensing = data["workspace"]["metadata"]["ordinality"]["licensing"]
    crates = licensing["enterprise_crates"]
    assert isinstance(crates, list) and crates, "enterprise_crates must be a non-empty list"
    return [str(name) for name in crates]


class EnterpriseLicenseManifestContractTest(unittest.TestCase):
    def test_enterprise_crate_manifests_point_to_license_commercial_not_apache(self) -> None:
        enterprise_crates = load_enterprise_crates()
        for crate_name in enterprise_crates:
            manifest_path = REPO_ROOT / "crates" / crate_name / "Cargo.toml"
            self.assertTrue(manifest_path.is_file(), f"missing manifest: {manifest_path}")
            pkg = tomllib.loads(manifest_path.read_text(encoding="utf-8"))["package"]
            self.assertNotIn(
                "license",
                pkg,
                f"{crate_name} must not declare or inherit `license` (e.g. Apache-2.0)",
            )
            self.assertEqual(
                pkg.get("license-file"),
                COMMERCIAL_LICENSE_REL,
                f"{crate_name} must declare license-file = {COMMERCIAL_LICENSE_REL!r}",
            )
            resolved_license = (manifest_path.parent / COMMERCIAL_LICENSE_REL).resolve()
            self.assertTrue(
                resolved_license.is_file() and resolved_license.stat().st_size > 0,
                f"expected non-empty commercial license file at {resolved_license}",
            )

    def test_cargo_metadata_reports_commercial_license_file_and_no_apache_spdx(self) -> None:
        enterprise_crates = set(load_enterprise_crates())
        cached_path = os.environ.get(run_tests.CARGO_METADATA_ENV_VAR)
        if cached_path and Path(cached_path).is_file():
            metadata = json.loads(Path(cached_path).read_text(encoding="utf-8"))
        else:
            proc = subprocess.run(
                ["cargo", "metadata", "--no-deps", "--format-version", "1"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            metadata = json.loads(proc.stdout)

        packages = {pkg["name"]: pkg for pkg in metadata["packages"]}
        for crate_name in sorted(enterprise_crates):
            self.assertIn(crate_name, packages)
            pkg = packages[crate_name]
            self.assertIsNone(
                pkg.get("license"),
                f"cargo metadata must report license=null for enterprise crate {crate_name}",
            )
            license_file = pkg.get("license_file") or ""
            self.assertTrue(
                license_file.endswith("LICENSE-COMMERCIAL"),
                f"expected license_file ending in LICENSE-COMMERCIAL for {crate_name}, got {license_file!r}",
            )

    def test_automation_runner_selects_contract_test_for_enterprise_manifests(self) -> None:
        discovered = run_tests.discover_test_modules()
        for rel in (
            "Cargo.toml",
            "crates/pqvcs-hosted-service/Cargo.toml",
            "crates/pqvcs-m8-production-service/Cargo.toml",
        ):
            selected = run_tests.select_modules_for_paths([rel], discovered)
            self.assertIn("test_enterprise_license_manifests", selected, f"missing mapping for {rel}")


if __name__ == "__main__":
    unittest.main()
