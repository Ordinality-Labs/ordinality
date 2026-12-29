#!/usr/bin/env python3
"""Unit tests for scripts/check-feature-parity.py and scripts/check_feature_parity.py."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import check_feature_parity as CHECKER

ROOT = Path(__file__).resolve().parent.parent


class CheckFeatureParityTests(unittest.TestCase):
    def test_parse_cargo_tree_features_handles_dedupe_and_empty_features(self) -> None:
        sample = "\n".join(
            [
                "pqvcs-cli-core v0.1.0 (/repo/crates/pqvcs-cli-core)\tdefault,mldsa-context",
                "libc v0.2.191\tdefault,std",
                "libc v0.2.191\tdefault,std (*)",
                "serde_core v1.0.230\tstd",
                "serde_core v1.0.230\tresult,std (*)",
                "cfg-if v1.0.4\t",
                "cfg-if v1.0.4\t (*)",
            ]
        )
        parsed = CHECKER.parse_cargo_tree_features(sample)
        self.assertEqual(parsed["pqvcs-cli-core v0.1.0"], {"default", "mldsa-context"})
        self.assertEqual(parsed["libc v0.2.191"], {"default", "std"})
        self.assertEqual(parsed["serde_core v1.0.230"], {"result", "std"})
        self.assertEqual(parsed["cfg-if v1.0.4"], set())

    def test_find_feature_drops_flags_external_drops_and_ignores_workspace_members(self) -> None:
        workspace_features = {
            "pqvcs-kernel v0.1.0": {"default", "mldsa-context", "storage"},
            "libc v0.2.191": {"default", "std"},
            "serde_core v1.0.230": {"result", "std"},
            "hex v0.4.3": {"alloc", "default", "std"},
        }
        package_features_by_member = {
            "pqvcs-sign": {
                "pqvcs-kernel v0.1.0": {"mldsa-context"},
                "libc v0.2.191": set(),
                "hex v0.4.3": {"alloc", "default", "std"},
            },
            "pqvcs-wire": {
                "serde_core v1.0.230": {"std"},
            },
            "pqvcs-cli": {
                "libc v0.2.191": {"default", "std"},
                "serde_core v1.0.230": {"result", "std"},
            },
        }
        workspace_members = {"pqvcs-kernel", "pqvcs-sign", "pqvcs-wire", "pqvcs-cli"}
        drops = CHECKER.find_feature_drops(
            workspace_features,
            package_features_by_member,
            workspace_members,
        )
        self.assertEqual(len(drops), 2)
        self.assertEqual(drops[0].member, "pqvcs-sign")
        self.assertEqual(drops[0].dependency, "libc v0.2.191")
        self.assertEqual(drops[0].missing_features, ("default", "std"))
        self.assertEqual(drops[1].member, "pqvcs-wire")
        self.assertEqual(drops[1].dependency, "serde_core v1.0.230")
        self.assertEqual(drops[1].missing_features, ("result",))

    def test_find_feature_drops_passes_when_all_external_features_match(self) -> None:
        workspace_features = {
            "libc v0.2.191": {"default", "std"},
            "serde_core v1.0.230": {"result", "std"},
        }
        package_features_by_member = {
            "pqvcs-cli-core": {"libc v0.2.191": {"default", "std"}},
            "pqvcs-wire": {"serde_core v1.0.230": {"result", "std"}},
        }
        drops = CHECKER.find_feature_drops(
            workspace_features,
            package_features_by_member,
            {"pqvcs-cli-core", "pqvcs-wire"},
        )
        self.assertEqual(drops, [])

    def test_extract_workspace_members_from_metadata(self) -> None:
        metadata = {
            "workspace_members": ["path+file:///repo/crates/b#0.1.0", "path+file:///repo/crates/a#0.1.0"],
            "packages": [
                {"id": "path+file:///repo/crates/b#0.1.0", "name": "crate-b"},
                {"id": "path+file:///repo/crates/a#0.1.0", "name": "crate-a"},
                {"id": "registry+https://crates.io#libc@0.2.191", "name": "libc"},
            ],
        }
        self.assertEqual(
            CHECKER.extract_workspace_members_from_metadata(metadata),
            ["crate-a", "crate-b"],
        )

    def test_main_returns_nonzero_on_feature_drop_and_zero_on_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = Path(tmp) / "meta.json"
            meta_path.write_text(
                json.dumps(
                    {
                        "workspace_members": ["id-a"],
                        "packages": [{"id": "id-a", "name": "crate-a"}],
                    }
                ),
                encoding="utf-8",
            )

            def fake_resolve(_root: Path, selection: list[str], *, offline: bool) -> dict[str, set[str]]:
                if selection == ["--workspace"]:
                    return {"serde_core v1.0.230": {"result", "std"}}
                return {"serde_core v1.0.230": {"std"}}

            stderr = io.StringIO()
            with (
                mock.patch.object(CHECKER, "resolve_tree_features", side_effect=fake_resolve),
                contextlib.redirect_stderr(stderr),
            ):
                rc = CHECKER.main(["--metadata-path", str(meta_path), "--jobs", "1"])
            self.assertEqual(rc, 1)
            self.assertIn("crate-a", stderr.getvalue())
            self.assertIn("serde_core v1.0.230", stderr.getvalue())
            self.assertIn("[result]", stderr.getvalue())

            stdout = io.StringIO()
            with (
                mock.patch.object(
                    CHECKER,
                    "resolve_tree_features",
                    return_value={"serde_core v1.0.230": {"result", "std"}},
                ),
                contextlib.redirect_stdout(stdout),
            ):
                rc_ok = CHECKER.main(["--metadata-path", str(meta_path), "--jobs", "1"])
            self.assertEqual(rc_ok, 0)
            self.assertIn("Workspace feature parity check passed", stdout.getvalue())

    def test_check_sh_invokes_feature_parity_guard_in_ci_static(self) -> None:
        for script_name in ("check.sh", "check.ps1"):
            script_text = (ROOT / "scripts" / script_name).read_text(encoding="utf-8")
            self.assertIn("scripts/check-feature-parity.py", script_text, script_name)
            self.assertIn("scripts/test_check_feature_parity.py", script_text, script_name)


if __name__ == "__main__":
    unittest.main()
