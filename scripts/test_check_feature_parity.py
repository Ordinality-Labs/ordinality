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

    def test_find_unforwarded_internal_defaults_rejects_missing_forwarding(self) -> None:
        metadata = {
            "workspace_members": [
                "path+file:///repo/crates/pqvcs-kernel#0.1.0",
                "path+file:///repo/crates/pqvcs-new-crate#0.1.0",
                "path+file:///repo/crates/pqvcs-ok-crate#0.1.0",
                "path+file:///repo/crates/pqvcs-opt-crate#0.1.0",
                "path+file:///repo/crates/pqvcs-explicit-crate#0.1.0",
                "path+file:///repo/crates/pqvcs-dev-only#0.1.0",
                "path+file:///repo/crates/pqvcs-no-default#0.1.0",
            ],
            "packages": [
                {
                    "id": "path+file:///repo/crates/pqvcs-kernel#0.1.0",
                    "name": "pqvcs-kernel",
                    "features": {"default": ["mldsa-context"], "mldsa-context": []},
                    "dependencies": [],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-no-default#0.1.0",
                    "name": "pqvcs-no-default",
                    "features": {},
                    "dependencies": [],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-new-crate#0.1.0",
                    "name": "pqvcs-new-crate",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": None,
                            "uses_default_features": False,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-no-default",
                            "source": None,
                            "kind": None,
                            "uses_default_features": False,
                            "features": [],
                        },
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-ok-crate#0.1.0",
                    "name": "pqvcs-ok-crate",
                    "features": {
                        "default": ["mldsa-context", "pqvcs-kernel/default"],
                        "mldsa-context": ["pqvcs-kernel/mldsa-context"],
                    },
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": None,
                            "uses_default_features": False,
                            "features": [],
                        }
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-opt-crate#0.1.0",
                    "name": "pqvcs-opt-crate",
                    "features": {"default": ["pqvcs-kernel?/default"]},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": None,
                            "optional": True,
                            "uses_default_features": False,
                            "features": [],
                        }
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-explicit-crate#0.1.0",
                    "name": "pqvcs-explicit-crate",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": None,
                            "uses_default_features": False,
                            "features": ["default"],
                        }
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-dev-only#0.1.0",
                    "name": "pqvcs-dev-only",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": False,
                            "features": ["default"],
                        }
                    ],
                },
            ],
        }
        violations = CHECKER.find_unforwarded_internal_defaults(metadata)
        self.assertEqual(
            violations,
            [
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-new-crate",
                    dependency="pqvcs-kernel",
                    dep_key="pqvcs-kernel",
                )
            ],
        )
        self.assertIn("pqvcs-new-crate", violations[0].format_error())
        self.assertIn("pqvcs-kernel/default", violations[0].format_error())

    def test_find_unforwarded_internal_defaults_rejects_internal_dev_dependency_split(self) -> None:
        metadata = {
            "workspace_members": [
                "path+file:///repo/crates/pqvcs-kernel#0.1.0",
                "path+file:///repo/crates/pqvcs-support-with-default#0.1.0",
                "path+file:///repo/crates/pqvcs-support-no-default#0.1.0",
                "path+file:///repo/crates/pqvcs-consumer-bad#0.1.0",
                "path+file:///repo/crates/pqvcs-consumer-explicit#0.1.0",
            ],
            "packages": [
                {
                    "id": "path+file:///repo/crates/pqvcs-kernel#0.1.0",
                    "name": "pqvcs-kernel",
                    "features": {"default": ["mldsa-context"], "mldsa-context": []},
                    "dependencies": [],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-support-with-default#0.1.0",
                    "name": "pqvcs-support-with-default",
                    "features": {"default": ["mldsa-context"], "mldsa-context": []},
                    "dependencies": [],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-support-no-default#0.1.0",
                    "name": "pqvcs-support-no-default",
                    "features": {},
                    "dependencies": [],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-consumer-bad#0.1.0",
                    "name": "pqvcs-consumer-bad",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-support-with-default",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": False,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-support-no-default",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": False,
                            "features": [],
                        },
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-consumer-explicit#0.1.0",
                    "name": "pqvcs-consumer-explicit",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": False,
                            "features": ["default"],
                        }
                    ],
                },
            ],
        }
        violations = CHECKER.find_unforwarded_internal_defaults(metadata)
        self.assertEqual(
            violations,
            [
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-consumer-bad",
                    dependency="pqvcs-support-with-default",
                    dep_key="pqvcs-support-with-default",
                    kind="dev",
                )
            ],
        )
        self.assertIn("pqvcs-consumer-bad", violations[0].format_error())
        self.assertIn("pqvcs-support-with-default", violations[0].format_error())
        self.assertIn("dev-dependency", violations[0].format_error())

    def test_find_unforwarded_internal_defaults_exempts_dev_only_crate_without_default(self) -> None:
        metadata = {
            "workspace_members": [
                "path+file:///repo/crates/pqvcs-kernel#0.1.0",
                "path+file:///repo/crates/pqvcs-dev-support#0.1.0",
                "path+file:///repo/crates/pqvcs-dev-support-with-default#0.1.0",
                "path+file:///repo/crates/pqvcs-mixed-support#0.1.0",
                "path+file:///repo/crates/pqvcs-consumer#0.1.0",
            ],
            "packages": [
                {
                    "id": "path+file:///repo/crates/pqvcs-kernel#0.1.0",
                    "name": "pqvcs-kernel",
                    "features": {"default": ["mldsa-context"], "mldsa-context": []},
                    "dependencies": [],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-dev-support#0.1.0",
                    "name": "pqvcs-dev-support",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": None,
                            "uses_default_features": False,
                            "features": [],
                        }
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-dev-support-with-default#0.1.0",
                    "name": "pqvcs-dev-support-with-default",
                    "features": {"default": []},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": None,
                            "uses_default_features": False,
                            "features": [],
                        }
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-mixed-support#0.1.0",
                    "name": "pqvcs-mixed-support",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel",
                            "source": None,
                            "kind": None,
                            "uses_default_features": False,
                            "features": [],
                        }
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-consumer#0.1.0",
                    "name": "pqvcs-consumer",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-dev-support",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": True,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-dev-support-with-default",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": True,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-mixed-support",
                            "source": None,
                            "kind": None,
                            "uses_default_features": True,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-mixed-support",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": True,
                            "features": [],
                        },
                    ],
                },
            ],
        }
        violations = CHECKER.find_unforwarded_internal_defaults(metadata)
        self.assertEqual(
            violations,
            [
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-dev-support-with-default",
                    dependency="pqvcs-kernel",
                    dep_key="pqvcs-kernel",
                ),
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-mixed-support",
                    dependency="pqvcs-kernel",
                    dep_key="pqvcs-kernel",
                ),
            ],
        )
        # Filtering to the dev-only crate alone still preserves the workspace-wide exemption.
        self.assertEqual(
            CHECKER.find_unforwarded_internal_defaults(metadata, packages=["pqvcs-dev-support"]),
            [],
        )

    def test_main_internal_forwarding_only_rejects_unforwarded_crate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = Path(tmp) / "meta.json"
            meta_path.write_text(
                json.dumps(
                    {
                        "workspace_members": ["id-kernel", "id-bad"],
                        "packages": [
                            {
                                "id": "id-kernel",
                                "name": "pqvcs-kernel",
                                "features": {"default": ["mldsa-context"]},
                                "dependencies": [],
                            },
                            {
                                "id": "id-bad",
                                "name": "pqvcs-bad",
                                "features": {},
                                "dependencies": [
                                    {
                                        "name": "pqvcs-kernel",
                                        "source": None,
                                        "kind": None,
                                        "uses_default_features": False,
                                        "features": [],
                                    }
                                ],
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = CHECKER.main(
                    ["--metadata-path", str(meta_path), "--internal-forwarding-only"]
                )
            self.assertEqual(rc, 1)
            self.assertIn("pqvcs-bad", stderr.getvalue())
            self.assertIn("pqvcs-kernel/default", stderr.getvalue())

    def test_check_sh_invokes_feature_parity_guard_in_ci_static(self) -> None:
        for script_name in ("check.sh", "check.ps1"):
            script_text = (ROOT / "scripts" / script_name).read_text(encoding="utf-8")
            self.assertIn("scripts/check-feature-parity.py", script_text, script_name)
            self.assertIn("scripts/test_check_feature_parity.py", script_text, script_name)


if __name__ == "__main__":
    unittest.main()
