#!/usr/bin/env python3
"""Unit tests for scripts/check-feature-parity.py and scripts/check_feature_parity.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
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
                            "features": [],
                        }
                    ],
                },
                {
                    "id": "path+file:///repo/crates/pqvcs-dev-explicit#0.1.0",
                    "name": "pqvcs-dev-explicit",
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
        metadata["workspace_members"].append(
            "path+file:///repo/crates/pqvcs-dev-explicit#0.1.0"
        )
        violations = CHECKER.find_unforwarded_internal_defaults(metadata)
        self.assertEqual(
            violations,
            [
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-dev-only",
                    dependency="pqvcs-kernel",
                    dep_key="pqvcs-kernel",
                    kind="dev",
                ),
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-new-crate",
                    dependency="pqvcs-kernel",
                    dep_key="pqvcs-kernel",
                ),
            ],
        )
        self.assertIn("pqvcs-dev-only", violations[0].format_error())
        self.assertIn("dev-dependency", violations[0].format_error())
        self.assertIn("pqvcs-kernel", violations[0].format_error())
        self.assertIn("pqvcs-new-crate", violations[1].format_error())
        self.assertIn("pqvcs-kernel/default", violations[1].format_error())

    def test_find_unforwarded_internal_defaults_exempts_dev_only_crates_without_default(
        self,
    ) -> None:
        metadata = {
            "workspace_members": [
                "id-kernel",
                "id-consumer",
                "id-support-no-default",
                "id-support-with-default",
                "id-shared-no-default",
            ],
            "packages": [
                {
                    "id": "id-kernel",
                    "name": "pqvcs-kernel",
                    "features": {"default": ["mldsa-context"], "mldsa-context": []},
                    "dependencies": [],
                },
                {
                    "id": "id-support-no-default",
                    "name": "pqvcs-kernel-test-support",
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
                    "id": "id-support-with-default",
                    "name": "pqvcs-bad-test-support",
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
                    "id": "id-shared-no-default",
                    "name": "pqvcs-shared-helper",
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
                    "id": "id-consumer",
                    "name": "pqvcs-cli",
                    "features": {},
                    "dependencies": [
                        {
                            "name": "pqvcs-kernel-test-support",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": True,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-bad-test-support",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": False,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-shared-helper",
                            "source": None,
                            "kind": "dev",
                            "uses_default_features": True,
                            "features": [],
                        },
                        {
                            "name": "pqvcs-shared-helper",
                            "source": None,
                            "kind": None,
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
                    member="pqvcs-bad-test-support",
                    dependency="pqvcs-kernel",
                    dep_key="pqvcs-kernel",
                ),
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-cli",
                    dependency="pqvcs-bad-test-support",
                    dep_key="pqvcs-bad-test-support",
                    kind="dev",
                ),
                CHECKER.UnforwardedInternalDefault(
                    member="pqvcs-shared-helper",
                    dependency="pqvcs-kernel",
                    dep_key="pqvcs-kernel",
                ),
            ],
        )
        # Filtering to the dev-only crate still recognizes it as dev-only from workspace metadata.
        self.assertEqual(
            CHECKER.find_unforwarded_internal_defaults(
                metadata, packages=["pqvcs-kernel-test-support"]
            ),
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

    def test_resolve_tree_features_offline_uses_isolated_cargo_home_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "cargo-home"
            (fake_home / "registry").mkdir(parents=True)
            (fake_home / "git").mkdir()
            (fake_home / "config.toml").write_text("[net]\noffline = true\n", encoding="utf-8")
            (fake_home / "config").write_text("# legacy config\n", encoding="utf-8")
            (fake_home / ".package-cache").write_text("shared-lock", encoding="utf-8")
            (fake_home / "credentials.toml").write_text("secret", encoding="utf-8")

            observed_homes: list[Path] = []

            def fake_run(
                cmd: list[str],
                *,
                cwd: Path,
                env: dict[str, str] | None,
                text: bool,
                capture_output: bool,
                check: bool,
            ) -> subprocess.CompletedProcess[str]:
                self.assertIn("--offline", cmd)
                self.assertIsNotNone(env)
                assert env is not None
                isolated = Path(env["CARGO_HOME"])
                observed_homes.append(isolated)
                self.assertNotEqual(isolated.resolve(), fake_home.resolve())
                self.assertTrue(isolated.is_dir())
                for entry in ("registry", "git", "config.toml", "config"):
                    link_path = isolated / entry
                    self.assertTrue(link_path.is_symlink(), f"expected symlink for {entry}")
                    self.assertEqual(link_path.resolve(), (fake_home / entry).resolve())
                self.assertFalse((isolated / ".package-cache").exists())
                self.assertFalse((isolated / "credentials.toml").exists())
                (isolated / ".package-cache").write_text("isolated-lock", encoding="utf-8")
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="libc v0.2.191\tdefault,std\n",
                    stderr="",
                )

            with (
                mock.patch.dict(os.environ, {"CARGO_HOME": str(fake_home)}),
                mock.patch.object(subprocess, "run", side_effect=fake_run),
            ):
                parsed = CHECKER.resolve_tree_features(ROOT, ["--workspace"], offline=True)

            self.assertEqual(parsed, {"libc v0.2.191": {"default", "std"}})
            self.assertEqual(len(observed_homes), 1)
            self.assertFalse(observed_homes[0].exists(), "isolated CARGO_HOME must be removed after exit")
            self.assertTrue((fake_home / "registry").is_dir())
            self.assertEqual((fake_home / ".package-cache").read_text(encoding="utf-8"), "shared-lock")

    def test_resolve_tree_features_offline_cleans_up_isolated_cargo_home_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "cargo-home"
            (fake_home / "registry").mkdir(parents=True)
            observed_homes: list[Path] = []

            def fake_run(
                cmd: list[str],
                *,
                cwd: Path,
                env: dict[str, str] | None,
                text: bool,
                capture_output: bool,
                check: bool,
            ) -> subprocess.CompletedProcess[str]:
                self.assertIsNotNone(env)
                assert env is not None
                isolated = Path(env["CARGO_HOME"])
                observed_homes.append(isolated)
                self.assertTrue(isolated.is_dir())
                return subprocess.CompletedProcess(cmd, 101, stdout="", stderr="offline cache miss")

            with (
                mock.patch.dict(os.environ, {"CARGO_HOME": str(fake_home)}),
                mock.patch.object(subprocess, "run", side_effect=fake_run),
            ):
                with self.assertRaises(RuntimeError):
                    CHECKER.resolve_tree_features(ROOT, ["--workspace"], offline=True)

            self.assertEqual(len(observed_homes), 1)
            self.assertFalse(observed_homes[0].exists(), "isolated CARGO_HOME must be removed on failure")

    def test_resolve_tree_features_online_fallback_uses_inherited_cargo_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "cargo-home"
            (fake_home / "registry").mkdir(parents=True)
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
            calls: list[tuple[list[str], dict[str, str] | None]] = []

            def fake_run(
                cmd: list[str],
                *,
                cwd: Path,
                env: dict[str, str] | None,
                text: bool,
                capture_output: bool,
                check: bool,
            ) -> subprocess.CompletedProcess[str]:
                calls.append((cmd, env))
                if "--offline" in cmd:
                    return subprocess.CompletedProcess(cmd, 101, stdout="", stderr="offline failed")
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="libc v0.2.191\tdefault,std\n",
                    stderr="",
                )

            with (
                mock.patch.dict(os.environ, {"CARGO_HOME": str(fake_home)}),
                mock.patch.object(subprocess, "run", side_effect=fake_run),
            ):
                members, drops, unforwarded = CHECKER.check_workspace_feature_parity(
                    ROOT,
                    metadata_path=meta_path,
                    jobs=1,
                )

            self.assertEqual(members, ["crate-a"])
            self.assertEqual(drops, [])
            self.assertEqual(unforwarded, [])
            self.assertEqual(len(calls), 3)
            # First call: offline workspace probe used isolated CARGO_HOME.
            self.assertIn("--offline", calls[0][0])
            self.assertIsNotNone(calls[0][1])
            assert calls[0][1] is not None
            self.assertFalse(Path(calls[0][1]["CARGO_HOME"]).exists())
            # Second and third calls: online fallback used inherited CARGO_HOME (env=None).
            self.assertNotIn("--offline", calls[1][0])
            self.assertIsNone(calls[1][1])
            self.assertNotIn("--offline", calls[2][0])
            self.assertIsNone(calls[2][1])

    def test_resolve_tree_features_offline_falls_back_on_symlink_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "cargo-home"
            (fake_home / "registry").mkdir(parents=True)
            created_dirs: list[Path] = []
            real_mkdtemp = tempfile.mkdtemp

            def tracking_mkdtemp(*args: object, **kwargs: object) -> str:
                path_str = real_mkdtemp(*args, **kwargs)
                created_dirs.append(Path(path_str))
                return path_str

            captured_envs: list[dict[str, str] | None] = []

            def fake_run(
                cmd: list[str],
                *,
                cwd: Path,
                env: dict[str, str] | None,
                text: bool,
                capture_output: bool,
                check: bool,
            ) -> subprocess.CompletedProcess[str]:
                captured_envs.append(env)
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="libc v0.2.191\tdefault,std\n",
                    stderr="",
                )

            with (
                mock.patch.dict(os.environ, {"CARGO_HOME": str(fake_home)}),
                mock.patch.object(tempfile, "mkdtemp", side_effect=tracking_mkdtemp),
                mock.patch.object(Path, "symlink_to", side_effect=OSError("symlinks restricted")),
                mock.patch.object(subprocess, "run", side_effect=fake_run),
            ):
                parsed = CHECKER.resolve_tree_features(ROOT, ["--workspace"], offline=True)

            self.assertEqual(parsed, {"libc v0.2.191": {"default", "std"}})
            self.assertEqual(captured_envs, [None])
            self.assertEqual(len(created_dirs), 1)
            self.assertFalse(
                created_dirs[0].exists(),
                "partially created temp CARGO_HOME must be removed after symlink OSError",
            )

    def test_check_sh_invokes_feature_parity_guard_in_ci_static(self) -> None:
        for script_name, helper_dir, helper_glob in (
            ("check.sh", "check_sh", "*.sh"),
            ("check.ps1", "check_ps1", "*.ps1"),
        ):
            parts = [(ROOT / "scripts" / script_name).read_text(encoding="utf-8")]
            parts.extend(
                p.read_text(encoding="utf-8")
                for p in sorted((ROOT / "scripts" / helper_dir).glob(helper_glob))
            )
            script_text = "\n".join(parts)
            self.assertIn("scripts/check-feature-parity.py", script_text, script_name)
            self.assertIn("scripts/test_check_feature_parity.py", script_text, script_name)


if __name__ == "__main__":
    unittest.main()
