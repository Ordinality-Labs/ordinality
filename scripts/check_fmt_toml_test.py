"""Unit tests for the TOML fast path and single-command rustfmt resolution in check_fmt.py."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from unittest import mock

from scripts import check_fmt


class CheckFmtTomlFastPathMixin:
    def test_toml_fast_path_resolves_explicit_paths_without_cargo_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir).resolve()
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/outer", "crates/outer/inner"]\n\n'
                '[workspace.package]\nedition = "2024"\n',
                encoding="utf-8",
            )
            outer_src = root / "crates" / "outer" / "src"
            inner_src = root / "crates" / "outer" / "inner" / "src"
            outer_target = root / "crates" / "outer" / "target"
            outer_src.mkdir(parents=True)
            inner_src.mkdir(parents=True)
            outer_target.mkdir(parents=True)

            (root / "crates" / "outer" / "Cargo.toml").write_text(
                '[package]\nname = "outer"\nversion = "0.1.0"\nedition.workspace = true\n',
                encoding="utf-8",
            )
            (root / "crates" / "outer" / "inner" / "Cargo.toml").write_text(
                '[package]\nname = "inner"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            outer_lib = outer_src / "lib.rs"
            inner_lib = inner_src / "lib.rs"
            target_gen = outer_target / "gen.rs"
            outer_lib.write_text("pub fn outer() {}\n", encoding="utf-8")
            inner_lib.write_text("pub fn inner() {}\n", encoding="utf-8")
            target_gen.write_text("pub fn generated() {}\n", encoding="utf-8")
            (root / "README.md").write_text("doc\n", encoding="utf-8")

            link_path = outer_src / "linked.rs"
            symlink_supported = False
            try:
                os.symlink(inner_lib, link_path)
                symlink_supported = True
            except OSError:
                symlink_supported = False

            explicit = [
                "crates/outer/src/lib.rs",
                "crates/outer/inner/src/lib.rs",
                "crates/outer/target/gen.rs",
                "README.md",
            ]
            if symlink_supported:
                explicit.append("crates/outer/src/linked.rs")

            with mock.patch.object(
                check_fmt,
                "load_workspace_packages",
                side_effect=AssertionError("cargo metadata should not be invoked"),
            ):
                ws_root, files_by_ed = check_fmt.discover_workspace_rust_files(
                    root, paths=explicit
                )
                self.assertEqual(ws_root, root)
                self.assertEqual(
                    [p for p, _ in files_by_ed["2024"]],
                    ["crates/outer/src/lib.rs"],
                )
                self.assertEqual(
                    [p for p, _ in files_by_ed["2021"]],
                    ["crates/outer/inner/src/lib.rs"],
                )

                # Directory argument also resolves nested members without cargo metadata.
                ws_root_dir, dir_by_ed = check_fmt.discover_workspace_rust_files(
                    root, paths=["crates/outer"]
                )
                self.assertEqual(ws_root_dir, root)
                self.assertEqual(
                    [p for p, _ in dir_by_ed["2024"]],
                    ["crates/outer/src/lib.rs"],
                )
                self.assertEqual(
                    [p for p, _ in dir_by_ed["2021"]],
                    ["crates/outer/inner/src/lib.rs"],
                )

                with self.assertRaises(FileNotFoundError):
                    check_fmt.discover_workspace_rust_files(
                        root, paths=["crates/outer/src/missing.rs"]
                    )

    def test_toml_fast_path_falls_back_to_cargo_metadata_on_ambiguous_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir).resolve()
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/no_ed"]\n',
                encoding="utf-8",
            )
            src_dir = root / "crates" / "no_ed" / "src"
            src_dir.mkdir(parents=True)
            (root / "crates" / "no_ed" / "Cargo.toml").write_text(
                '[package]\nname = "no_ed"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (src_dir / "lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")

            fallback_member = check_fmt.MemberPackage(
                name="no_ed", edition="2015", directory=root / "crates" / "no_ed"
            )
            with mock.patch.object(
                check_fmt,
                "load_workspace_packages",
                return_value=(root, [fallback_member]),
            ) as mock_load:
                ws_root, files_by_ed = check_fmt.discover_workspace_rust_files(
                    root, paths=["crates/no_ed/src/lib.rs"]
                )
            mock_load.assert_called_once_with(root, metadata_path=None)
            self.assertEqual(ws_root, root)
            self.assertEqual([p for p, _ in files_by_ed["2015"]], ["crates/no_ed/src/lib.rs"])

    def test_main_skips_resolve_rustfmt_binary_for_single_command_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir).resolve()
            single_files = {"2024": [("crates/a/src/lib.rs", 10)]}
            multi_files = {
                "2024": [
                    ("crates/a/src/lib.rs", 10),
                    ("crates/b/src/lib.rs", 10),
                ]
            }

            with (
                mock.patch.object(
                    check_fmt,
                    "discover_workspace_rust_files",
                    return_value=(root, single_files),
                ),
                mock.patch.object(
                    check_fmt.shutil, "which", return_value="/usr/bin/rustfmt"
                ),
                mock.patch.object(
                    check_fmt,
                    "resolve_rustfmt_binary",
                    side_effect=AssertionError("should not spawn rustup for 1 command"),
                ),
                mock.patch.object(check_fmt, "run_rustfmt_checks", return_value=0) as mock_run,
            ):
                rc = check_fmt.main(
                    ["--workspace-root", str(root), "--workers", "4", "crates/a/src/lib.rs"]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(mock_run.call_args.args[1][0][0], "/usr/bin/rustfmt")

            with (
                mock.patch.object(
                    check_fmt,
                    "discover_workspace_rust_files",
                    return_value=(root, multi_files),
                ),
                mock.patch.object(
                    check_fmt.shutil, "which", return_value="/usr/bin/rustfmt"
                ),
                mock.patch.object(
                    check_fmt,
                    "resolve_rustfmt_binary",
                    return_value="/sysroot/bin/rustfmt",
                ) as mock_resolve,
                mock.patch.object(check_fmt, "run_rustfmt_checks", return_value=0) as mock_run,
            ):
                rc = check_fmt.main(["--workspace-root", str(root), "--workers", "2"])
            self.assertEqual(rc, 0)
            mock_resolve.assert_called_once_with(root)
            self.assertTrue(
                all(cmd[0] == "/sysroot/bin/rustfmt" for cmd in mock_run.call_args.args[1])
            )
