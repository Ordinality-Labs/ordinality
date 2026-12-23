#!/usr/bin/env python3
"""Parity and unit tests for scripts/check_fmt.py."""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_fmt  # noqa: E402


def _normalize_rustfmt_verbose_path(raw_path: str, workspace_root: Path) -> str:
    cleaned = raw_path.strip()
    if cleaned.startswith("\\\\?\\"):
        cleaned = cleaned[4:]
    return Path(cleaned).resolve().relative_to(workspace_root.resolve()).as_posix()


class CheckFmtUnitTests(unittest.TestCase):
    def test_workspace_discovery_matches_cargo_fmt_verbose_1_to_1(self) -> None:
        workspace_root, files_by_edition = check_fmt.discover_workspace_rust_files(
            REPO_ROOT
        )
        discovered = {
            rel_path
            for entries in files_by_edition.values()
            for rel_path, _size in entries
        }

        proc = subprocess.run(
            ["cargo", "fmt", "--all", "--", "--check", "-v"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"cargo fmt --all -- --check -v failed:\n{proc.stdout}\n{proc.stderr}",
        )

        cargo_fmt_files = {
            _normalize_rustfmt_verbose_path(
                line[len("Formatting ") :], workspace_root
            )
            for line in proc.stdout.splitlines()
            if line.startswith("Formatting ")
        }

        self.assertGreater(len(discovered), 0)
        self.assertEqual(
            discovered,
            cargo_fmt_files,
            msg=(
                f"extra in check_fmt: {sorted(discovered - cargo_fmt_files)}; "
                f"missing from check_fmt: {sorted(cargo_fmt_files - discovered)}"
            ),
        )

    def test_lpt_bucket_balancing(self) -> None:
        files_with_sizes = [
            ("a.rs", 100),
            ("b.rs", 90),
            ("c.rs", 80),
            ("d.rs", 70),
            ("e.rs", 60),
            ("f.rs", 50),
            ("g.rs", 40),
            ("h.rs", 30),
        ]
        buckets = check_fmt.balance_buckets(files_with_sizes, bucket_count=4)
        self.assertEqual(len(buckets), 4)

        size_lookup = dict(files_with_sizes)
        loads = [sum(size_lookup[p] for p in bucket) for bucket in buckets]
        self.assertEqual(loads, [130, 130, 130, 130])
        self.assertEqual(
            sorted(p for bucket in buckets for p in bucket),
            sorted(size_lookup),
        )

    def test_command_line_chunking_respects_24000_char_limit(self) -> None:
        base_cmd = [
            "rustfmt",
            "--edition",
            "2021",
            "--check",
            "--config",
            "skip_children=true",
        ]
        files = [
            f"crates/example-crate/src/module_{idx:04d}/very_long_submodule_filename_{idx:04d}.rs"
            for idx in range(500)
        ]
        chunks = check_fmt.chunk_bucket(
            base_cmd, files, max_cmd_chars=check_fmt.DEFAULT_MAX_CMD_CHARS
        )
        self.assertGreater(len(chunks), 1)
        self.assertEqual([p for chunk in chunks for p in chunk], files)
        for chunk in chunks:
            cmd = base_cmd + chunk
            self.assertLessEqual(
                check_fmt.estimate_command_length(cmd),
                check_fmt.DEFAULT_MAX_CMD_CHARS,
            )

    def test_multi_edition_grouping_and_target_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            crate_2018 = root / "crates" / "alpha"
            crate_2021 = root / "crates" / "beta"
            crate_2024 = root / "crates" / "gamma"

            for crate_dir in (crate_2018, crate_2021, crate_2024):
                (crate_dir / "src").mkdir(parents=True)
                (crate_dir / "src" / "lib.rs").write_text(
                    "pub fn ok() {}\n", encoding="utf-8"
                )
                # target/ files inside a member directory must be skipped.
                (crate_dir / "target" / "debug").mkdir(parents=True)
                (crate_dir / "target" / "debug" / "generated.rs").write_text(
                    "pub fn   ignored(){}\n", encoding="utf-8"
                )

            members = [
                check_fmt.MemberPackage("alpha", "2018", crate_2018),
                check_fmt.MemberPackage("beta", "2021", crate_2021),
                check_fmt.MemberPackage("gamma", "2024", crate_2024),
            ]
            grouped = check_fmt.discover_rust_files(root, members)
            self.assertEqual(sorted(grouped.keys()), ["2018", "2021", "2024"])
            self.assertEqual(
                [p for p, _ in grouped["2018"]], ["crates/alpha/src/lib.rs"]
            )
            self.assertEqual(
                [p for p, _ in grouped["2021"]], ["crates/beta/src/lib.rs"]
            )
            self.assertEqual(
                [p for p, _ in grouped["2024"]], ["crates/gamma/src/lib.rs"]
            )

            commands = check_fmt.build_rustfmt_commands(grouped, workers=4)
            editions = [cmd[cmd.index("--edition") + 1] for cmd in commands]
            self.assertEqual(editions, ["2018", "2021", "2024"])

    def test_unformatted_temp_file_exits_nonzero_with_diff_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crate-a", "crate-b"]\n',
                encoding="utf-8",
            )
            for name, body in (
                ("crate-a", "pub fn clean() -> u32 {\n    42\n}\n"),
                ("crate-b", "pub fn   badly_formatted(  x:u32 )->u32{x+1}\n"),
            ):
                pkg_dir = root / name
                (pkg_dir / "src").mkdir(parents=True)
                (pkg_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n',
                    encoding="utf-8",
                )
                (pkg_dir / "src" / "lib.rs").write_text(body, encoding="utf-8")

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc = check_fmt.main(["--workspace-root", str(root), "--workers", "2"])

            self.assertNotEqual(rc, 0)
            self.assertIn("Diff in", stdout_buf.getvalue())
            self.assertIn("badly_formatted", stdout_buf.getvalue())

            # Fixing the file causes check_fmt.main to exit 0 with no diff.
            (root / "crate-b" / "src" / "lib.rs").write_text(
                "pub fn badly_formatted(x: u32) -> u32 {\n    x + 1\n}\n",
                encoding="utf-8",
            )
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_clean = check_fmt.main(
                    ["--workspace-root", str(root), "--workers", "2"]
                )
            self.assertEqual(rc_clean, 0)
            self.assertEqual(stdout_buf.getvalue(), "")

    def test_explicit_path_filtering_formats_only_target_file_with_member_edition(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crate-a", "crate-b"]\n',
                encoding="utf-8",
            )
            for name, edition, body in (
                ("crate-a", "2021", "pub fn clean() -> u32 {\n    42\n}\n"),
                ("crate-b", "2021", "pub fn   unformatted(  x:u32 )->u32{x+1}\n"),
            ):
                pkg_dir = root / name
                (pkg_dir / "src").mkdir(parents=True)
                (pkg_dir / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "{edition}"\n',
                    encoding="utf-8",
                )
                (pkg_dir / "src" / "lib.rs").write_text(body, encoding="utf-8")
            (root / "README.md").write_text("# docs\n", encoding="utf-8")

            # Discovery scoped to crate-a/src/lib.rs returns only that file with edition 2021.
            _, scoped = check_fmt.discover_workspace_rust_files(
                root, paths=["crate-a/src/lib.rs", "README.md"]
            )
            self.assertEqual(list(scoped.keys()), ["2021"])
            self.assertEqual([p for p, _ in scoped["2021"]], ["crate-a/src/lib.rs"])

            # Running CLI scoped to clean crate-a/src/lib.rs passes even though crate-b is unformatted.
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_ok = check_fmt.main(
                    ["--workspace-root", str(root), "--workers", "2", "crate-a/src/lib.rs"]
                )
            self.assertEqual(rc_ok, 0, stderr_buf.getvalue())
            self.assertEqual(stdout_buf.getvalue(), "")

            # Directory path scopes to crate-b and catches its formatting diff.
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_dir = check_fmt.main(
                    ["--workspace-root", str(root), "--workers", "2", "crate-b"]
                )
            self.assertNotEqual(rc_dir, 0)
            self.assertIn("unformatted", stdout_buf.getvalue())

            # Non-existent path exits non-zero cleanly.
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc_missing = check_fmt.main(
                    ["--workspace-root", str(root), "crate-a/src/does_not_exist.rs"]
                )
            self.assertNotEqual(rc_missing, 0)
            self.assertIn("path not found", stderr_buf.getvalue())

    def test_repo_single_file_scoped_check_passes_with_edition_2021(self) -> None:
        target = "crates/pqvcs-server-ops/src/lib.rs"
        _, files_by_edition = check_fmt.discover_workspace_rust_files(
            REPO_ROOT, paths=[target]
        )
        self.assertEqual(list(files_by_edition.keys()), ["2021"])
        self.assertEqual([p for p, _ in files_by_edition["2021"]], [target])

        proc = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "check_fmt.py"), target],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
