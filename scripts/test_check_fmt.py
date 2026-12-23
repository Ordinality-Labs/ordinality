#!/usr/bin/env python3
"""Parity and unit tests for scripts/check_fmt.py."""

from __future__ import annotations

import concurrent.futures
import contextlib
import io
import json
import os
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


def _run_cargo_fmt_bucket(
    packages: list[str], repo_root: Path
) -> subprocess.CompletedProcess[str]:
    cmd = ["cargo", "fmt"]
    for pkg in packages:
        cmd.extend(["-p", pkg])
    cmd.extend(["--", "--check", "-v"])
    return subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


class CheckFmtUnitTests(unittest.TestCase):
    def test_workspace_discovery_matches_cargo_fmt_verbose_1_to_1(self) -> None:
        workspace_root, members = check_fmt.load_workspace_packages(REPO_ROOT)
        files_by_edition = check_fmt.discover_rust_files(workspace_root, members)
        discovered_entries = [
            (rel_path, size)
            for entries in files_by_edition.values()
            for rel_path, size in entries
        ]
        discovered = {rel_path for rel_path, _size in discovered_entries}

        # Attribute discovered file byte sizes to their owning workspace member
        # without re-walking the filesystem.
        resolved_root = workspace_root.resolve()
        ordered_members = sorted(
            members,
            key=lambda m: (-len(m.directory.resolve().parts), m.directory.as_posix()),
        )
        member_prefixes = [
            (
                m.name,
                m.directory.resolve().relative_to(resolved_root).as_posix().rstrip("/")
                + "/",
            )
            for m in ordered_members
        ]
        bytes_by_member: dict[str, int] = {m.name: 0 for m in members}
        for rel_path, size in discovered_entries:
            for name, prefix in member_prefixes:
                if prefix == "./" or rel_path.startswith(prefix):
                    bytes_by_member[name] += size
                    break

        package_weights = [(m.name, bytes_by_member[m.name]) for m in members]
        workers = os.cpu_count() or 1
        package_buckets = check_fmt.balance_buckets(
            package_weights, bucket_count=workers
        )
        member_names = {member.name for member in members}
        bucketed_packages = {pkg for bucket in package_buckets for pkg in bucket}
        self.assertEqual(bucketed_packages, member_names)

        cargo_fmt_files: set[str] = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            bucket_futures = [
                (bucket, executor.submit(_run_cargo_fmt_bucket, bucket, REPO_ROOT))
                for bucket in package_buckets
            ]
            meta_future = executor.submit(
                subprocess.run,
                ["cargo", "metadata", "--format-version", "1", "--locked"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )

            meta_proc = meta_future.result()
            self.assertEqual(
                meta_proc.returncode,
                0,
                msg=f"cargo metadata --format-version 1 --locked failed:\n{meta_proc.stdout}\n{meta_proc.stderr}",
            )
            metadata = json.loads(meta_proc.stdout)
            local_packages = {
                str(pkg["name"])
                for pkg in metadata.get("packages", [])
                if pkg.get("source") is None
            }
            self.assertEqual(
                member_names,
                local_packages,
                msg=(
                    f"workspace members differ from local path packages: "
                    f"extra={sorted(member_names - local_packages)}; "
                    f"missing={sorted(local_packages - member_names)}"
                ),
            )

            for bucket, future in bucket_futures:
                proc = future.result()
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=(
                        f"cargo fmt -p {' -p '.join(bucket)} -- --check -v failed:\n"
                        f"{proc.stdout}\n{proc.stderr}"
                    ),
                )
                for line in proc.stdout.splitlines():
                    if line.startswith("Formatting "):
                        cargo_fmt_files.add(
                            _normalize_rustfmt_verbose_path(
                                line[len("Formatting ") :], workspace_root
                            )
                        )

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

    def test_metadata_path_matches_live_workspace_discovery(self) -> None:
        meta_proc = subprocess.run(
            [
                "cargo",
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--all-features",
                "--offline",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if meta_proc.returncode != 0:
            meta_proc = subprocess.run(
                [
                    "cargo",
                    "metadata",
                    "--locked",
                    "--format-version",
                    "1",
                    "--all-features",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        self.assertEqual(meta_proc.returncode, 0, meta_proc.stderr)

        with tempfile.TemporaryDirectory() as tmpdir:
            meta_file = Path(tmpdir) / "cargo-metadata.json"
            meta_file.write_text(meta_proc.stdout, encoding="utf-8")

            live_root, live_files = check_fmt.discover_workspace_rust_files(REPO_ROOT)
            pre_root, pre_files = check_fmt.discover_workspace_rust_files(
                REPO_ROOT, metadata_path=meta_file
            )
            self.assertEqual(pre_root, live_root)
            self.assertEqual(pre_files, live_files)

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                contextlib.redirect_stdout(stdout_buf),
                contextlib.redirect_stderr(stderr_buf),
            ):
                rc = check_fmt.main(
                    [
                        "--metadata-path",
                        str(meta_file),
                        "crates/pqvcs-build-firewall/src/lib.rs",
                    ]
                )
            self.assertEqual(rc, 0, stdout_buf.getvalue() + stderr_buf.getvalue())

    def test_metadata_path_rejects_missing_malformed_and_invalid_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            missing = root / "does-not-exist.json"
            with self.assertRaises(FileNotFoundError):
                check_fmt.load_workspace_packages(root, metadata_path=missing)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_missing = check_fmt.main(["--metadata-path", str(missing)])
            self.assertEqual(rc_missing, 1)
            self.assertIn("check_fmt.py failed:", stderr_buf.getvalue())

            malformed = root / "malformed.json"
            malformed.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                check_fmt.load_workspace_packages(root, metadata_path=malformed)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_malformed = check_fmt.main(["--metadata-path", str(malformed)])
            self.assertEqual(rc_malformed, 1)
            self.assertIn("invalid cargo metadata JSON", stderr_buf.getvalue())

            incomplete = root / "incomplete.json"
            incomplete.write_text('{"workspace_root": ""}', encoding="utf-8")
            with self.assertRaises(RuntimeError):
                check_fmt.load_workspace_packages(root, metadata_path=incomplete)

            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_incomplete = check_fmt.main(["--metadata-path", str(incomplete)])
            self.assertEqual(rc_incomplete, 1)
            self.assertIn("invalid cargo metadata JSON", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
