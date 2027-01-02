"""Cargo input pathspec and compile-time include_str!/include_bytes! coverage tests."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from scripts import prune_target_cache as _prune_target_cache

ROOT = Path(__file__).resolve().parents[2]

_INCLUDE_MACRO_RE = re.compile(
    r'\binclude_(?:str|bytes)!\s*\(\s*(?:r(?P<hashes>#*)"(?P<raw>[^"]*)"(?P=hashes)|"(?P<std>[^"\\]+)")\s*,?\s*\)',
)


def _extract_include_macro_paths(source: str) -> list[str]:
    """Extract string literal paths from single- and multi-line include_str!/include_bytes! calls."""
    if "include_str!" not in source and "include_bytes!" not in source:
        return []
    paths: list[str] = []
    for match in _INCLUDE_MACRO_RE.finditer(source):
        path = match.group("std")
        if path is None:
            path = match.group("raw")
        if path is not None:
            paths.append(path)
    return paths


def _git_ls_files_z(repo: Path, *pathspecs: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "-z", "--", *pathspecs],
        capture_output=True,
        check=True,
    )
    return [entry.decode("utf-8") for entry in proc.stdout.split(b"\x00") if entry]


def _git_grep_files_z(repo: Path, pattern: str, *pathspecs: str) -> list[str]:
    cmd = ["git", "-C", str(repo), "grep", "-l", "-z", "-E", "-e", pattern]
    if pathspecs:
        cmd.extend(["--", *pathspecs])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        check=False,
    )
    if proc.returncode == 1:
        return []
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(
            proc.returncode,
            cmd,
            output=proc.stdout,
            stderr=proc.stderr,
        )
    return [entry.decode("utf-8") for entry in proc.stdout.split(b"\x00") if entry]


def _git_dirty_files_z(repo: Path) -> set[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--name-only", "--no-renames", "-z", "HEAD"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return set()
    return {entry.decode("utf-8") for entry in proc.stdout.split(b"\x00") if entry}


class PruneTargetCacheInputsMixin:
    def test_extract_include_macro_paths_handles_multiline_and_bytes_literals(self) -> None:
        self.assertEqual(
            _extract_include_macro_paths('pub fn main() { println!("hello"); }\n'),
            [],
        )
        sample = """
        const A: &str = include_str!("../../../scripts/check.sh");
        const B: &str = include_str!(
            "../../../pqvcs-kernel/vectors/history/wc-state.txt"
        );
        const C: &[u8] = include_bytes!(
            "../../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp",
        );
        const D: &str = include_str!(r#"../../scripts/check_sh/ci_modes.sh"#);
        """
        self.assertEqual(
            _extract_include_macro_paths(sample),
            [
                "../../../scripts/check.sh",
                "../../../pqvcs-kernel/vectors/history/wc-state.txt",
                "../../../../pqvcs-cli/tests/fixtures/positive-agent-change.ocp",
                "../../scripts/check_sh/ci_modes.sh",
            ],
        )

    @unittest.skipUnless(shutil.which("git"), "git grep tests require git")
    def test_git_grep_files_z_handles_no_matches_errors_and_matches_full_scan(self) -> None:
        repo = self.tmp_root / "grep-repo"
        (repo / "crates" / "alpha" / "src").mkdir(parents=True)
        (repo / "sidecars" / "beta" / "src").mkdir(parents=True)
        (repo / "docs").mkdir(parents=True)

        files = {
            "crates/alpha/src/lib.rs": (
                'pub const A: &str = include_str!("../data.txt");\n'
                "pub const B: &str = include_str!(\n"
                '    r#"../raw.txt"#\n'
                ");\n"
            ),
            "crates/alpha/src/plain.rs": 'pub fn plain() -> &\'static str { "no macros here" }\n',
            "sidecars/beta/src/main.rs": (
                "pub const BIN: &[u8] = include_bytes!(\n"
                '    "../fixture.bin",\n'
                ");\n"
            ),
            "docs/notes.md": 'include_str!("ignored.txt")\n',
        }
        for rel, content in files.items():
            p = repo.joinpath(*rel.split("/"))
            p.write_text(content, encoding="utf-8")

        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        # Exit status 1 (no matches) returns an empty list.
        self.assertEqual(
            _git_grep_files_z(repo, r"no_such_macro_anywhere!", "crates/*.rs", "sidecars/*.rs"),
            [],
        )

        # Exit status >= 2 (e.g. invalid extended regex) raises CalledProcessError.
        with self.assertRaises(subprocess.CalledProcessError):
            _git_grep_files_z(repo, r"[unclosed", "crates/*.rs")

        # Prefiltered scan matches the exact same compile-time inputs as a full tracked scan.
        grep_rs = _git_grep_files_z(
            repo,
            r"include_(str|bytes)!",
            "crates/*.rs",
            "sidecars/*.rs",
        )
        self.assertEqual(
            sorted(grep_rs),
            ["crates/alpha/src/lib.rs", "sidecars/beta/src/main.rs"],
        )

        def collect_inputs(candidates: list[str]) -> dict[str, list[str]]:
            result: dict[str, list[str]] = {}
            for rel_rs in sorted(candidates):
                src = repo.joinpath(*rel_rs.split("/")).read_text(encoding="utf-8")
                hits = _extract_include_macro_paths(src)
                if hits:
                    result[rel_rs] = hits
            return result

        full_rs = [
            rel for rel in _git_ls_files_z(repo, "crates", "sidecars") if rel.endswith(".rs")
        ]
        self.assertEqual(collect_inputs(grep_rs), collect_inputs(full_rs))

    @unittest.skipUnless(shutil.which("git"), "manifest tests require git")
    def test_cargo_pathspecs_skip_non_cargo_files_and_keep_include_str_inputs(self) -> None:
        mod = _prune_target_cache
        repo = self.tmp_root / "scoped-repo"
        (repo / "crates" / "demo" / "src").mkdir(parents=True)
        (repo / ".cargo").mkdir(parents=True)
        (repo / "artifacts" / "public-release-gate").mkdir(parents=True)
        (repo / "docs" / "m4").mkdir(parents=True)
        (repo / "scripts" / "check_sh").mkdir(parents=True)
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / ".gitignore").write_text("/target/\n", encoding="utf-8")

        # Cargo build inputs + compile-time include_str!/include_bytes! references (must be kept).
        # Note: optional pathspecs like `src` and `sidecars` intentionally match zero files.
        kept_files = {
            "Cargo.toml": '[workspace]\nmembers = ["crates/demo"]\n',
            "Cargo.lock": "# lockfile\n",
            "rust-toolchain.toml": '[toolchain]\nchannel = "1.100.1"\n',
            "clippy.toml": 'disallowed-methods = []\n',
            ".clippy.toml": 'disallowed-methods = []\n',
            ".cargo/config.toml": "[build]\n",
            "crates/demo/src/lib.rs": "pub fn f() -> u32 { 1 }\n",
            "artifacts/public-release-gate/public-release-packet.schema.json": "{}\n",
            "docs/m4/operations-guide.md": "# Operations Guide\n",
            "scripts/check.sh": "#!/usr/bin/env bash\n",
            "scripts/check_sh/ci_modes.sh": "# ci modes\n",
            "scripts/check_sh/local_run.sh": "# local run\n",
        }
        # Non-Cargo tracked files (must be skipped).
        skipped_files = {
            "docs/readme.md": "# Readme\n",
            "scripts/helper.py": "print('helper')\n",
            ".github/workflows/ci.yml": "name: ci\n",
        }

        for rel, content in {**kept_files, **skipped_files}.items():
            p = repo.joinpath(*rel.split("/"))
            p.write_text(content, encoding="utf-8")

        self.init_git_repo(repo)
        self.git_commit_all(repo, "initial")

        old_ns = 1_700_000_000_333_444_500
        for rel in {**kept_files, **skipped_files}:
            os.utime(repo.joinpath(*rel.split("/")), ns=(old_ns, old_ns))
        recorded_ns = {
            rel: repo.joinpath(*rel.split("/")).stat().st_mtime_ns for rel in kept_files
        }

        target = repo / "target"
        target.mkdir(parents=True)
        prune_proc = self.run_script("--target", str(target), cwd=repo)
        self.assertEqual(prune_proc.returncode, 0, prune_proc.stdout + prune_proc.stderr)

        manifest_path = target / ".ci-source-mtimes.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        files = manifest["files"]

        for rel in kept_files:
            self.assertIn(rel, files, f"{rel} should be included in manifest")
        for rel in skipped_files:
            self.assertNotIn(rel, files, f"{rel} should be excluded from manifest")

        # Touch all files to fresh timestamps and verify restore updates only kept files.
        fresh_ns = int(time.time() * 1_000_000_000)
        for rel in {**kept_files, **skipped_files}:
            os.utime(repo.joinpath(*rel.split("/")), ns=(fresh_ns, fresh_ns))
        skipped_fresh_ns = {
            rel: repo.joinpath(*rel.split("/")).stat().st_mtime_ns for rel in skipped_files
        }

        restore_proc = self.run_script("--restore-mtimes", "--target", str(target), cwd=repo)
        self.assertEqual(restore_proc.returncode, 0, restore_proc.stdout + restore_proc.stderr)

        for rel, expected_ns in recorded_ns.items():
            self.assertEqual(repo.joinpath(*rel.split("/")).stat().st_mtime_ns, expected_ns)
        for rel, expected_fresh in skipped_fresh_ns.items():
            self.assertEqual(repo.joinpath(*rel.split("/")).stat().st_mtime_ns, expected_fresh)

        # Optional pathspecs parameter supports custom filters, empty sequence, and None (unscoped).
        custom = mod.discover_clean_tracked_files(repo, pathspecs=("docs/readme.md",))
        self.assertIsNotNone(custom)
        assert custom is not None
        self.assertEqual(custom[1], ["docs/readme.md"])

        empty = mod.discover_clean_tracked_files(repo, pathspecs=())
        self.assertIsNotNone(empty)
        assert empty is not None
        self.assertEqual(empty[1], [])
        self.assertEqual(empty[2], 0)

        unscoped = mod.discover_clean_tracked_files(repo, pathspecs=None)
        self.assertIsNotNone(unscoped)
        assert unscoped is not None
        self.assertIn("docs/readme.md", unscoped[1])
        self.assertIn("scripts/helper.py", unscoped[1])
        self.assertIn("crates/demo/src/lib.rs", unscoped[1])

    @unittest.skipUnless(shutil.which("git"), "coverage test requires git")
    def test_cargo_input_pathspecs_cover_all_include_str_and_include_bytes_inputs(self) -> None:
        mod = _prune_target_cache
        discovered = mod.discover_clean_tracked_files(ROOT)
        self.assertIsNotNone(discovered, "discover_clean_tracked_files returned None for repository")
        assert discovered is not None
        repo_root, clean_tracked, _, _ = discovered
        repo_root_resolved = repo_root.resolve()
        covered_clean = set(clean_tracked)
        dirty_files = _git_dirty_files_z(repo_root)
        pathspec_tracked = (
            set(_git_ls_files_z(repo_root, *mod.CARGO_INPUT_PATHSPECS)) if dirty_files else covered_clean
        )

        rs_files = _git_grep_files_z(
            repo_root,
            r"include_(str|bytes)!",
            "crates/*.rs",
            "sidecars/*.rs",
        )
        self.assertTrue(
            rs_files,
            "expected tracked Rust files referencing include_str! or include_bytes! under crates/ or sidecars/",
        )

        discovered_inputs: set[str] = set()
        uncovered: list[str] = []
        for rel_rs in rs_files:
            src_path = repo_root.joinpath(*rel_rs.split("/"))
            if not src_path.is_file():
                continue
            source = src_path.read_text(encoding="utf-8")
            for literal in _extract_include_macro_paths(source):
                resolved = (src_path.parent / literal).resolve()
                try:
                    rel_input = resolved.relative_to(repo_root_resolved).as_posix()
                except ValueError:
                    uncovered.append(f"{rel_rs} -> {literal} (outside repository root)")
                    continue
                discovered_inputs.add(rel_input)
                if rel_input in covered_clean:
                    continue
                if rel_input in dirty_files and rel_input in pathspec_tracked:
                    continue
                uncovered.append(f"{rel_rs} -> {rel_input}")

        self.assertIn("scripts/check_sh/ci_modes.sh", discovered_inputs)
        self.assertIn("scripts/check_sh/local_run.sh", discovered_inputs)
        self.assertEqual(
            uncovered,
            [],
            "Compile-time include_str!/include_bytes! inputs missing from CARGO_INPUT_PATHSPECS:\n"
            + "\n".join(sorted(uncovered)),
        )
