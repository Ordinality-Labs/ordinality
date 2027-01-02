"""Offline unit tests for ancestor-commit parity in scripts/stitch_loop_sync.py."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scripts import stitch_loop_sync as SYNC
from scripts.automation.stitch_loop_sync_test_support import _init_mini_git_repo, _sample_spannercg

_GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "Test Bot",
    "GIT_AUTHOR_EMAIL": "test-bot@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "Test Bot",
    "GIT_COMMITTER_EMAIL": "test-bot@users.noreply.github.com",
}


class StitchLoopSyncAncestorParityTest(unittest.TestCase):
    def test_ancestor_parity_allows_non_code_push_and_preserves_strict_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            base_sha = SYNC.resolve_commit_sha(repo)

            # Non-code docs-only commit on top of indexed base_sha.
            (repo / "README.md").write_text("# Updated docs\n", encoding="utf-8")
            (repo / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
            subprocess.run(
                ["git", "add", "README.md", "docs/guide.md"],
                cwd=str(repo),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                ["git", "commit", "-m", "docs: update guide"],
                cwd=str(repo),
                env=_GIT_ENV,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            doc_sha = SYNC.resolve_commit_sha(repo)
            self.assertNotEqual(base_sha, doc_sha)

            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(
                json.dumps(
                    {**_sample_spannercg(), "commit_sha": base_sha, "indexed_commit_sha": base_sha}
                ),
                encoding="utf-8",
            )
            base_env = {"PATH": os.environ.get("PATH", "")}

            # Strict default (workflow_run behavior) rejects ancestor SHA.
            stderr_strict = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr_strict):
                rc_strict, tel_strict = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env=base_env,
                    spannercg_json=cg_file,
                    commit_sha=doc_sha,
                )
            self.assertEqual(rc_strict, 1)
            self.assertEqual(tel_strict["status"], "error")
            self.assertIn("commit_sha mismatch", stderr_strict.getvalue())

            # Ancestor parity mode (non-code push behavior) accepts base_sha.
            snapshot_out = tmp_path / "snapshot.json"
            stderr_anc = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr_anc):
                rc_anc, tel_anc = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env=base_env,
                    spannercg_json=cg_file,
                    snapshot_out=snapshot_out,
                    commit_sha=doc_sha,
                    allow_ancestor_commit=True,
                )
            self.assertEqual(rc_anc, 0, stderr_anc.getvalue())
            self.assertEqual(tel_anc["status"], "ok")
            self.assertEqual(tel_anc["commit_sha"], doc_sha)
            self.assertEqual(tel_anc["indexed_commit_sha"], base_sha)
            snap = json.loads(snapshot_out.read_text(encoding="utf-8"))
            self.assertEqual(snap["spannercg"]["commit_sha"], base_sha)

    def test_ancestor_parity_rejects_stale_code_changes_and_non_ancestors(self) -> None:
        base_env = {"PATH": os.environ.get("PATH", "")}

        for label, rel_path in (
            ("rust_crate_file", "crates/pqvcs-kernel/lib.rs"),
            ("docs_root_python", "docs/tool.py"),
            ("docs_nested_python", "docs/tools/audit.py"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                repo = _init_mini_git_repo(tmp_path / "repo")
                base_sha = SYNC.resolve_commit_sha(repo)

                target_file = repo / rel_path
                target_file.parent.mkdir(parents=True, exist_ok=True)
                target_file.write_text("// code change\n", encoding="utf-8")
                (repo / "README.md").write_text("# Mixed change\n", encoding="utf-8")
                subprocess.run(
                    ["git", "add", "."],
                    cwd=str(repo),
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                subprocess.run(
                    ["git", "commit", "-m", f"feat: touch {rel_path}"],
                    cwd=str(repo),
                    env=_GIT_ENV,
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                head_sha = SYNC.resolve_commit_sha(repo)

                cg_file = tmp_path / "spannercg.json"
                cg_file.write_text(
                    json.dumps(
                        {**_sample_spannercg(), "commit_sha": base_sha, "indexed_commit_sha": base_sha}
                    ),
                    encoding="utf-8",
                )
                stderr_buf = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(stderr_buf):
                    rc, tel = SYNC.run_sync(
                        repo_root=repo,
                        dry_run=True,
                        compact=True,
                        env=base_env,
                        spannercg_json=cg_file,
                        commit_sha=head_sha,
                        allow_ancestor_commit=True,
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(tel["status"], "error")
                self.assertIn("indexed code paths changed", stderr_buf.getvalue())
                self.assertIn(rel_path, stderr_buf.getvalue())

        # Unknown / non-ancestor SHAs fail closed even with --allow-ancestor-commit.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            head_sha = SYNC.resolve_commit_sha(repo)

            subprocess.run(
                ["git", "checkout", "-b", "side"],
                cwd=str(repo),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            (repo / "SIDE.md").write_text("side\n", encoding="utf-8")
            subprocess.run(
                ["git", "add", "SIDE.md"],
                cwd=str(repo),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                ["git", "commit", "-m", "side"],
                cwd=str(repo),
                env=_GIT_ENV,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            side_sha = SYNC.resolve_commit_sha(repo)
            subprocess.run(
                ["git", "checkout", "main"],
                cwd=str(repo),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            for bad_sha, expected_snippet in (
                (side_sha, "not an ancestor"),
                ("f" * 40, "not present in local git history"),
            ):
                cg_file = tmp_path / f"cg-{bad_sha[:8]}.json"
                cg_file.write_text(
                    json.dumps({**_sample_spannercg(), "commit_sha": bad_sha}),
                    encoding="utf-8",
                )
                stderr_buf = io.StringIO()
                with redirect_stdout(io.StringIO()), redirect_stderr(stderr_buf):
                    rc, _ = SYNC.run_sync(
                        repo_root=repo,
                        dry_run=True,
                        compact=True,
                        env=base_env,
                        spannercg_json=cg_file,
                        commit_sha=head_sha,
                        allow_ancestor_commit=True,
                    )
                self.assertEqual(rc, 1)
                self.assertIn(expected_snippet, stderr_buf.getvalue())

    def test_ancestor_parity_shallow_clone_fetches_history_from_origin(self) -> None:
        base_env = {"PATH": os.environ.get("PATH", "")}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            origin_work = _init_mini_git_repo(tmp_path / "origin-work")
            (origin_work / "crates" / "pqvcs-kernel" / "Cargo.toml").write_text(
                '[package]\nname = "pqvcs-kernel"\n', encoding="utf-8"
            )
            subprocess.run(
                ["git", "add", "crates/pqvcs-kernel/Cargo.toml"],
                cwd=str(origin_work),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                ["git", "commit", "-m", "chore: track kernel crate"],
                cwd=str(origin_work),
                env=_GIT_ENV,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            base_sha = SYNC.resolve_commit_sha(origin_work)

            # Add 6 consecutive non-code commits so base_sha falls outside depth=2.
            for idx in range(6):
                (origin_work / "README.md").write_text(f"# Docs revision {idx}\n", encoding="utf-8")
                subprocess.run(
                    ["git", "add", "README.md"],
                    cwd=str(origin_work),
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                subprocess.run(
                    ["git", "commit", "-m", f"docs: rev {idx}"],
                    cwd=str(origin_work),
                    env=_GIT_ENV,
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            head_sha = SYNC.resolve_commit_sha(origin_work)

            bare_origin = tmp_path / "origin.git"
            subprocess.run(
                ["git", "clone", "--bare", str(origin_work), str(bare_origin)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            shallow_repo = tmp_path / "shallow"
            subprocess.run(
                ["git", "clone", "--depth", "2", f"file://{bare_origin}", str(shallow_repo)],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            pre_check = subprocess.run(
                ["git", "cat-file", "-e", f"{base_sha}^{{commit}}"],
                cwd=str(shallow_repo),
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertNotEqual(pre_check.returncode, 0)

            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(
                json.dumps(
                    {**_sample_spannercg(), "commit_sha": base_sha, "indexed_commit_sha": base_sha}
                ),
                encoding="utf-8",
            )
            stderr_buf = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr_buf):
                rc, tel = SYNC.run_sync(
                    repo_root=shallow_repo,
                    dry_run=True,
                    compact=True,
                    env=base_env,
                    spannercg_json=cg_file,
                    commit_sha=head_sha,
                    allow_ancestor_commit=True,
                )
            self.assertEqual(rc, 0, stderr_buf.getvalue())
            self.assertEqual(tel["status"], "ok")
            self.assertEqual(tel["commit_sha"], head_sha)
            self.assertEqual(tel["indexed_commit_sha"], base_sha)

    def test_fast_parse_args_supports_allow_ancestor_commit(self) -> None:
        parsed = SYNC._fast_parse_args(["--dry-run", "--allow-ancestor-commit"])
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertTrue(parsed.allow_ancestor_commit)
        default_parsed = SYNC._fast_parse_args(["--dry-run"])
        self.assertIsNotNone(default_parsed)
        assert default_parsed is not None
        self.assertFalse(default_parsed.allow_ancestor_commit)
        parser_ns = SYNC.build_parser().parse_args(["--dry-run", "--allow-ancestor-commit"])
        self.assertTrue(parser_ns.allow_ancestor_commit)

    def test_matches_indexed_code_path_evaluates_ordered_negations_and_spannercg_excludes(self) -> None:
        support_mod = SYNC._import_support()
        repo_root = Path(__file__).resolve().parents[2]
        patterns = support_mod.load_indexed_code_paths(repo_root)
        # Excluded-only paths matching negation rules return False.
        for excluded_path in (
            "docs/prototypes/test_responsive_header_layout.py",
            "docs/prototypes/prototype_css_audit.py",
            "scripts/automation/test_required_checks.py",
            "scripts/automation/stitch_loop_sync_scip_test.py",
            "scripts/automation/check_foo.py",
            "scripts/cli_contract_audit.py",
            "scripts/automation/required_checks_support.py",
            "site/smoke_redirects.mjs",
            "crates/pqvcs-kernel/tests/integration.rs",
            "sidecars/ord-tui/tests/ui.rs",
        ):
            self.assertFalse(
                support_mod.matches_indexed_code_path(excluded_path, patterns),
                f"expected excluded path {excluded_path!r} to return False",
            )
        # Indexed production source paths and exact config/lockfile triggers return True.
        for indexed_path in (
            "crates/pqvcs-kernel/src/lib.rs",
            "sidecars/ord-mcp/src/main.rs",
            "scripts/stitch_loop_sync.py",
            "docs/wire_cursor_common.py",
            "site/build.mjs",
            "Cargo.lock",
            ".github/npm-tools/package-lock.json",
        ):
            self.assertTrue(
                support_mod.matches_indexed_code_path(indexed_path, patterns),
                f"expected indexed path {indexed_path!r} to return True",
            )
        # Ordered negation semantics: later positive rule re-includes, later ! rule excludes.
        ordered = ("scripts/**", "!scripts/automation/**", "scripts/automation/scip_index_helper.py")
        self.assertFalse(support_mod.matches_indexed_code_path("scripts/automation/other.py", ordered))
        self.assertTrue(support_mod.matches_indexed_code_path("scripts/automation/scip_index_helper.py", ordered))
        # Explicit spannercg.json excludes apply to glob matches while preserving exact triggers.
        excludes = ("scripts/naming_guard.py", "Cargo.lock")
        self.assertFalse(support_mod.matches_indexed_code_path("scripts/naming_guard.py", patterns, exclude_patterns=excludes))
        self.assertTrue(support_mod.matches_indexed_code_path("Cargo.lock", patterns, exclude_patterns=excludes))


if __name__ == "__main__":
    unittest.main()
