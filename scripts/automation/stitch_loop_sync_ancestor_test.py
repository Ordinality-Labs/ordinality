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
from unittest import mock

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
            ("docs_nested_python", "docs/prototypes/audit.py"),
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

    def test_ancestor_parity_shallow_clone_fast_fails_without_fetch_when_head_modifies_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            origin_work = _init_mini_git_repo(tmp_path / "origin-work")
            base_sha = SYNC.resolve_commit_sha(origin_work)

            # Add 4 non-code commits so base_sha falls outside depth=2.
            for idx in range(4):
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

            # Final HEAD commit modifies an indexed code path alongside a non-ignored file.
            code_file = origin_work / "crates" / "pqvcs-kernel" / "lib.rs"
            code_file.parent.mkdir(parents=True, exist_ok=True)
            code_file.write_text("pub fn changed() {}\n", encoding="utf-8")
            (origin_work / "README.md").write_text("# Mixed final commit\n", encoding="utf-8")
            subprocess.run(
                ["git", "add", "."],
                cwd=str(origin_work),
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                ["git", "commit", "-m", "feat: mixed head commit"],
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

            real_run = subprocess.run
            git_commands: list[list[str]] = []

            def spy_run(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "git":
                    git_commands.append(list(cmd))
                return real_run(cmd, *args, **kwargs)

            support_mod = SYNC._import_support()
            with mock.patch("subprocess.run", side_effect=spy_run):
                err = support_mod.check_spannercg_ancestor_parity(shallow_repo, base_sha, head_sha)

            self.assertIsNotNone(err)
            assert err is not None
            self.assertIn("indexed code paths changed", err)
            self.assertIn("crates/pqvcs-kernel/lib.rs", err)
            fetch_cmds = [cmd for cmd in git_commands if len(cmd) > 1 and cmd[1] == "fetch"]
            self.assertEqual(fetch_cmds, [], f"expected zero git fetch calls, got {fetch_cmds}")

    def test_run_sync_records_snapshot_validate_s_on_validation_error(self) -> None:
        base_env = {"PATH": os.environ.get("PATH", "")}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _init_mini_git_repo(tmp_path / "repo")
            head_sha = SYNC.resolve_commit_sha(repo)

            cg_file = tmp_path / "spannercg.json"
            cg_file.write_text(
                json.dumps(
                    {**_sample_spannercg(), "commit_sha": "f" * 40, "indexed_commit_sha": "f" * 40}
                ),
                encoding="utf-8",
            )
            telemetry_out = tmp_path / "telemetry.json"
            summary_out = tmp_path / "summary.md"

            # Advance monotonic clock during validate_spannercg_block to verify non-zero elapsed duration.
            from scripts.automation import stitch_snapshot

            real_validate = stitch_snapshot.validate_spannercg_block
            clock = [100.0]

            def fake_monotonic() -> float:
                return clock[0]

            def timed_validate(*args, **kwargs):
                clock[0] += 0.345
                return real_validate(*args, **kwargs)

            stderr_buf = io.StringIO()
            with (
                mock.patch.object(SYNC.time, "monotonic", side_effect=fake_monotonic),
                mock.patch.object(stitch_snapshot, "validate_spannercg_block", side_effect=timed_validate),
                redirect_stdout(io.StringIO()),
                redirect_stderr(stderr_buf),
            ):
                rc, tel = SYNC.run_sync(
                    repo_root=repo,
                    dry_run=True,
                    compact=True,
                    env=base_env,
                    spannercg_json=cg_file,
                    commit_sha=head_sha,
                    telemetry_out=telemetry_out,
                    step_summary=summary_out,
                )

            self.assertEqual(rc, 1)
            self.assertEqual(tel["status"], "error")
            self.assertAlmostEqual(tel["snapshot_validate_s"], 0.345, places=4)
            emitted = json.loads(telemetry_out.read_text(encoding="utf-8").strip())
            self.assertAlmostEqual(emitted["snapshot_validate_s"], 0.345, places=4)
            summary_md = summary_out.read_text(encoding="utf-8")
            self.assertIn("validate=`0.345s`", summary_md)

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


if __name__ == "__main__":
    unittest.main()
