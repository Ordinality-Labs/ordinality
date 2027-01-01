"""Integration tests for Git-backed file-size ratchet policy."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_file_size_ratchet


BASELINE = Path("scripts/file-size-ratchet-baseline.json")
PROTOTYPE = Path("docs/prototypes/app.js")


class GitFileSizeRatchetTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "subject"
        self.root.mkdir()
        self.git("init", "-q", "-b", "main")
        self.lines = [f"// line {i}\n" for i in range(820)]
        self.write(self.root, PROTOTYPE, "".join(self.lines))
        self.write(self.root, BASELINE, self.baseline(820))
        self.commit("initial trunk")
        self.base = self.git("rev-parse", "HEAD")

    @staticmethod
    def write(root: Path, path: Path, text: str) -> None:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")

    @staticmethod
    def baseline(cap: int) -> str:
        return json.dumps({"max_lines": 800, "allowlist": {PROTOTYPE.as_posix(): cap}})

    def git(self, *args: str, root: Path | None = None) -> str:
        result = subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com", "-c",
             "commit.gpgsign=false", *args],
            cwd=root or self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout.strip()

    def commit(self, message: str) -> None:
        self.git("add", "-A")
        self.git("commit", "-qm", message)

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            try:
                returncode = check_file_size_ratchet.main(argv)
            except SystemExit as exc:
                returncode = exc.code if isinstance(exc.code, int) else 1
        return returncode, stdout_buf.getvalue(), stderr_buf.getvalue()

    def check(self, *args: str, status: int = 0, root: Path | None = None) -> str:
        returncode, stdout, stderr = self._run_cli(
            ["--root", str(root or self.root), "--check-slack", *args]
        )
        output = stdout + stderr
        self.assertEqual(returncode, status, output)
        return output

    def test_parallel_shrinks_land_in_either_order_without_baseline_edits(self) -> None:
        for branch, start in (("first", 20), ("second", 600)):
            self.git("switch", "-q", "-c", branch, self.base)
            self.write(self.root, PROTOTYPE, "".join(self.lines[:start] + self.lines[start + 3:]))
            self.commit(branch)
            self.check("--base-ref", self.base)

        for target, parents in (("merge-a", ("first", "second")), ("merge-b", ("second", "first"))):
            with self.subTest(order=parents):
                self.git("switch", "-q", "-c", target, self.base)
                for branch in parents:
                    self.git("merge", "--no-ff", "--no-edit", branch)
                    self.check("--base-ref", "HEAD^1")
                self.assertEqual(len((self.root / PROTOTYPE).read_text().splitlines()), 814)
                self.assertEqual(self.git("diff", self.base, "--name-only"), PROTOTYPE.as_posix())

    def test_docs_only_regrowth_fails_below_old_cap_without_an_explicit_edit(self) -> None:
        self.write(self.root, PROTOTYPE, "".join(self.lines[:-5]))
        self.commit("shrink prototype without editing baseline")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.write(self.root, PROTOTYPE, "".join(self.lines[:-1]))
        self.commit("regrow prototype")
        self.assertEqual(self.git("diff", "HEAD^1", "--name-only"), PROTOTYPE.as_posix())
        self.assertIn("baseline of 815 lines (+4 lines)", self.check("--base-ref", "HEAD^1", status=1))
        self.assertIn("baseline of 815 lines", self.check(status=1))
        self.write(self.root, BASELINE, self.baseline(819))
        self.check("--base-ref", "HEAD^1")
        self.write(self.root, BASELINE, self.baseline(821))
        self.assertIn("exceeds current 819 lines by 2 lines", self.check("--base-ref", "HEAD^1", status=1))

    def test_shallow_ci_keeps_hard_caps_and_explicit_reference_fails_closed(self) -> None:
        shallow = self.root.parent / "shallow"
        self.git("clone", "--depth", "1", self.root.as_uri(), str(shallow))
        self.write(shallow, PROTOTYPE, "".join(self.lines[:-5]))
        self.check(root=shallow)
        self.assertIn("Cannot resolve", self.check("--base-ref", "HEAD^1", root=shallow, status=1))
        self.write(shallow, PROTOTYPE, "".join(self.lines) + "// oversized\n")
        self.assertIn("baseline of 820 lines", self.check(root=shallow, status=1))

    def test_deleted_legacy_file_requires_removing_its_allowance(self) -> None:
        self.git("rm", str(PROTOTYPE))
        self.commit("delete prototype without editing baseline")
        self.assertIn(
            f"{PROTOTYPE.as_posix()}: stale allowlist entry (cap 820 lines)",
            self.check("--base-ref", "HEAD^1", status=1),
        )
        self.write(self.root, BASELINE, json.dumps({"max_lines": 800, "allowlist": {}}))
        self.check("--base-ref", "HEAD^1")

    def test_trusted_checker_can_scan_an_export_with_its_own_baseline(self) -> None:
        export = self.root.parent / "export"
        self.write(export, PROTOTYPE, "".join(self.lines) + "// oversized\n")
        self.write(export, BASELINE, self.baseline(821))
        self.assertIn(
            "baseline of 820 lines",
            self.check("--baseline", str(self.root / BASELINE), root=export, status=1),
        )

    def check_pr_mode(self, *args: str, status: int = 0, root: Path | None = None) -> str:
        returncode, stdout, stderr = self._run_cli(
            ["--root", str(root or self.root), *args]
        )
        output = stdout + stderr
        self.assertEqual(returncode, status, output)
        return output

    def test_pr_mode_allows_deleting_or_shrinking_allowlisted_file_without_baseline_edit(self) -> None:
        # Shrinking below 800 lines passes without modifying the baseline.
        self.write(self.root, PROTOTYPE, "".join(self.lines[:750]))
        self.commit("shrink prototype below 800 without editing baseline")
        self.check_pr_mode("--base-ref", "HEAD^1")
        self.check_pr_mode()

        # Deleting an allowlisted file passes without modifying the baseline.
        self.git("rm", str(PROTOTYPE))
        self.commit("delete allowlisted file without editing baseline")
        self.check_pr_mode("--base-ref", "HEAD^1")
        self.check_pr_mode()

        # Explicit --tighten-baseline compacts the stale entry.
        self.check_pr_mode("--tighten-baseline")
        self.assertEqual(json.loads((self.root / BASELINE).read_text())["allowlist"], {})

    def test_pr_mode_blocks_regrowth_above_base_ref_and_cap_increases(self) -> None:
        self.write(self.root, PROTOTYPE, "".join(self.lines[:-10]))
        self.commit("shrink prototype to 810 without editing baseline")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")

        # Regrowing from 810 -> 815 fails even though recorded JSON cap is 820.
        self.write(self.root, PROTOTYPE, "".join(self.lines[:-5]))
        self.commit("regrow prototype to 815")
        self.assertIn(
            "baseline of 810 lines (+5 lines)",
            self.check_pr_mode("--base-ref", "HEAD^1", status=1),
        )
        self.assertIn("baseline of 810 lines", self.check_pr_mode(status=1))

        # Partially lowering the JSON cap to 815 still fails against base-ref 810.
        self.write(self.root, BASELINE, self.baseline(815))
        self.assertIn(
            "baseline of 810 lines (+5 lines)",
            self.check_pr_mode("--base-ref", "HEAD^1", status=1),
        )

        # Raising a baseline cap above base commit is rejected even if file stays <= 810.
        self.write(self.root, PROTOTYPE, "".join(self.lines[:-10]))
        self.write(self.root, BASELINE, self.baseline(825))
        self.assertIn(
            "allowlist cap increased from 820 to 825 lines",
            self.check_pr_mode("--base-ref", "HEAD^1", status=1),
        )

        # Adding a new allowlist entry relative to base commit is rejected.
        self.write(
            self.root,
            BASELINE,
            json.dumps({"max_lines": 800, "allowlist": {PROTOTYPE.as_posix(): 820, "docs/prototypes/new.js": 850}}),
        )
        self.assertIn(
            "new allowlist entry (cap 850 lines)",
            self.check_pr_mode("--base-ref", "HEAD^1", status=1),
        )

    def test_pr_mode_shallow_checkout_falls_back_cleanly_to_recorded_caps(self) -> None:
        shallow = self.root.parent / "shallow-pr"
        self.git("clone", "--depth", "1", self.root.as_uri(), str(shallow))
        self.write(shallow, PROTOTYPE, "".join(self.lines[:-5]))
        self.check_pr_mode(root=shallow)
        self.write(shallow, PROTOTYPE, "".join(self.lines) + "// over\n")
        self.assertIn("baseline of 820 lines", self.check_pr_mode(root=shallow, status=1))

    def test_ratchet_caps_reuses_working_metrics_for_unchanged_files_and_falls_back(self) -> None:
        unchanged = Path("docs/prototypes/unchanged.js")
        modified = Path("docs/prototypes/modified.js")
        deleted = Path("docs/prototypes/deleted.js")
        self.write(self.root, unchanged, "".join(f"// u {i}\n" for i in range(810)))
        self.write(self.root, modified, "".join(f"// m {i}\n" for i in range(815)))
        self.write(self.root, deleted, "".join(f"// d {i}\n" for i in range(812)))
        self.write(
            self.root,
            BASELINE,
            json.dumps(
                {
                    "max_lines": 800,
                    "allowlist": {
                        PROTOTYPE.as_posix(): 820,
                        unchanged.as_posix(): 810,
                        modified.as_posix(): 815,
                        deleted.as_posix(): 812,
                    },
                }
            ),
        )
        self.commit("add multiple allowlisted prototypes")
        base_commit = self.git("rev-parse", "HEAD")

        # Clean tree: all allowlisted files are unchanged, so blob batch reads are skipped.
        with mock.patch.object(
            check_file_size_ratchet,
            "read_commit_blobs_batch",
            wraps=check_file_size_ratchet.read_commit_blobs_batch,
        ) as mock_batch:
            result = check_file_size_ratchet.check_ratchet(
                self.root,
                self.root / BASELINE,
                check_slack=True,
                base_ref=base_commit,
            )
            self.assertEqual(result.all_violations, [])
            mock_batch.assert_not_called()

        # Modify one file and delete another: only those two blobs should be fetched.
        self.write(self.root, modified, "".join(f"// m {i}\n" for i in range(813)))
        (self.root / deleted).unlink()
        with mock.patch.object(
            check_file_size_ratchet,
            "read_commit_blobs_batch",
            wraps=check_file_size_ratchet.read_commit_blobs_batch,
        ) as mock_batch:
            result = check_file_size_ratchet.check_ratchet(
                self.root,
                self.root / BASELINE,
                base_ref=base_commit,
            )
            self.assertEqual(result.all_violations, [])
            mock_batch.assert_called_once()
            fetched_paths = [rel for _, rel in mock_batch.call_args.args[1]]
            self.assertEqual(fetched_paths, sorted([deleted.as_posix(), modified.as_posix()]))

        # Fallback when list_changed_files_against_ref returns None: fetch all compare_paths.
        with (
            mock.patch.object(
                check_file_size_ratchet,
                "list_changed_files_against_ref",
                return_value=None,
            ),
            mock.patch.object(
                check_file_size_ratchet,
                "read_commit_blobs_batch",
                wraps=check_file_size_ratchet.read_commit_blobs_batch,
            ) as mock_batch,
        ):
            result = check_file_size_ratchet.check_ratchet(
                self.root,
                self.root / BASELINE,
                base_ref=base_commit,
            )
            self.assertEqual(result.all_violations, [])
            mock_batch.assert_called_once()
            fetched_paths = [rel for _, rel in mock_batch.call_args.args[1]]
            self.assertEqual(
                fetched_paths,
                sorted(
                    [
                        PROTOTYPE.as_posix(),
                        deleted.as_posix(),
                        modified.as_posix(),
                        unchanged.as_posix(),
                    ]
                ),
            )

        # Direct _ratchet_caps call without working_metrics falls back to full blob reads.
        _, allowlist, test_allowlist, inline_allowlist = check_file_size_ratchet.load_baseline(
            self.root / BASELINE
        )
        with (
            mock.patch.object(
                check_file_size_ratchet,
                "list_changed_files_against_ref",
            ) as mock_changed,
            mock.patch.object(
                check_file_size_ratchet,
                "read_commit_blobs_batch",
                wraps=check_file_size_ratchet.read_commit_blobs_batch,
            ) as mock_batch,
        ):
            check_file_size_ratchet._ratchet_caps(
                self.root,
                self.root / BASELINE,
                base_commit,
                (allowlist, test_allowlist, inline_allowlist),
            )
            mock_changed.assert_not_called()
            mock_batch.assert_called_once()
            fetched_paths = [rel for _, rel in mock_batch.call_args.args[1]]
            self.assertEqual(
                fetched_paths,
                sorted(
                    [
                        PROTOTYPE.as_posix(),
                        deleted.as_posix(),
                        modified.as_posix(),
                        unchanged.as_posix(),
                    ]
                ),
            )
