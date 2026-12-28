"""Offline unit tests for compact crate digest and field pruning in stitch_snapshot."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from scripts.automation import stitch_snapshot
except ModuleNotFoundError:
    import stitch_snapshot


def _sample_spannercg() -> dict[str, object]:
    return {
        "repo": "Ordinality-Labs/ordinality",
        "project": "ordinality-spannercg",
        "instance": "spannercg-free",
        "status": "ready",
        "files": 741,
        "nodes": 39700,
        "edges": 195000,
        "references_resolved_pct": 99.2,
    }


def _sample_ord_cli(*, status_ok: bool = True) -> dict[str, object]:
    if status_ok:
        status_envelope: dict[str, object] = {
            "schema": "ordinality.cli.v1",
            "command": "status",
            "ok": True,
            "data": {
                "working_copy": "ord-change:abcd1234",
                "working_copy_prefix": "ord-chan",
                "parent": None,
                "parent_prefix": None,
                "changes": [],
                "conflicts": [],
                "unmaterialized_paths": [],
                "pending_paths": [],
                "too_large": [],
                "rescues": [],
                "portability_warnings": [],
                "git": None,
                "warnings": [],
            },
        }
    else:
        status_envelope = {
            "schema": "ordinality.cli.v1",
            "command": "status",
            "ok": False,
            "error": {
                "kind": "no_repository",
                "message": "not in an ord repository",
            },
        }
    return {
        "available": True,
        "binary": "target/debug/ord",
        "version": {
            "schema": "ordinality.cli.v1",
            "command": "version",
            "ok": True,
            "data": {
                "product": "Ordinality",
                "binary": "ord",
                "version": "0.1.0",
                "package": "pqvcs-cli",
            },
        },
        "status": status_envelope,
    }


def _create_mini_repo(base: Path, crates: list[str]) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    members = ", ".join(f'"crates/{name}"' for name in crates)
    (base / "Cargo.toml").write_text(
        f'[workspace]\nresolver = "2"\nmembers = [{members}]\n',
        encoding="utf-8",
    )
    for name in crates:
        (base / "crates" / name).mkdir(parents=True, exist_ok=True)
    (base / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    ctx_dir = base / "docs" / "agent-context"
    ctx_dir.mkdir(parents=True, exist_ok=True)
    crate_lines = "\n".join(f"- `crates/{name}/` - {name}." for name in crates)
    (ctx_dir / "architecture.md").write_text(
        f"# Workspace architecture\n\n## Crates\n\n{crate_lines}\n\n## Entry points\n",
        encoding="utf-8",
    )
    return base


class StitchSnapshotCompactTest(unittest.TestCase):
    def test_validate_snapshot_accepts_full_and_compact_crates_and_rejects_mismatches(self) -> None:
        crates = ["pqvcs-kernel", "pqvcs-wire"]
        expected_sha = hashlib.sha256("\n".join(sorted(crates)).encode("utf-8")).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            base_payload = {
                "schema": stitch_snapshot.SNAPSHOT_SCHEMA,
                "collectedAt": "2026-12-21T16:55:16+00:00",
                "repo": "ordinality",
                "git": {"branch": "main", "head": "2290fcf0", "head_full": "2" * 40, "dirty_count": 0},
                "crates": crates,
                "docHashes": stitch_snapshot.collect_doc_hashes(repo),
                "ordCli": {"available": False, "binary": None, "version": None, "status": None},
                "spannercg": _sample_spannercg(),
            }
            self.assertEqual(stitch_snapshot.validate_snapshot(base_payload, repo_root=repo), [])
            self.assertEqual(stitch_snapshot.validate_snapshot(base_payload), [])

            compact_payload = {**base_payload, "crates": {"count": 2, "sha256": expected_sha}}
            self.assertEqual(stitch_snapshot.validate_snapshot(compact_payload, repo_root=repo), [])
            self.assertEqual(stitch_snapshot.validate_snapshot(compact_payload), [])

            wrong_count = {**base_payload, "crates": {"count": 3, "sha256": expected_sha}}
            count_errors = stitch_snapshot.validate_snapshot(wrong_count, repo_root=repo)
            self.assertTrue(any("crates summary does not match" in err for err in count_errors), count_errors)

            wrong_sha = {**base_payload, "crates": {"count": 2, "sha256": "0" * 64}}
            sha_errors = stitch_snapshot.validate_snapshot(wrong_sha, repo_root=repo)
            self.assertTrue(any("crates summary does not match" in err for err in sha_errors), sha_errors)

            for bad_crates in (
                [],
                "pqvcs-kernel",
                {"count": 0, "sha256": expected_sha},
                {"count": True, "sha256": expected_sha},
                {"count": 2, "sha256": "not-a-hex-digest"},
                {"count": 2, "sha256": expected_sha.upper()},
            ):
                bad_errors = stitch_snapshot.validate_snapshot({**base_payload, "crates": bad_crates})
                self.assertTrue(
                    any("snapshot.crates" in err for err in bad_errors),
                    f"expected crates error for {bad_crates!r}, got {bad_errors}",
                )

    def test_compact_mode_prunes_empty_fields_and_preserves_dirty_and_non_empty_values(self) -> None:
        crates = ["pqvcs-kernel", "pqvcs-wire"]
        expected_sha = hashlib.sha256("\n".join(sorted(crates)).encode("utf-8")).hexdigest()
        clean_git = {
            "branch": "main",
            "head": "2290fcf0",
            "head_full": "2" * 40,
            "dirty_count": 0,
            "dirty_sample": [],
            "recent_commits": ["2290fcf0 test commit"],
        }
        ord_cli = _sample_ord_cli(status_ok=True)
        ord_cli["status"]["data"]["warnings"] = ["keep-me"]  # type: ignore[index]

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), crates)
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(stitch_snapshot, "collect_ord_cli", return_value=ord_cli),
            ):
                compact_payload = stitch_snapshot.build_snapshot(
                    repo, spannercg=_sample_spannercg(), compact=True
                )
                full_payload = stitch_snapshot.build_snapshot(
                    repo, spannercg=_sample_spannercg(), compact=False
                )

            self.assertEqual(compact_payload["crates"], {"count": 2, "sha256": expected_sha})
            self.assertNotIn("dirty_sample", compact_payload["git"])
            self.assertEqual(compact_payload["git"]["head_full"], "2" * 40)

            compact_status_data = compact_payload["ordCli"]["status"]["data"]
            for key in stitch_snapshot.REQUIRED_STATUS_DATA_KEYS:
                self.assertIn(key, compact_status_data)
            self.assertEqual(compact_status_data["working_copy_prefix"], "ord-chan")
            self.assertEqual(compact_status_data["warnings"], ["keep-me"])
            for pruned_key in ("parent", "parent_prefix", "unmaterialized_paths", "pending_paths", "too_large", "git"):
                self.assertNotIn(pruned_key, compact_status_data)

            # Full payload and original mocked inputs remain untouched.
            self.assertEqual(full_payload["crates"], crates)
            self.assertEqual(full_payload["git"]["dirty_sample"], [])
            self.assertIn("parent", full_payload["ordCli"]["status"]["data"])
            self.assertIn("too_large", full_payload["ordCli"]["status"]["data"])

            # Dirty worktree retains dirty_sample for --allow-dirty and error previews.
            dirty_git = {**clean_git, "dirty_count": 2, "dirty_sample": ["M  Cargo.toml", "?? tmp.txt"]}
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=dirty_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli(status_ok=False)
                ),
            ):
                dirty_compact = stitch_snapshot.build_snapshot(
                    repo, spannercg=_sample_spannercg(), require_clean=False, compact=True
                )
                self.assertEqual(dirty_compact["git"]["dirty_sample"], ["M  Cargo.toml", "?? tmp.txt"])
                self.assertFalse(dirty_compact["ordCli"]["status"]["ok"])
                self.assertEqual(dirty_compact["ordCli"]["status"]["error"]["kind"], "no_repository")

                with self.assertRaisesRegex(ValueError, "Cargo.toml"):
                    stitch_snapshot.build_snapshot(
                        repo, spannercg=_sample_spannercg(), require_clean=True, compact=True
                    )
