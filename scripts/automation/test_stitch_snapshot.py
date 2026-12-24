"""Offline unit tests for scripts/automation/stitch_snapshot.py."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

AUTOMATION_DIR = Path(__file__).resolve().parent
if str(AUTOMATION_DIR) not in sys.path:
    sys.path.insert(0, str(AUTOMATION_DIR))

import stitch_snapshot  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]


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
    status_envelope: dict[str, object]
    if status_ok:
        status_envelope = {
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


def _create_mini_repo(base: Path, crates: list[str], doc_crates: list[str]) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    members = ", ".join(f'"crates/{name}"' for name in crates)
    (base / "Cargo.toml").write_text(
        f"[workspace]\nresolver = \"2\"\nmembers = [{members}]\n",
        encoding="utf-8",
    )
    for name in crates:
        (base / "crates" / name).mkdir(parents=True, exist_ok=True)
    (base / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    ctx_dir = base / "docs" / "agent-context"
    ctx_dir.mkdir(parents=True, exist_ok=True)
    crate_lines = "\n".join(f"- `crates/{name}/` - {name}." for name in doc_crates)
    (ctx_dir / "architecture.md").write_text(
        f"# Workspace architecture\n\n## Crates\n\n{crate_lines}\n\n## Entry points\n",
        encoding="utf-8",
    )
    (ctx_dir / "conventions.md").write_text("# Conventions\n", encoding="utf-8")
    return base


class StitchSnapshotTest(unittest.TestCase):
    def test_live_repo_crates_and_architecture_doc_match(self) -> None:
        crates = stitch_snapshot.parse_workspace_crates(ROOT)
        self.assertEqual(len(crates), 32)
        self.assertIn("pqvcs-cli-core", crates)
        self.assertIn("pqvcs-cli-wc", crates)
        self.assertIn("pqvcs-cli-git", crates)
        self.assertIn("pqvcs-hosted-client", crates)
        self.assertIn("pqvcs-wire", crates)
        self.assertIn("pqvcs-wire-test-support", crates)
        self.assertIn("pqvcs-dev-feature-unify", crates)
        self.assertIn("pqvcs-test-git-shim", crates)
        self.assertIn("pqvcs-nextest-adapter-common", crates)
        self.assertIn("pqvcs-server-proofs", crates)
        self.assertEqual(stitch_snapshot.check_context_doc_drift(ROOT), [])
        self.assertEqual(stitch_snapshot.run_offline_check(ROOT), [])

    def test_snapshot_assembly_succeeds_with_clean_tree_and_spannercg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(
                Path(tmp),
                ["pqvcs-kernel", "pqvcs-wire"],
                ["pqvcs-kernel", "pqvcs-wire"],
            )
            clean_git = {
                "branch": "main",
                "head": "2290fcf0",
                "head_full": "2" * 40,
                "dirty_count": 0,
                "dirty_sample": [],
                "recent_commits": ["2290fcf0 test commit"],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                payload = stitch_snapshot.build_snapshot(repo, spannercg=_sample_spannercg())

            self.assertEqual(payload["schema"], "ordinality.stitch.snapshot.v1")
            self.assertEqual(payload["crates"], ["pqvcs-kernel", "pqvcs-wire"])
            self.assertEqual(payload["git"]["dirty_count"], 0)
            self.assertEqual(payload["spannercg"]["project"], "ordinality-spannercg")
            self.assertTrue(payload["ordCli"]["status"]["ok"])
            self.assertIn("AGENTS.md", payload["docHashes"])
            self.assertIn("docs/agent-context/architecture.md", payload["docHashes"])

    def test_build_snapshot_rejects_dirty_working_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            dirty_git = {
                "branch": "main",
                "head": "b49b5f2a",
                "head_full": "b" * 40,
                "dirty_count": 3,
                "dirty_sample": ["M  Cargo.toml", "M  AGENTS.md", "?? tmp.txt"],
                "recent_commits": [],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=dirty_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                with self.assertRaisesRegex(ValueError, "working tree is dirty"):
                    stitch_snapshot.build_snapshot(repo, spannercg=_sample_spannercg())

    def test_build_snapshot_rejects_missing_or_invalid_spannercg(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            clean_git = {
                "branch": "main",
                "head": "2290fcf0",
                "head_full": "2" * 40,
                "dirty_count": 0,
                "dirty_sample": [],
                "recent_commits": [],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                with self.assertRaisesRegex(ValueError, "spannercg block is missing or empty"):
                    stitch_snapshot.build_snapshot(repo, spannercg=None)

        bad_errors = stitch_snapshot.validate_spannercg_block(
            {"repo": "Ordinality-Labs/ordinality", "project": "p", "status": "error"}
        )
        self.assertTrue(any("unhealthy" in e for e in bad_errors), bad_errors)
        self.assertTrue(any("positive integer" in e for e in bad_errors), bad_errors)

        cred_errors = stitch_snapshot.validate_spannercg_block(
            {**_sample_spannercg(), "api_key": "never-store-this"}
        )
        self.assertTrue(any("credential field" in e for e in cred_errors), cred_errors)

    def test_ord_cli_status_rejects_clap_argument_error_string(self) -> None:
        errors = stitch_snapshot.validate_ord_cli_envelope(
            "error: unexpected argument '--json' found\n\nUsage: ord status\n",
            "status",
        )
        self.assertTrue(errors)
        self.assertIn("invalid CLI JSON", errors[0])

    def test_context_doc_drift_detects_missing_crate_and_hash_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(
                Path(tmp),
                ["pqvcs-kernel", "pqvcs-wire", "pqvcs-nextest-adapter-common"],
                ["pqvcs-kernel"],
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 1)
            self.assertIn("pqvcs-wire", drift[0])
            self.assertIn("pqvcs-nextest-adapter-common", drift[0])

            # Fix architecture.md, capture hashes, then mutate AGENTS.md to test hash drift.
            _create_mini_repo(
                Path(tmp),
                ["pqvcs-kernel", "pqvcs-wire", "pqvcs-nextest-adapter-common"],
                ["pqvcs-kernel", "pqvcs-wire", "pqvcs-nextest-adapter-common"],
            )
            baseline_hashes = stitch_snapshot.collect_doc_hashes(repo)
            self.assertEqual(
                stitch_snapshot.check_context_doc_drift(repo, expected_hashes=baseline_hashes),
                [],
            )

            (repo / "AGENTS.md").write_text("# Agents\nUpdated guidance.\n", encoding="utf-8")
            hash_drift = stitch_snapshot.check_context_doc_drift(
                repo, expected_hashes=baseline_hashes
            )
            self.assertEqual(len(hash_drift), 1)
            self.assertIn("AGENTS.md", hash_drift[0])

    def test_cli_validate_subcommand_accepts_valid_snapshot_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _create_mini_repo(tmp_path / "repo", ["pqvcs-kernel"], ["pqvcs-kernel"])
            snapshot_file = tmp_path / "snapshot.json"
            payload = {
                "schema": "ordinality.stitch.snapshot.v1",
                "collectedAt": "2026-12-21T16:55:16+00:00",
                "repo": "ordinality",
                "git": {"branch": "main", "head": "2290fcf0", "dirty_count": 0},
                "crates": ["pqvcs-kernel"],
                "docHashes": stitch_snapshot.collect_doc_hashes(repo),
                "ordCli": _sample_ord_cli(status_ok=False),
                "spannercg": _sample_spannercg(),
            }
            snapshot_file.write_text(json.dumps(payload), encoding="utf-8")
            rc = stitch_snapshot.main(
                ["validate", str(snapshot_file), "--repo-root", str(repo)]
            )
            self.assertEqual(rc, 0)

    def test_validate_spannercg_references_resolved_pct(self) -> None:
        base = _sample_spannercg()
        self.assertEqual(stitch_snapshot.validate_spannercg_block(base), [])

        # Missing references_resolved_pct must fail.
        missing = dict(base)
        del missing["references_resolved_pct"]
        errors = stitch_snapshot.validate_spannercg_block(missing)
        self.assertTrue(any("references_resolved_pct" in e for e in errors), errors)

        # Invalid values: 0, 0.0, negative, > 100, booleans, non-numbers, non-finite.
        for bad_val in (0, 0.0, -1, -0.5, 100.01, 101, True, False, "99.2", float("nan"), float("inf")):
            candidate = {**base, "references_resolved_pct": bad_val}
            errors = stitch_snapshot.validate_spannercg_block(candidate)
            self.assertTrue(
                any("references_resolved_pct" in e for e in errors),
                f"expected error for references_resolved_pct={bad_val!r}, got {errors}",
            )

        # Valid values at top level (int and float, up to 100).
        for good_val in (1, 0.1, 99.5, 100, 100.0):
            candidate = {**base, "references_resolved_pct": good_val}
            self.assertEqual(stitch_snapshot.validate_spannercg_block(candidate), [])

        # Valid value nested under stats.
        nested = {
            "repo": "Ordinality-Labs/ordinality",
            "project": "ordinality-spannercg",
            "status": "ready",
            "stats": {
                "files": 741,
                "nodes": 39700,
                "edges": 195000,
                "references_resolved_pct": 98.5,
            },
        }
        self.assertEqual(stitch_snapshot.validate_spannercg_block(nested), [])

    def test_cli_build_compact_outputs_single_line_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = _create_mini_repo(tmp_path / "repo", ["pqvcs-kernel"], ["pqvcs-kernel"])
            spannercg_file = tmp_path / "spannercg.json"
            spannercg_file.write_text(json.dumps(_sample_spannercg()), encoding="utf-8")
            clean_git = {
                "branch": "main",
                "head": "2290fcf0",
                "head_full": "2" * 40,
                "dirty_count": 0,
                "dirty_sample": [],
                "recent_commits": ["2290fcf0 test commit"],
            }
            with (
                mock.patch.object(stitch_snapshot, "collect_git_state", return_value=clean_git),
                mock.patch.object(
                    stitch_snapshot, "collect_ord_cli", return_value=_sample_ord_cli()
                ),
            ):
                compact_buf = io.StringIO()
                with redirect_stdout(compact_buf):
                    rc_compact = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(spannercg_file),
                            "--compact",
                        ]
                    )
                pretty_buf = io.StringIO()
                with redirect_stdout(pretty_buf):
                    rc_pretty = stitch_snapshot.main(
                        [
                            "build",
                            "--repo-root",
                            str(repo),
                            "--spannercg-json",
                            str(spannercg_file),
                        ]
                    )

            self.assertEqual(rc_compact, 0)
            self.assertEqual(rc_pretty, 0)
            compact_out = compact_buf.getvalue()
            pretty_out = pretty_buf.getvalue()
            self.assertEqual(len(compact_out.splitlines()), 1)
            self.assertNotIn(": ", compact_out)
            self.assertNotIn(", ", compact_out)
            self.assertLess(len(compact_out), len(pretty_out))
            self.assertEqual(json.loads(compact_out)["schema"], "ordinality.stitch.snapshot.v1")
            self.assertEqual(json.loads(pretty_out)["schema"], "ordinality.stitch.snapshot.v1")

    def test_context_doc_drift_detects_broken_links_and_brace_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            src_dir = repo / "crates" / "pqvcs-kernel" / "src"
            src_dir.mkdir(parents=True, exist_ok=True)
            (src_dir / "alpha.rs").write_text("// alpha\n", encoding="utf-8")
            (src_dir / "beta.rs").write_text("// beta\n", encoding="utf-8")
            (repo / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")

            map_doc = repo / "docs" / "agent-context" / "map.md"
            map_doc.write_text(
                "# Map\n\n"
                "See [guide](../guide.md) and `crates/pqvcs-kernel/src/{alpha,beta}.rs`.\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Break both a relative link and a brace-expanded backticked path.
            map_doc.write_text(
                "# Map\n\n"
                "See [missing](../missing.md) and `crates/pqvcs-kernel/src/{alpha,deleted}.rs`.\n",
                encoding="utf-8",
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 2, drift)
            self.assertTrue(any("../missing.md" in err for err in drift), drift)
            self.assertTrue(
                any("crates/pqvcs-kernel/src/deleted.rs" in err for err in drift), drift
            )

    def test_validate_spannercg_rejects_retired_repo_slug(self) -> None:
        for retired_slug in ("danielrwhitaker/ordinality", "DanielRWhitaker/Ordinality"):
            errors = stitch_snapshot.validate_spannercg_block(
                {**_sample_spannercg(), "repo": retired_slug}
            )
            self.assertTrue(
                any("retired repository slug" in err for err in errors),
                f"expected retired slug error for {retired_slug!r}, got {errors}",
            )
            self.assertTrue(
                any("Ordinality-Labs/ordinality" in err for err in errors),
                f"expected canonical slug hint for {retired_slug!r}, got {errors}",
            )

    def test_run_offline_check_validates_pulumi_esc_spannercg_repo_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            # Skips cleanly when infra/pulumi/esc/ordinality-dev.yaml is absent.
            self.assertEqual(stitch_snapshot.run_offline_check(repo), [])

            esc_file = repo / "infra" / "pulumi" / "esc" / "ordinality-dev.yaml"
            esc_file.parent.mkdir(parents=True, exist_ok=True)
            esc_file.write_text(
                'values:\n  environmentVariables:\n    SPANNERCG_REPO_ID: "danielrwhitaker/ordinality"\n',
                encoding="utf-8",
            )
            retired_errors = stitch_snapshot.run_offline_check(repo)
            self.assertTrue(
                any("retired repository slug" in err for err in retired_errors),
                retired_errors,
            )

            esc_file.write_text(
                'values:\n  environmentVariables:\n    SPANNERCG_REPO_ID: "Ordinality-Labs/ordinality"\n',
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.run_offline_check(repo), [])

    def test_context_doc_drift_validates_pqvcs_crate_tokens_and_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crates = ["pqvcs-kernel", "pqvcs-sign", "pqvcs-server-ops", "pqvcs-server-proofs"]
            repo = _create_mini_repo(Path(tmp), crates, crates)
            conventions = repo / "docs" / "agent-context" / "conventions.md"
            conventions.write_text(
                "# Conventions\n\n"
                "Valid tokens: `pqvcs-kernel`, `pqvcs-sign/`, `pqvcs-server-*`, and `pqvcs-sign.exe`.\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            conventions.write_text(
                "# Conventions\n\n"
                "Stale tokens: `pqvcs-server-core`, `pqvcs-deleted/`, and `pqvcs-missing-*`.\n",
                encoding="utf-8",
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 3, drift)
            self.assertTrue(any("pqvcs-server-core" in err for err in drift), drift)
            self.assertTrue(any("pqvcs-deleted" in err for err in drift), drift)
            self.assertTrue(any("pqvcs-missing-*" in err for err in drift), drift)

    def test_context_doc_drift_detects_duplicate_at_includes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_mini_repo(Path(tmp), ["pqvcs-kernel"], ["pqvcs-kernel"])
            (repo / "AGENTS.md").write_text(
                "@.entire/agent-guide.md\n\n# Agents\n\n@.entire/stream-guide.md\n",
                encoding="utf-8",
            )
            (repo / "CLAUDE.md").write_text(
                "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md).\n",
                encoding="utf-8",
            )
            self.assertEqual(stitch_snapshot.check_context_doc_drift(repo), [])

            # Re-inserting Entire includes in CLAUDE.md duplicates AGENTS.md includes.
            (repo / "CLAUDE.md").write_text(
                "@.entire/agent-guide.md\n"
                "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md).\n"
                "@.entire/stream-guide.md\n",
                encoding="utf-8",
            )
            drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(drift), 2, drift)
            self.assertTrue(any(".entire/agent-guide.md" in err for err in drift), drift)
            self.assertTrue(any(".entire/stream-guide.md" in err for err in drift), drift)

            # Duplicate include within a single file is also caught.
            (repo / "CLAUDE.md").write_text(
                "Follow [AGENTS.md](AGENTS.md) (@AGENTS.md).\n@./AGENTS.md\n",
                encoding="utf-8",
            )
            within_file_drift = stitch_snapshot.check_context_doc_drift(repo)
            self.assertEqual(len(within_file_drift), 1, within_file_drift)
            self.assertIn("AGENTS.md", within_file_drift[0])


if __name__ == "__main__":
    unittest.main()
