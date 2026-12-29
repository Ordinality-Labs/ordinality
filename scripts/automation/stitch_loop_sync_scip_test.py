"""Unit tests for SCIP quality telemetry, null-field compatibility, and SCIP workflow contracts."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts import stitch_loop_sync as SYNC
from scripts.automation import stitch_snapshot
from scripts.automation.test_stitch_loop_sync import (
    ROOT,
    _init_mini_git_repo,
    _sample_spannercg,
)


class StitchLoopSyncScipTest(unittest.TestCase):
    def test_spannercg_cli_status_preserves_scip_quality_metrics_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            mini_repo = _init_mini_git_repo(tmp_path / "repo")
            head_sha = SYNC.resolve_commit_sha(mini_repo)
            cli_payload = {
                "scope": "repo",
                "version": "0.1.19",
                "repo": {
                    "identity": {
                        "repoId": "Ordinality-Labs/ordinality",
                        "graphDatabase": "cg-ordinality-labs-ordinality",
                    },
                    "freshness": {
                        "headShaShort": head_sha[:8],
                        "headShaFull": head_sha,
                    },
                    "scale": {"files": 2533, "nodes": 98210, "edges": 512040},
                    "quality": {
                        "refResolutionPct": 91.8,
                        "compilerVerifiedPct": 88.4,
                        "scipCoveragePct": 94.2,
                        "unresolvedRefs": 412,
                        "topUnresolvedRefs": [
                            {"name": "pqvcs_kernel::commit::CommitId", "count": 47},
                            {"name": "ord_mcp::protocol|Request", "count": 19},
                        ],
                    },
                    "status": "healthy",
                },
            }
            cg_file = tmp_path / "spannercg-cli-scip.json"
            cg_file.write_text(json.dumps(cli_payload), encoding="utf-8")
            snapshot_file = tmp_path / "snapshot.json"
            telemetry_file = tmp_path / "telemetry.json"
            summary_file = tmp_path / "summary.md"
            rc, telemetry = SYNC.run_sync(
                repo_root=mini_repo,
                env={
                    "SPANNERCG_PROJECT": "ordinality-spannercg",
                    "SPANNERCG_INSTANCE": "spannercg-free",
                    "SPANNERCG_REPO_ID": "Ordinality-Labs/ordinality",
                },
                dry_run=True,
                compact=True,
                spannercg_json=cg_file,
                snapshot_out=snapshot_file,
                telemetry_out=telemetry_file,
                step_summary=summary_file,
                skip_doc_drift_check=True,
            )
            self.assertEqual(rc, 0, telemetry)
            self.assertEqual(telemetry["references_resolved_pct"], 91.8)
            self.assertEqual(telemetry["compiler_verified_pct"], 88.4)
            self.assertEqual(telemetry["scip_coverage_pct"], 94.2)
            self.assertEqual(telemetry["unresolved_refs"], 412)
            self.assertEqual(
                telemetry["top_unresolved_refs"],
                [
                    {"name": "pqvcs_kernel::commit::CommitId", "count": 47},
                    {"name": "ord_mcp::protocol|Request", "count": 19},
                ],
            )
            snap = json.loads(snapshot_file.read_text(encoding="utf-8"))
            self.assertEqual(snap["spannercg"]["compiler_verified_pct"], 88.4)
            self.assertEqual(snap["spannercg"]["scip_coverage_pct"], 94.2)
            self.assertEqual(snap["spannercg"]["unresolved_refs"], 412)
            summary_md = summary_file.read_text(encoding="utf-8")
            self.assertIn("| Compiler Verified | `88.4%` |", summary_md)
            self.assertIn("| SCIP Coverage | `94.2%` |", summary_md)
            self.assertIn("| Unresolved References | `412` |", summary_md)
            self.assertIn("`pqvcs_kernel::commit::CommitId` (47)", summary_md)
            self.assertIn("`ord_mcp::protocol/Request` (19)", summary_md)

    def test_scip_quality_optional_and_null_fields_remain_backward_compatible(self) -> None:
        null_cli_payload = {
            "scope": "repo",
            "repo": {
                "identity": {"repoId": "Ordinality-Labs/ordinality"},
                "scale": {"files": 1751, "nodes": 67827, "edges": 359513},
                "quality": {
                    "refResolutionPct": 57.4,
                    "compilerVerifiedPct": None,
                    "scipCoveragePct": None,
                    "unresolvedRefs": None,
                    "topUnresolvedRefs": [],
                },
                "status": "healthy",
            },
        }
        normalized = SYNC._import_support().normalize_spannercg_cli_status(
            null_cli_payload,
            env={"SPANNERCG_PROJECT": "ordinality-spannercg", "SPANNERCG_INSTANCE": "spannercg-free"},
            canonical_repo="Ordinality-Labs/ordinality",
        )
        self.assertEqual(normalized["references_resolved_pct"], 57.4)
        self.assertNotIn("compiler_verified_pct", normalized)
        self.assertNotIn("scip_coverage_pct", normalized)
        self.assertNotIn("unresolved_refs", normalized)
        self.assertEqual(normalized["top_unresolved_refs"], [])
        self.assertEqual(stitch_snapshot.validate_spannercg_block(normalized), [])

        # Explicit None values and zero values are valid; invalid types/ranges fail.
        with_nulls = {
            **_sample_spannercg(),
            "compiler_verified_pct": None,
            "scip_coverage_pct": None,
            "unresolved_refs": None,
            "top_unresolved_refs": None,
        }
        self.assertEqual(stitch_snapshot.validate_spannercg_block(with_nulls), [])
        with_zeros = {
            **_sample_spannercg(),
            "compiler_verified_pct": 0.0,
            "scip_coverage_pct": 0,
            "unresolved_refs": 0,
            "top_unresolved_refs": [],
        }
        self.assertEqual(stitch_snapshot.validate_spannercg_block(with_zeros), [])
        for bad_field, bad_val in (
            ("compiler_verified_pct", -1),
            ("scip_coverage_pct", 101),
            ("unresolved_refs", -5),
            ("top_unresolved_refs", "not-a-list"),
        ):
            errs = stitch_snapshot.validate_spannercg_block({**_sample_spannercg(), bad_field: bad_val})
            self.assertTrue(any(bad_field in e for e in errs), f"{bad_field}={bad_val!r}: {errs}")

        summary_md = SYNC._import_support().render_step_summary({"status": "ok", "references_resolved_pct": 57.4})
        self.assertIn("| Compiler Verified | `n/a` |", summary_md)
        self.assertIn("| SCIP Coverage | `n/a` |", summary_md)
        self.assertIn("| Unresolved References | `n/a` |", summary_md)
        self.assertIn("| Top Unresolved References | `none` |", summary_md)

    def test_scip_index_workflow_covers_all_languages_and_preserves_workspace_boundaries(self) -> None:
        wf_path = ROOT / ".github" / "workflows" / "spannercg-scip-index.yml"
        self.assertTrue(wf_path.is_file(), "missing .github/workflows/spannercg-scip-index.yml")
        wf_text = wf_path.read_text(encoding="utf-8")
        for expected in (
            "google-github-actions/auth@",
            "./actions/setup-rust-toolchain",
            "rustup component add rust-analyzer",
            "rust-analyzer scip . --output",
            "rust-analyzer scip sidecars/ord-mcp --output",
            "rust-analyzer scip sidecars/ord-tui --output",
            "rust-analyzer scip sidecars/sentry-telemetry --output",
            "@sourcegraph/scip-python@",
            "--target-only scripts",
            "@sourcegraph/scip-typescript@",
            "--cwd editors/vscode",
            "@google-cloud/spannercg@0.1.19",
            "SPANNERCG_REGISTRY_REPO_ID:",
            "SPANNERCG_SPANNER_DATABASE:",
            "SPANNER_DISABLE_BUILTIN_METRICS: 'true'",
            '--scip "$scip_dir"',
            ".spannercgignore",
        ):
            self.assertIn(expected, wf_text)
        # Root Cargo.toml does not absorb standalone sidecars, and pinned rust-toolchain.toml / .gitignore remain intact.
        root_cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        for sidecar in ("ord-mcp", "ord-tui", "sentry-telemetry"):
            self.assertNotIn(f"sidecars/{sidecar}", root_cargo_toml)
        self.assertIn('channel = "1.100.1"', (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        self.assertIn("*.scip", (ROOT / ".gitignore").read_text(encoding="utf-8"))
