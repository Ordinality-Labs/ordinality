"""Unit tests for SCIP quality telemetry, null-field compatibility, and SCIP workflow contracts."""

from __future__ import annotations

import json
import os
import subprocess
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
            ".github/npm-tools/package-lock.json",
            "npm --prefix .github/npm-tools ci --ignore-scripts",
            ".github/npm-tools/node_modules/.bin/scip-python index",
            "--target-only scripts",
            ".github/npm-tools/node_modules/.bin/scip-typescript index",
            "--cwd editors/vscode",
            ".github/npm-tools/node_modules/.bin/spannercg",
            '--scip "$scip_dir"',
            ".spannercgignore",
            "HAS_WIF_INDEX_SA: ${{ vars.GCP_WIF_INDEX_SERVICE_ACCOUNT != '' }}",
            "service_account: ${{ vars.GCP_WIF_INDEX_SERVICE_ACCOUNT }}",
            "SPANNERCG_SPANNER_DATABASE: ${{ vars.SPANNERCG_DATABASE || '' }}",
            "SPANNERCG_REGISTRY_REPO_ID: ${{ vars.SPANNERCG_REPO_ID || 'Ordinality-Labs/ordinality' }}",
            "SPANNER_DISABLE_BUILTIN_METRICS: 'true'",
        ):
            self.assertIn(expected, wf_text)
        self.assertNotIn("npx --yes", wf_text)
        self.assertLess(
            wf_text.index("npm --prefix .github/npm-tools ci --ignore-scripts"),
            wf_text.index("google-github-actions/auth@"),
        )
        self.assertNotIn("GCP_WIF_SERVICE_ACCOUNT", wf_text)
        # Root Cargo.toml does not absorb standalone sidecars, and pinned rust-toolchain.toml / .gitignore remain intact.
        root_cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        for sidecar in ("ord-mcp", "ord-tui", "sentry-telemetry"):
            self.assertNotIn(f"sidecars/{sidecar}", root_cargo_toml)
        self.assertIn('channel = "1.100.1"', (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        self.assertIn("*.scip", (ROOT / ".gitignore").read_text(encoding="utf-8"))

    @staticmethod
    def _extract_scip_gate_bash_script() -> str:
        wf_text = (ROOT / ".github" / "workflows" / "spannercg-scip-index.yml").read_text(encoding="utf-8")
        lines = wf_text.splitlines()
        in_gate = False
        in_run = False
        script_lines: list[str] = []
        run_indent = 0
        for line in lines:
            if not in_gate:
                if line.strip() == "- name: Check SpannerCG WIF credentials":
                    in_gate = True
                continue
            if not in_run:
                if line.strip() == "run: |":
                    in_run = True
                    run_indent = len(line) - len(line.lstrip())
                continue
            if line.strip() == "":
                script_lines.append("")
                continue
            indent = len(line) - len(line.lstrip())
            if indent <= run_indent:
                break
            script_lines.append(line[run_indent + 2 :])
        assert script_lines, "failed to extract Check SpannerCG WIF credentials bash script"
        return "\n".join(script_lines) + "\n"

    def test_scip_index_workflow_gate_requires_index_sa_and_fails_closed_on_push(self) -> None:
        if os.name == "nt":
            self.skipTest("bash workflow gate execution test is POSIX-only")
        gate_script = self._extract_scip_gate_bash_script()
        cases = (
            (
                "push_missing_index_sa_fails_closed",
                {
                    "EVENT_NAME": "push",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_INDEX_SA": "false",
                },
                1,
                "enabled=false",
                ("GCP_WIF_INDEX_SERVICE_ACCOUNT",),
            ),
            (
                "push_missing_provider_fails_closed",
                {
                    "EVENT_NAME": "push",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_INDEX_SA": "true",
                },
                1,
                "enabled=false",
                ("GCP_WIF_PROVIDER",),
            ),
            (
                "schedule_missing_index_sa_fails_closed",
                {
                    "EVENT_NAME": "schedule",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_INDEX_SA": "false",
                },
                1,
                "enabled=false",
                ("GCP_WIF_INDEX_SERVICE_ACCOUNT",),
            ),
            (
                "workflow_dispatch_missing_both_fails_closed",
                {
                    "EVENT_NAME": "workflow_dispatch",
                    "HAS_WIF_PROVIDER": "false",
                    "HAS_WIF_INDEX_SA": "false",
                },
                1,
                "enabled=false",
                ("GCP_WIF_PROVIDER", "GCP_WIF_INDEX_SERVICE_ACCOUNT"),
            ),
            (
                "push_with_provider_and_index_sa_enables_publish",
                {
                    "EVENT_NAME": "push",
                    "HAS_WIF_PROVIDER": "true",
                    "HAS_WIF_INDEX_SA": "true",
                },
                0,
                "enabled=true",
                (),
            ),
        )
        for label, extra_env, expected_rc, expected_enabled, expected_missing in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                gh_out = Path(tmp) / "github_output.txt"
                gh_summary = Path(tmp) / "github_step_summary.md"
                gh_out.write_text("", encoding="utf-8")
                gh_summary.write_text("", encoding="utf-8")
                env = {
                    **os.environ,
                    **extra_env,
                    "GITHUB_OUTPUT": str(gh_out),
                    "GITHUB_STEP_SUMMARY": str(gh_summary),
                }
                proc = subprocess.run(
                    ["bash", "-c", gate_script],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                self.assertEqual(proc.returncode, expected_rc, f"{label}: {proc.stdout}\n{proc.stderr}")
                out_text = gh_out.read_text(encoding="utf-8")
                self.assertIn(expected_enabled, out_text, f"{label}: {out_text}")
                summary_text = gh_summary.read_text(encoding="utf-8")
                for missing_var in expected_missing:
                    self.assertIn(missing_var, summary_text, f"{label}: {summary_text}")
                    self.assertIn(missing_var, proc.stdout, f"{label}: {proc.stdout}")
                if expected_rc != 0:
                    self.assertIn("::error::", proc.stdout, f"{label}: {proc.stdout}")
                    self.assertIn("infra/pulumi/README.md", summary_text, f"{label}: {summary_text}")

    def test_scip_index_workflow_parallelizes_with_caches_push_filters_and_scoped_permissions(self) -> None:
        wf_text = (ROOT / ".github" / "workflows" / "spannercg-scip-index.yml").read_text(encoding="utf-8")
        self.assertNotIn("npx --yes", wf_text)
        for expected in (
            "paths:",
            "'Cargo.toml'",
            "'Cargo.lock'",
            "'crates/**'",
            "'sidecars/**'",
            "'scripts/**'",
            "'editors/vscode/**'",
            "'rust-toolchain.toml'",
            "'.spannercgignore'",
            "'spannercg.json'",
            "'.github/workflows/spannercg-scip-index.yml'",
            "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0",
            "scip-cargo-target-${{ matrix.target }}-",
            "path: .github/npm-tools/node_modules",
            "hashFiles('.github/npm-tools/package-lock.json')",
            "npm --prefix .github/npm-tools ci --ignore-scripts",
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
            "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
            "retention-days: 1",
            "pattern: scip-*",
            "merge-multiple: true",
            "needs: [gate, index_rust, index_python, index_typescript]",
        ):
            self.assertIn(expected, wf_text)
        for forbidden in ("~/.cache/scip-python-cli", "~/.cache/scip-typescript-cli", "~/.cache/spannercg-cli"):
            self.assertNotIn(forbidden, wf_text)
        publish_section = wf_text.split("\n  publish:\n", 1)[1]
        self.assertLess(
            publish_section.index("npm --prefix .github/npm-tools ci --ignore-scripts"),
            publish_section.index("google-github-actions/auth@"),
        )
        self.assertEqual(wf_text.count("id-token: write"), 1)

    def test_scip_index_workflow_cancels_push_indexing_and_protects_publish(self) -> None:
        try:
            from scripts.automation.test_workflow_concurrency import (
                eval_cancel_in_progress,
                eval_group,
                extract_concurrency_configs,
            )
        except ModuleNotFoundError:
            from test_workflow_concurrency import (
                eval_cancel_in_progress,
                eval_group,
                extract_concurrency_configs,
            )
        text = (ROOT / ".github" / "workflows" / "spannercg-scip-index.yml").read_text(encoding="utf-8")
        configs = {c.scope: c for c in extract_concurrency_configs(text)}
        self.assertNotIn("workflow", configs)
        for job_name in ("index_rust", "index_python", "index_typescript", "publish"):
            self.assertIn(f"job:{job_name}", configs)

        push_a = {
            "github.event_name": "push",
            "github.ref": "refs/heads/main",
            "github.run_id": "6001",
            "matrix.target": "rust-root",
        }
        push_b = {**push_a, "github.run_id": "6002"}
        push_other_target = {**push_a, "matrix.target": "rust-ord-mcp"}

        for job_name in ("index_rust", "index_python", "index_typescript"):
            cfg = configs[f"job:{job_name}"]
            with self.subTest(job=job_name):
                self.assertTrue(eval_cancel_in_progress(cfg.cancel_in_progress, push_a))
                self.assertEqual(eval_group(cfg.group, push_a), eval_group(cfg.group, push_b))
                for non_push in ("schedule", "workflow_dispatch"):
                    ev_a = {**push_a, "github.event_name": non_push, "github.run_id": "6010"}
                    ev_b = {**push_a, "github.event_name": non_push, "github.run_id": "6011"}
                    self.assertFalse(eval_cancel_in_progress(cfg.cancel_in_progress, ev_a))
                    self.assertNotEqual(eval_group(cfg.group, ev_a), eval_group(cfg.group, push_a))
                    self.assertNotEqual(eval_group(cfg.group, ev_a), eval_group(cfg.group, ev_b))

        rust_cfg = configs["job:index_rust"]
        self.assertNotEqual(
            eval_group(rust_cfg.group, push_a),
            eval_group(rust_cfg.group, push_other_target),
        )

        pub_cfg = configs["job:publish"]
        for event_name in ("push", "schedule", "workflow_dispatch"):
            ev = {**push_a, "github.event_name": event_name}
            self.assertFalse(eval_cancel_in_progress(pub_cfg.cancel_in_progress, ev))
            self.assertEqual(eval_group(pub_cfg.group, ev), "spannercg-scip-publish-refs/heads/main")

    def test_scip_index_workflow_is_sole_spannercg_writer_and_chains_stitch_sync(self) -> None:
        from scripts.automation.test_stitch_loop_sync_workflow import _extract_trigger_list_field
        from scripts.automation.test_workflow_concurrency import extract_on_triggers

        workflows_dir = ROOT / ".github" / "workflows"
        index_sa_writers: list[str] = []
        spannercg_write_workflows: list[str] = []
        for wf_path in sorted(workflows_dir.glob("*.yml")):
            wf_text = wf_path.read_text(encoding="utf-8")
            if "GCP_WIF_INDEX_SERVICE_ACCOUNT" in wf_text:
                index_sa_writers.append(wf_path.name)
            if "spannercg sync" in wf_text or "--no-local-state" in wf_text:
                spannercg_write_workflows.append(wf_path.name)

        self.assertEqual(index_sa_writers, ["spannercg-scip-index.yml"])
        self.assertEqual(spannercg_write_workflows, ["spannercg-scip-index.yml"])

        scip_text = (workflows_dir / "spannercg-scip-index.yml").read_text(encoding="utf-8")
        sync_text = (workflows_dir / "stitch-loop-sync.yml").read_text(encoding="utf-8")
        scip_triggers = extract_on_triggers(scip_text)
        sync_triggers = extract_on_triggers(sync_text)

        self.assertEqual(
            _extract_trigger_list_field(sync_triggers["push"], "paths-ignore"),
            _extract_trigger_list_field(scip_triggers["push"], "paths"),
        )
        self.assertEqual(
            _extract_trigger_list_field(sync_triggers["workflow_run"], "workflows"),
            ["SpannerCG SCIP Index"],
        )
        self.assertEqual(
            _extract_trigger_list_field(sync_triggers["workflow_run"], "types"),
            ["completed"],
        )
        self.assertEqual(
            _extract_trigger_list_field(sync_triggers["workflow_run"], "branches"),
            ["main"],
        )
        self.assertNotIn("GCP_WIF_INDEX_SERVICE_ACCOUNT", sync_text)
        self.assertNotIn("spannercg sync", sync_text)