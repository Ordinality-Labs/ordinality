"""Unit tests for SCIP quality telemetry, null-field compatibility, and SCIP workflow contracts."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import stitch_loop_sync as SYNC
from scripts.automation import scip_index_helper as SCIP_HELPER
from scripts.automation import stitch_snapshot
from scripts.automation import sync_scip_ignores as SYNC_IGNORES
from scripts.automation.agent_navigation_hygiene_support import (
    is_ignored_by_patterns,
    parse_ignore_patterns,
    parse_spannercg_json_excludes,
)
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
            "extra_components: rust-analyzer",
            "save: ${{ github.ref == 'refs/heads/main' }}",
            "scip_index_helper.py prepare-rust-root",
            "scip_index_helper.py prepare-rust-sidecar",
            "scip_index_helper.py restore-rust-root",
            "scip_index_helper.py filter-rust-root",
            'rust-analyzer scip . \\\n                --config-path "$ra_config"',
            'rust-analyzer scip sidecars/ord-mcp \\\n                --config-path "$ra_config"',
            'rust-analyzer scip sidecars/ord-tui \\\n                --config-path "$ra_config"',
            'rust-analyzer scip sidecars/sentry-telemetry \\\n                --config-path "$ra_config"',
            ".github/npm-tools/package-lock.json",
            "npm --prefix .github/npm-tools ci --ignore-scripts",
            ".github/npm-tools/node_modules/.bin/scip-python index",
            "--target-only scripts",
            "--target-only docs",
            "--target-only site/deploy_alert_issue.py",
            ".github/npm-tools/node_modules/.bin/scip-typescript index",
            "cwd: editors/vscode",
            "cwd: infra/pulumi",
            "cwd: infra/pulumi/policy",
            "lockfile: editors/vscode/package-lock.json",
            "lockfile: infra/pulumi/package-lock.json",
            "lockfile: infra/pulumi/policy/package-lock.json",
            ".github/scip/js",
            "scip_index_helper.py verify-and-normalize",
            ".github/npm-tools/node_modules/.bin/spannercg",
            '--scip "$scip_dir"',
            ".spannercgignore",
            "HAS_WIF_INDEX_SA: ${{ vars.GCP_WIF_INDEX_SERVICE_ACCOUNT != '' }}",
            "service_account: ${{ vars.GCP_WIF_INDEX_SERVICE_ACCOUNT }}",
            "SPANNERCG_DATABASE_OVERRIDE: ${{ vars.SPANNERCG_DATABASE }}",
            'export SPANNERCG_SPANNER_DATABASE="${SPANNERCG_DATABASE_OVERRIDE}"',
            "SPANNERCG_REGISTRY_REPO_ID: ${{ vars.SPANNERCG_REPO_ID || 'Ordinality-Labs/ordinality' }}",
            "SPANNER_DISABLE_BUILTIN_METRICS: 'true'",
        ):
            self.assertIn(expected, wf_text)
        self.assertNotIn("SPANNERCG_SPANNER_DATABASE: ${{ vars.SPANNERCG_DATABASE || '' }}", wf_text)
        self.assertNotIn("rustup component add rust-analyzer", wf_text)
        self.assertNotIn("npx --yes", wf_text)
        self.assertLess(
            wf_text.index("npm --prefix .github/npm-tools ci --ignore-scripts"),
            wf_text.index("google-github-actions/auth@"),
        )
        self.assertNotIn("GCP_WIF_SERVICE_ACCOUNT", wf_text)
        # SCIP-only JavaScript tsconfig exists with allowJs enabled.
        js_tsconfig_path = ROOT / ".github" / "scip" / "js" / "tsconfig.json"
        self.assertTrue(js_tsconfig_path.is_file(), "missing .github/scip/js/tsconfig.json")
        js_tsconfig = json.loads(js_tsconfig_path.read_text(encoding="utf-8"))
        self.assertTrue(js_tsconfig.get("compilerOptions", {}).get("allowJs"))
        # Root Cargo.toml does not absorb standalone sidecars, and pinned rust-toolchain.toml / .gitignore remain intact.
        root_cargo_toml = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        for sidecar in ("ord-mcp", "ord-tui", "sentry-telemetry"):
            self.assertNotIn(f"sidecars/{sidecar}", root_cargo_toml)
        toolchain_text = (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
        self.assertIn('channel = "1.100.1"', toolchain_text)
        self.assertIn('components = ["clippy", "rustfmt"]', toolchain_text)
        self.assertNotIn("rust-analyzer", toolchain_text)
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
            ("push_missing_index_sa_fails_closed", {"EVENT_NAME": "push", "HAS_WIF_PROVIDER": "true", "HAS_WIF_INDEX_SA": "false"}, 1, "enabled=false", ("GCP_WIF_INDEX_SERVICE_ACCOUNT",)),
            ("push_missing_provider_fails_closed", {"EVENT_NAME": "push", "HAS_WIF_PROVIDER": "false", "HAS_WIF_INDEX_SA": "true"}, 1, "enabled=false", ("GCP_WIF_PROVIDER",)),
            ("schedule_missing_index_sa_fails_closed", {"EVENT_NAME": "schedule", "HAS_WIF_PROVIDER": "true", "HAS_WIF_INDEX_SA": "false"}, 1, "enabled=false", ("GCP_WIF_INDEX_SERVICE_ACCOUNT",)),
            ("workflow_dispatch_missing_both_fails_closed", {"EVENT_NAME": "workflow_dispatch", "HAS_WIF_PROVIDER": "false", "HAS_WIF_INDEX_SA": "false"}, 1, "enabled=false", ("GCP_WIF_PROVIDER", "GCP_WIF_INDEX_SERVICE_ACCOUNT")),
            ("push_with_provider_and_index_sa_enables_publish", {"EVENT_NAME": "push", "HAS_WIF_PROVIDER": "true", "HAS_WIF_INDEX_SA": "true"}, 0, "enabled=true", ()),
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
            "'docs/**/*.py'",
            "'pyproject.toml'",
            "'editors/vscode/**'",
            "'infra/pulumi/**'",
            "'site/*.js'",
            "'site/*.mjs'",
            "'site/deploy_alert_issue.py'",
            "'actions/export-gha-cache-env/**'",
            "'rust-toolchain.toml'",
            "'.spannercgignore'",
            "'spannercg.json'",
            "'.github/npm-tools/package-lock.json'",
            "'.github/scip/**'",
            "'.github/workflows/spannercg-scip-index.yml'",
            "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0",
            "scip-cargo-target-${{ matrix.target }}-",
            "scip-artifact-${{ matrix.target }}-${{ runner.os }}-${{ runner.arch }}-${{ steps.scip_input_hash.outputs.hash }}",
            "scip-artifact-python-${{ runner.os }}-${{ runner.arch }}-${{ steps.scip_input_hash.outputs.hash }}",
            "scip-artifact-js-repo-${{ runner.os }}-${{ runner.arch }}-${{ steps.scip_input_hash.outputs.hash }}",
            "scip-ts-node-modules-${{ matrix.target }}-${{ runner.os }}-${{ runner.arch }}-node22-${{ hashFiles(matrix.lockfile) }}",
            "bypass_scip_cache:",
            "if: ${{ !(github.event_name == 'workflow_dispatch' && inputs.bypass_scip_cache) }}",
            "steps.scip_artifact_cache.outputs.cache-hit != 'true'",
            "steps.scip_artifact_cache.outputs.cache-hit != 'true' && steps.ts_node_modules_cache.outputs.cache-hit != 'true'",
            "scip_index_helper.py compute-input-hash",
            "path: ${{ matrix.cwd }}/node_modules",
            "path: .github/npm-tools/node_modules",
            "hashFiles('.github/npm-tools/package-lock.json')",
            "npm --prefix .github/npm-tools ci --ignore-scripts",
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
            "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
            "retention-days: 1",
            "pattern: scip-*",
            "merge-multiple: true",
            "needs: [gate, index_rust, index_python, index_typescript, index_javascript]",
        ):
            self.assertIn(expected, wf_text)
        for forbidden in ("~/.cache/scip-python-cli", "~/.cache/scip-typescript-cli", "~/.cache/spannercg-cli"):
            self.assertNotIn(forbidden, wf_text)
        publish_section = wf_text.split("\n  publish:\n", 1)[1]
        self.assertLess(
            publish_section.index("npm --prefix .github/npm-tools ci --ignore-scripts"),
            publish_section.index("google-github-actions/auth@"),
        )
        self.assertLess(
            publish_section.index("scip_index_helper.py verify-and-normalize"),
            publish_section.index('"$spannercg_bin" "$subcommand"'),
        )
        self.assertEqual(wf_text.count("id-token: write"), 1)
        self.assertEqual(
            wf_text.count("if: ${{ !(github.event_name == 'workflow_dispatch' && inputs.bypass_scip_cache) }}"),
            4,
        )

    def test_scip_index_workflow_is_valid_yaml_without_unquoted_bang_expressions(self) -> None:
        wf_path = ROOT / ".github" / "workflows" / "spannercg-scip-index.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        bad_if_lines = [
            f"line {lineno}: {line.strip()}"
            for lineno, line in enumerate(wf_text.splitlines(), start=1)
            if re.match(r"^\s*if:\s*!", line)
        ]
        self.assertEqual(
            bad_if_lines,
            [],
            f"unquoted leading '!' in if: is parsed as a YAML tag by GitHub Actions: {bad_if_lines}",
        )

        expected_jobs = {
            "gate",
            "index_rust",
            "index_python",
            "index_typescript",
            "index_javascript",
            "publish",
            "prune_caches",
        }
        try:
            import yaml  # type: ignore[import-not-found]
        except ModuleNotFoundError:
            yaml = None

        if yaml is not None:
            parsed = yaml.safe_load(wf_text)
            self.assertIsInstance(parsed, dict)
            self.assertTrue(expected_jobs.issubset(set((parsed.get("jobs") or {}).keys())))
        elif shutil.which("ruby") is not None:
            ruby_check = (
                "require 'psych'; require 'json'; "
                "ast = Psych.parse_file(ARGV[0]); "
                "tags = ast.grep(Psych::Nodes::Node)"
                ".select { |n| n.respond_to?(:tag) && n.tag&.start_with?('!') }"
                ".map { |n| [n.start_line + 1, n.tag] }; "
                "doc = ast.to_ruby; "
                "puts JSON.generate({tags: tags, jobs: (doc['jobs'] || {}).keys})"
            )
            proc = subprocess.run(
                ["ruby", "-e", ruby_check, str(wf_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"YAML parse failed: {proc.stderr}")
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["tags"], [], f"unexpected YAML local tags: {payload['tags']}")
            self.assertTrue(expected_jobs.issubset(set(payload["jobs"])))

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
        for job_name in ("index_rust", "index_python", "index_typescript", "index_javascript", "publish"):
            self.assertIn(f"job:{job_name}", configs)

        push_a = {
            "github.event_name": "push",
            "github.ref": "refs/heads/main",
            "github.run_id": "6001",
            "matrix.target": "rust-root",
        }
        push_b = {**push_a, "github.run_id": "6002"}
        push_other_target = {**push_a, "matrix.target": "rust-ord-mcp"}

        for job_name in ("index_rust", "index_python", "index_typescript", "index_javascript"):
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
        ts_cfg = configs["job:index_typescript"]
        self.assertNotEqual(
            eval_group(ts_cfg.group, {**push_a, "matrix.target": "ts-vscode"}),
            eval_group(ts_cfg.group, {**push_a, "matrix.target": "ts-pulumi"}),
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
            if "google-github-actions/auth@" in wf_text and "GCP_WIF_INDEX_SERVICE_ACCOUNT" in wf_text:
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

    def test_scip_targets_cover_every_unignored_ts_js_mjs_and_py_file(self) -> None:
        ignore_pats = parse_ignore_patterns((ROOT / ".ignore").read_text(encoding="utf-8"))
        spanner_pats = parse_ignore_patterns((ROOT / ".spannercgignore").read_text(encoding="utf-8"))
        json_pats = parse_spannercg_json_excludes((ROOT / "spannercg.json").read_text(encoding="utf-8"))
        self.assertEqual(set(ignore_pats), set(spanner_pats))
        self.assertEqual(set(ignore_pats), set(json_pats))

        tracked = SCIP_HELPER.list_tracked_files(ROOT)
        unignored_source_files = sorted(
            rel
            for rel in tracked
            if Path(rel).suffix in {".ts", ".js", ".mjs", ".py"}
            and not is_ignored_by_patterns(rel, ignore_pats)
        )
        uncovered: list[str] = []
        for rel in unignored_source_files:
            suffix = Path(rel).suffix
            if suffix == ".py":
                covered = rel.startswith(("scripts/", "docs/")) or rel == "site/deploy_alert_issue.py"
            elif suffix == ".ts":
                covered = (
                    rel.startswith("editors/vscode/src/")
                    or rel in {"infra/pulumi/index.ts", "infra/pulumi/policy/index.ts"}
                )
            else:
                covered = (
                    (rel.startswith("site/") and rel.count("/") == 1)
                    or rel.startswith("actions/batch-upload-artifacts/src/")
                    or rel in {"editors/vscode/media/commitGraph.js", "actions/export-gha-cache-env/index.js"}
                )
            if not covered:
                uncovered.append(rel)
        self.assertEqual(uncovered, [], f"uncovered unignored TS/JS/MJS/Python files: {uncovered}")

    def test_scip_helper_rust_root_scoping_and_filtering(self) -> None:
        members, default_members, excluded = SCIP_HELPER.read_workspace_crate_sets(ROOT)
        self.assertEqual(len(members), 69)
        self.assertEqual(len(default_members), 37)
        self.assertEqual(len(excluded), 32)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_repo = tmp_path / "repo"
            fake_repo.mkdir()
            orig_cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
            (fake_repo / "Cargo.toml").write_text(orig_cargo, encoding="utf-8")
            ra_cfg_path = tmp_path / "ra.json"
            backup_path = tmp_path / "Cargo.toml.bak"

            stats = SCIP_HELPER.prepare_rust_root(fake_repo, ra_cfg_path, backup_path)
            self.assertEqual(stats, {"total_members": 69, "default_members": 37, "excluded_members": 32})
            scoped_members, scoped_defaults, scoped_excluded = SCIP_HELPER.read_workspace_crate_sets(fake_repo)
            self.assertEqual(scoped_members, default_members)
            self.assertEqual(scoped_defaults, default_members)
            self.assertEqual(scoped_excluded, [])
            ra_cfg = json.loads(ra_cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(ra_cfg["cargo"], {"allTargets": False, "features": "all"})
            self.assertEqual(ra_cfg["cfg"]["setTest"], False)
            self.assertEqual(ra_cfg["files"]["excludeDirs"], excluded)

            sidecar_cfg_path = tmp_path / "sidecar-ra.json"
            sidecar_cfg = SCIP_HELPER.prepare_rust_sidecar(sidecar_cfg_path)
            self.assertEqual(sidecar_cfg, {"cargo": {"allTargets": False, "features": "all"}, "cfg": {"setTest": False}})
            self.assertEqual(json.loads(sidecar_cfg_path.read_text(encoding="utf-8")), sidecar_cfg)

            SCIP_HELPER.restore_rust_root(fake_repo, backup_path)
            self.assertEqual((fake_repo / "Cargo.toml").read_text(encoding="utf-8"), orig_cargo)
            self.assertFalse(backup_path.exists())

            scip_file = tmp_path / "rust-root.scip"
            scip_file.write_bytes(
                SCIP_HELPER.build_minimal_scip_index(
                    [
                        "crates/pqvcs-kernel/src/lib.rs",
                        "crates/pqvcs-server-sim/src/lib.rs",
                        "crates/pqvcs-kernel-test-support/src/lib.rs",
                    ]
                )
            )
            filter_stats = SCIP_HELPER.filter_rust_root_scip(scip_file, ROOT)
            self.assertEqual(filter_stats, {"kept": 1, "rewritten": 0, "dropped": 2})
            self.assertEqual(
                SCIP_HELPER.inspect_scip_documents(scip_file.read_bytes()),
                ["crates/pqvcs-kernel/src/lib.rs"],
            )

    def test_scip_helper_verify_and_normalize_rebases_subdirectory_paths_and_fails_closed(self) -> None:
        sample_docs = {
            "rust-root.scip": ["crates/pqvcs-kernel/src/lib.rs"],
            "rust-ord-mcp.scip": ["src/main.rs"],
            "rust-ord-tui.scip": ["sidecars/ord-tui/src/main.rs"],
            "rust-sentry-telemetry.scip": ["src/lib.rs"],
            "python-scripts.scip": ["scripts/stitch_loop_sync.py"],
            "python-docs.scip": ["docs/wire_cursor_common.py"],
            "python-site.scip": ["site/deploy_alert_issue.py"],
            "ts-vscode.scip": ["src/extension.ts"],
            "ts-pulumi.scip": ["index.ts"],
            "ts-pulumi-policy.scip": ["index.ts"],
            "js-repo.scip": [
                "site/build.mjs",
                "editors/vscode/media/commitGraph.js",
                "actions/export-gha-cache-env/index.js",
            ],
        }
        tracked = SCIP_HELPER.list_tracked_files(ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            scip_dir = Path(tmp) / "scip-indexes"
            scip_dir.mkdir()
            for name, docs in sample_docs.items():
                (scip_dir / name).write_bytes(SCIP_HELPER.build_minimal_scip_index(docs))

            summary = SCIP_HELPER.verify_and_normalize_scip_dir(scip_dir, ROOT, tracked_files=tracked)
            self.assertEqual(summary["rust-ord-mcp.scip"], {"documents": 1, "rebased": 1})
            self.assertEqual(summary["rust-ord-tui.scip"], {"documents": 1, "rebased": 0})
            self.assertEqual(summary["ts-vscode.scip"], {"documents": 1, "rebased": 1})
            self.assertEqual(summary["ts-pulumi.scip"], {"documents": 1, "rebased": 1})
            self.assertEqual(summary["ts-pulumi-policy.scip"], {"documents": 1, "rebased": 1})
            self.assertEqual(
                SCIP_HELPER.inspect_scip_documents((scip_dir / "rust-ord-mcp.scip").read_bytes()),
                ["sidecars/ord-mcp/src/main.rs"],
            )
            self.assertEqual(
                SCIP_HELPER.inspect_scip_documents((scip_dir / "ts-pulumi-policy.scip").read_bytes()),
                ["infra/pulumi/policy/index.ts"],
            )

            # Excluded crate in rust-root.scip must fail closed.
            (scip_dir / "rust-root.scip").write_bytes(
                SCIP_HELPER.build_minimal_scip_index(["crates/pqvcs-server-sim/src/lib.rs"])
            )
            with self.assertRaises(ValueError) as ctx:
                SCIP_HELPER.verify_and_normalize_scip_dir(scip_dir, ROOT, tracked_files=tracked)
            self.assertIn("excluded non-default crates", str(ctx.exception))

            # Unresolved document path must fail closed.
            (scip_dir / "rust-root.scip").write_bytes(
                SCIP_HELPER.build_minimal_scip_index(["crates/pqvcs-kernel/src/lib.rs"])
            )
            (scip_dir / "ts-pulumi.scip").write_bytes(
                SCIP_HELPER.build_minimal_scip_index(["nonexistent/ghost.ts"])
            )
            with self.assertRaises(ValueError) as ctx:
                SCIP_HELPER.verify_and_normalize_scip_dir(scip_dir, ROOT, tracked_files=tracked)
            self.assertIn("do not resolve to tracked repo-root files", str(ctx.exception))

    def test_scip_ignore_configs_stay_in_sync_with_spannercg_json(self) -> None:
        ok, changed = SYNC_IGNORES.sync_scip_ignores(ROOT, check=True)
        self.assertTrue(ok, f"SCIP ignore configs drifted from spannercg.json: {changed}")
        self.assertEqual(changed, [])
        self.assertEqual(SYNC_IGNORES.find_scip_ignore_parity_violations(ROOT), [])

        js_tsconfig = json.loads((ROOT / SYNC_IGNORES.JS_TSCONFIG_REL).read_text(encoding="utf-8"))
        js_excludes = set(js_tsconfig.get("exclude") or [])
        for smoke in (
            "../../../site/sandbox_smoke_billing.mjs",
            "../../../site/sandbox_smoke_workflow.mjs",
            "../../../site/smoke_jsonld.mjs",
            "../../../site/smoke_llms.mjs",
            "../../../site/try_sandbox_smoke.mjs",
        ):
            self.assertIn(smoke, js_excludes)

        # Synthetic drift detection: dropping a smoke script from tsconfig.json must fail parity.
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp)
            (fake / "spannercg.json").write_text(
                (ROOT / "spannercg.json").read_text(encoding="utf-8"), encoding="utf-8"
            )
            (fake / "pyproject.toml").write_text(
                (ROOT / "pyproject.toml").read_text(encoding="utf-8"), encoding="utf-8"
            )
            drifted_js = dict(js_tsconfig)
            drifted_js["exclude"] = [
                e for e in js_tsconfig["exclude"] if e != "../../../site/smoke_llms.mjs"
            ]
            js_path = fake / SYNC_IGNORES.JS_TSCONFIG_REL
            js_path.parent.mkdir(parents=True, exist_ok=True)
            js_path.write_text(json.dumps(drifted_js, indent=2) + "\n", encoding="utf-8")
            violations = SYNC_IGNORES.find_scip_ignore_parity_violations(
                fake,
                tracked_files={"site/smoke_llms.mjs", "site/build.mjs", "scripts/stitch_loop_sync.py"},
            )
            self.assertTrue(any("site/smoke_llms.mjs" in v for v in violations), violations)

    def test_scip_input_hash_is_deterministic_scoped_and_invalidated_by_global_configs(self) -> None:
        self.assertEqual(SCIP_HELPER.SCIP_INPUT_HASH_SCHEMA, "scip-input-hash-v2")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            lock_data = {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"@google-cloud/spannercg": "0.1.19", "@sourcegraph/scip-python": "0.6.8", "@sourcegraph/scip-typescript": "0.6.2", "wrangler": "4.177.0"}},
                    "node_modules/@google-cloud/spannercg": {"version": "0.1.19"},
                    "node_modules/@sourcegraph/scip-python": {"version": "0.6.8"},
                    "node_modules/@sourcegraph/scip-typescript": {"version": "0.6.2"},
                    "node_modules/wrangler": {"version": "4.177.0"},
                },
            }
            files = {
                "Cargo.toml": '[workspace]\nmembers = ["crates/a", "crates/excl"]\ndefault-members = ["crates/a"]\n',
                "Cargo.lock": "# lock\n",
                "rust-toolchain.toml": '[toolchain]\nchannel = "1.100.1"\n',
                "spannercg.json": json.dumps({"exclude": ["**/test_*.py", "site/smoke.mjs", "crates/*/tests/**", "tests/", "**/*_test*.rs"]}) + "\n",
                ".github/npm-tools/package-lock.json": json.dumps(lock_data, indent=2) + "\n",
                "scripts/automation/scip_index_helper.py": "# helper v2\n",
                "pyproject.toml": '[tool.pyright]\ninclude = ["scripts"]\nexclude = ["**/test_*.py"]\n',
                ".github/scip/js/tsconfig.json": json.dumps({"include": ["../../../site/*.mjs"], "exclude": ["../../../site/smoke.mjs"]}) + "\n",
                "crates/a/Cargo.toml": '[package]\nname = "a"\n',
                "crates/a/src/lib.rs": "pub fn a() {}\n",
                "crates/a/tests/int.rs": "fn t() {}\n",
                "crates/a/README.md": "# docs\n",
                "crates/excl/src/lib.rs": "pub fn excl() {}\n",
                "sidecars/ord-mcp/Cargo.toml": '[package]\nname = "ord-mcp"\n',
                "sidecars/ord-mcp/Cargo.lock": "# sidecar lock\n",
                "sidecars/ord-mcp/src/main.rs": "fn main() {}\n",
                "sidecars/ord-mcp/tests/mcp_test.rs": "fn t() {}\n",
                "sidecars/ord-mcp/README.md": "# mcp\n",
                "scripts/active.py": "x = 1\n",
                "scripts/test_ignored.py": "x = 2\n",
                "site/app.mjs": "export const a = 1;\n",
                "site/smoke.mjs": "export const s = 1;\n",
            }
            for rel, content in files.items():
                p = repo / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            tracked = set(files)

            rust_inputs = SCIP_HELPER.collect_target_hash_inputs("rust-root", repo, tracked_files=tracked)
            self.assertIn("crates/a/src/lib.rs", rust_inputs)
            self.assertIn("rust-toolchain.toml", rust_inputs)
            for omitted in ("crates/a/tests/int.rs", "crates/a/README.md", ".github/npm-tools/package-lock.json"):
                self.assertNotIn(omitted, rust_inputs)

            sidecar_inputs = SCIP_HELPER.collect_target_hash_inputs("rust-ord-mcp", repo, tracked_files=tracked)
            self.assertIn("sidecars/ord-mcp/src/main.rs", sidecar_inputs)
            self.assertIn("sidecars/ord-mcp/Cargo.lock", sidecar_inputs)
            self.assertIn("rust-toolchain.toml", sidecar_inputs)
            for omitted in ("sidecars/ord-mcp/tests/mcp_test.rs", "sidecars/ord-mcp/README.md", ".github/npm-tools/package-lock.json"):
                self.assertNotIn(omitted, sidecar_inputs)

            rust_h1 = SCIP_HELPER.compute_target_input_hash("rust-root", repo, tracked_files=tracked)
            py_h1 = SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked)
            js_h1 = SCIP_HELPER.compute_target_input_hash("js-repo", repo, tracked_files=tracked)
            self.assertEqual(len(rust_h1), 64)
            self.assertEqual(rust_h1, SCIP_HELPER.compute_target_input_hash("rust-root", repo, tracked_files=tracked))

            # Excluded Rust tests, non-default crates, and ignored Python/JS do not invalidate hashes.
            (repo / "crates/excl/src/lib.rs").write_text("pub fn excl() { /* changed */ }\n", encoding="utf-8")
            (repo / "crates/a/tests/int.rs").write_text("fn t() { /* changed */ }\n", encoding="utf-8")
            (repo / "scripts/test_ignored.py").write_text("x = 999\n", encoding="utf-8")
            (repo / "site/smoke.mjs").write_text("export const s = 999;\n", encoding="utf-8")
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("rust-root", repo, tracked_files=tracked), rust_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked), py_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("js-repo", repo, tracked_files=tracked), js_h1)

            # Editing wrangler or @google-cloud/spannercg does not invalidate Rust, Python, or JS hashes.
            lock_data["packages"]["node_modules/wrangler"]["version"] = "4.178.0"
            lock_data["packages"]["node_modules/@google-cloud/spannercg"]["version"] = "0.1.20"
            (repo / ".github/npm-tools/package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("rust-root", repo, tracked_files=tracked), rust_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked), py_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("js-repo", repo, tracked_files=tracked), js_h1)

            # Editing @sourcegraph/scip-python invalidates only python, not rust-root or js-repo.
            lock_data["packages"]["node_modules/@sourcegraph/scip-python"]["version"] = "0.6.9"
            (repo / ".github/npm-tools/package-lock.json").write_text(json.dumps(lock_data), encoding="utf-8")
            self.assertNotEqual(SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked), py_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("rust-root", repo, tracked_files=tracked), rust_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("js-repo", repo, tracked_files=tracked), js_h1)
            py_h1 = SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked)

            # Editing rust-toolchain.toml invalidates Rust but not Python or JS.
            (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.101.0"\n', encoding="utf-8")
            self.assertNotEqual(SCIP_HELPER.compute_target_input_hash("rust-root", repo, tracked_files=tracked), rust_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked), py_h1)
            self.assertEqual(SCIP_HELPER.compute_target_input_hash("js-repo", repo, tracked_files=tracked), js_h1)

            # Global invalidators invalidate all target hashes.
            for global_rel in SCIP_HELPER.GLOBAL_HASH_INPUTS:
                before = SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked)
                orig = (repo / global_rel).read_text(encoding="utf-8")
                (repo / global_rel).write_text(orig + "\n", encoding="utf-8")
                after = SCIP_HELPER.compute_target_input_hash("python", repo, tracked_files=tracked)
                (repo / global_rel).write_text(orig, encoding="utf-8")
                self.assertNotEqual(after, before, f"changing {global_rel} did not invalidate hash")
