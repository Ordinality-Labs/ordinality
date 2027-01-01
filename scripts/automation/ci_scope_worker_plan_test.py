import re
import subprocess
import sys
from pathlib import Path

try:
    from scripts.automation.harness_helpers import git
except ModuleNotFoundError:
    from harness_helpers import git

ROOT = Path(__file__).resolve().parents[2]
GRAPH_HELPER = ROOT / "scripts" / "ci-scope-graph.py"


class CiScopeWorkerPlanMixin:
    def _run_worker_plan(
        self, paths_text: str, *, use_subprocess: bool = False
    ) -> list[str]:
        if use_subprocess:
            proc = subprocess.run(
                [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT), "--worker-plan"],
                input=paths_text,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            return [line.rstrip("\r") for line in proc.stdout.splitlines()]

        graph_mod = self._ci_scope_graph
        graph = self._workspace_graph
        raw_paths = paths_text.splitlines()
        lanes = graph_mod.classify_secondary_lanes_for_graph(graph, raw_paths)
        action_lanes = graph_mod.classify_action_lanes_for_graph(graph, raw_paths)
        lines = [
            *(f"{key}={'true' if lanes[key] else 'false'}" for key in ("fault", "no_default", "e5", "doctest")),
            *(f"{key}={'true' if action_lanes[key] else 'false'}" for key in ("sign_action", "verify_proof_action")),
        ]
        plan = graph_mod.compute_worker_plan(ROOT, raw_paths)
        lines.append(f"FAIL_CLOSED={'1' if plan.fail_closed else '0'}")
        if not plan.fail_closed:
            if plan.run_clippy and plan.compile_paths:
                clippy_lanes = graph_mod._classify_lanes_for_graph(
                    graph, list(plan.compile_paths), ("fault", "no_default_clippy")
                )
                clippy_fault = clippy_lanes["fault"]
                clippy_no_default = clippy_lanes["no_default_clippy"]
            else:
                clippy_fault = False
                clippy_no_default = False
            lines.append(f"RUN_CLIPPY={'1' if plan.run_clippy else '0'}")
            lines.append(f"CLIPPY_FAULT={'1' if clippy_fault else '0'}")
            lines.append(f"CLIPPY_NO_DEFAULT={'1' if clippy_no_default else '0'}")
            lines.extend(f"CLIPPY_CRATE={crate}" for crate in plan.clippy_crates)
            lines.extend(f"CRATE={crate}" for crate in plan.crates)
            lines.extend(f"EXISTING={item}" for item in plan.existing_files)
            lines.extend(f"WILDCARD={item}" for item in plan.wildcard_files)
        return lines

    def test_worker_plan_scoped_crate_and_allowlist_files(self) -> None:
        # 1. Scoped single-crate edit + non-Rust allowlist file outside fault/no_default closures.
        scoped_lines = self._run_worker_plan(
            "./crates/pqvcs-server-ops/src/lib.rs\n"
            "crates/pqvcs-server-ops/src/lib.rs\n"
            "README.md\n"
        )
        self.assertIn("fault=false", scoped_lines)
        self.assertIn("no_default=false", scoped_lines)
        self.assertIn("e5=true", scoped_lines)
        self.assertIn("FAIL_CLOSED=0", scoped_lines)
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-server-ops"],
        )
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("EXISTING=")],
            ["EXISTING=README.md", "EXISTING=crates/pqvcs-server-ops/src/lib.rs"],
        )
        self.assertEqual(
            [ln for ln in scoped_lines if ln.startswith("WILDCARD=")],
            ["WILDCARD=crates/pqvcs-server-ops/src/lib.rs"],
        )

        # 2. Scoped edit inside fault and no_default closures (CLI subprocess contract check).
        kernel_lines = self._run_worker_plan(
            "crates/pqvcs-kernel/src/lib.rs\n", use_subprocess=True
        )
        self.assertIn("fault=true", kernel_lines)
        self.assertIn("no_default=true", kernel_lines)
        self.assertIn("e5=false", kernel_lines)
        self.assertIn("FAIL_CLOSED=0", kernel_lines)
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-kernel"],
        )
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("EXISTING=")],
            ["EXISTING=crates/pqvcs-kernel/src/lib.rs"],
        )
        self.assertEqual(
            [ln for ln in kernel_lines if ln.startswith("WILDCARD=")],
            ["WILDCARD=crates/pqvcs-kernel/src/lib.rs"],
        )

    def test_worker_plan_deleted_file_keeps_crate_without_existing_or_wildcard(self) -> None:
        deleted_lines = self._run_worker_plan(
            "crates/pqvcs-server-ops/src/deleted_file_does_not_exist.rs\n"
        )
        self.assertIn("fault=false", deleted_lines)
        self.assertIn("no_default=false", deleted_lines)
        self.assertIn("FAIL_CLOSED=0", deleted_lines)
        self.assertEqual(
            [ln for ln in deleted_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-server-ops"],
        )
        self.assertEqual([ln for ln in deleted_lines if ln.startswith("EXISTING=")], [])
        self.assertEqual([ln for ln in deleted_lines if ln.startswith("WILDCARD=")], [])

    def test_worker_plan_fail_closed_inputs(self) -> None:
        for label, payload in (
            ("empty", ""),
            ("fail_closed_pattern", "Cargo.toml\n"),
            ("unknown_path", "unclassified/top_level_file.txt\n"),
            ("unknown_crate", "crates/does-not-exist/src/lib.rs\n"),
        ):
            with self.subTest(case=label):
                fc_lines = self._run_worker_plan(
                    payload, use_subprocess=(label == "fail_closed_pattern")
                )
                self.assertIn("fault=true", fc_lines)
                self.assertIn("no_default=true", fc_lines)
                self.assertIn("e5=true", fc_lines)
                self.assertIn("FAIL_CLOSED=1", fc_lines)
                self.assertEqual([ln for ln in fc_lines if ln.startswith("CRATE=")], [])
                self.assertEqual([ln for ln in fc_lines if ln.startswith("EXISTING=")], [])
                self.assertEqual([ln for ln in fc_lines if ln.startswith("WILDCARD=")], [])

    def test_worker_plan_single_crate_fixtures_and_non_rust_files(self) -> None:
        # 1. docs/onramp/format.md and docs/onramp/schemas/* scope to pqvcs-sign (no_default=true only, FAIL_CLOSED=0, runtime-only RUN_CLIPPY=0).
        for onramp_path in (
            "docs/onramp/format.md",
            "docs/onramp/schemas/tlog-proof-v1.schema.json",
        ):
            with self.subTest(onramp_fixture=onramp_path):
                format_lines = self._run_worker_plan(f"{onramp_path}\n")
                self.assertIn("fault=false", format_lines)
                self.assertIn("no_default=true", format_lines)
                self.assertIn("e5=false", format_lines)
                self.assertIn("doctest=false", format_lines)
                self.assertIn("FAIL_CLOSED=0", format_lines)
                self.assertIn("RUN_CLIPPY=0", format_lines)
                self.assertIn("CLIPPY_FAULT=0", format_lines)
                self.assertIn("CLIPPY_NO_DEFAULT=0", format_lines)
                self.assertEqual([ln for ln in format_lines if ln.startswith("CLIPPY_CRATE=")], [])
                self.assertEqual(
                    [ln for ln in format_lines if ln.startswith("CRATE=")],
                    ["CRATE=pqvcs-sign"],
                )
                self.assertEqual(
                    [ln for ln in format_lines if ln.startswith("EXISTING=")],
                    [f"EXISTING={onramp_path}"],
                )
                self.assertEqual([ln for ln in format_lines if ln.startswith("WILDCARD=")], [])

        # 1b. M8 qualification artifacts enable e5=true without failing closed (standalone and mixed with non-E5 crate).
        for m8_artifact in (
            "docs/m8/qualification-evidence-schema.json",
            "docs/m8/disposable-topology-contract.md",
            "docs/m8/qualification-case-registry.json",
            "docs/m8/case-fragments/backup.json",
        ):
            with self.subTest(m8_artifact=m8_artifact):
                standalone_lines = self._run_worker_plan(f"{m8_artifact}\n")
                self.assertIn("fault=false", standalone_lines)
                self.assertIn("no_default=false", standalone_lines)
                self.assertIn("e5=true", standalone_lines)
                self.assertIn("doctest=false", standalone_lines)
                self.assertIn("FAIL_CLOSED=0", standalone_lines)
                self.assertIn("CLIPPY_NO_DEFAULT=0", standalone_lines)
                self.assertEqual([ln for ln in standalone_lines if ln.startswith("CRATE=")], [])
                self.assertEqual(
                    [ln for ln in standalone_lines if ln.startswith("EXISTING=")],
                    [f"EXISTING={m8_artifact}"],
                )
                self.assertEqual([ln for ln in standalone_lines if ln.startswith("WILDCARD=")], [])

                mixed_lines = self._run_worker_plan(
                    f"crates/pqvcs-bench/src/lib.rs\n{m8_artifact}\n"
                )
                self.assertIn("fault=false", mixed_lines)
                self.assertIn("no_default=false", mixed_lines)
                self.assertIn("e5=true", mixed_lines)
                self.assertIn("doctest=false", mixed_lines)
                self.assertIn("FAIL_CLOSED=0", mixed_lines)
                self.assertEqual(
                    [ln for ln in mixed_lines if ln.startswith("CRATE=")],
                    ["CRATE=pqvcs-bench"],
                )

        # 2. artifacts/*/*.schema.json runtime-only schema scopes to pqvcs-evidence-gate-adapter with RUN_CLIPPY=0.
        schema_path = "artifacts/m5-handoff/m5-handoff-packet.schema.json"
        schema_lines = self._run_worker_plan(f"{schema_path}\n")
        self.assertIn("fault=false", schema_lines)
        self.assertIn("no_default=false", schema_lines)
        self.assertIn("e5=false", schema_lines)
        self.assertIn("doctest=false", schema_lines)
        self.assertIn("FAIL_CLOSED=0", schema_lines)
        self.assertIn("RUN_CLIPPY=0", schema_lines)
        self.assertIn("CLIPPY_FAULT=0", schema_lines)
        self.assertIn("CLIPPY_NO_DEFAULT=0", schema_lines)
        self.assertEqual([ln for ln in schema_lines if ln.startswith("CLIPPY_CRATE=")], [])
        self.assertEqual(
            [ln for ln in schema_lines if ln.startswith("CRATE=")],
            ["CRATE=pqvcs-evidence-gate-adapter"],
        )
        self.assertEqual(
            [ln for ln in schema_lines if ln.startswith("EXISTING=")],
            [f"EXISTING={schema_path}"],
        )
        self.assertEqual([ln for ln in schema_lines if ln.startswith("WILDCARD=")], [])

        # 3. All 11 non-Rust files resolve with FAIL_CLOSED=0 and no crates.
        non_rust_paths = (
            "deploy/appliance/.env.example",
            "deploy/appliance/Dockerfile",
            "deploy/appliance/README.md",
            "deploy/appliance/docker-compose.yml",
            "packaging/homebrew/ordinality.rb.tmpl",
            "pyproject.toml",
            "scripts/__init__.py",
            "scripts/automation/release_workflow_test_support.py",
            "scripts/render-homebrew-formula.py",
            "scripts/fetch-release-binary.sh",
            "scripts/automation/test_preview_release.py",
            "scripts/automation/test_release_distribution.py",
            "actions/fetch-preview-binary.sh",
            ".gitattributes",
        )
        non_rust_lines = self._run_worker_plan("\n".join(non_rust_paths) + "\n")
        self.assertIn("fault=false", non_rust_lines)
        self.assertIn("no_default=false", non_rust_lines)
        self.assertIn("e5=false", non_rust_lines)
        self.assertIn("doctest=false", non_rust_lines)
        self.assertIn("FAIL_CLOSED=0", non_rust_lines)
        self.assertEqual([ln for ln in non_rust_lines if ln.startswith("CRATE=")], [])

        # 4. Missing mapped fixture crate manifest fails closed.
        missing_root = ROOT / "scripts" / "automation"
        plan = self._ci_scope_graph.compute_worker_plan(
            missing_root, ["docs/onramp/format.md"]
        )
        self.assertTrue(plan.fail_closed)
        self.assertEqual(plan.crates, ())

    def test_worker_plan_non_secondary_ci_config_patterns(self) -> None:
        graph = self._ci_scope_graph
        scoped_ci_config_paths = (
            ".config/windows-shard-weights.json",
            ".config/linux-shard-weights.json",
            ".config/macos-shard-weights.json",
            ".config/nextest.toml",
            ".config/nextest-archive-bins.txt",
            "actions/configure-windows-lld-link/action.yml",
            "scripts/check_fmt.py",
            "scripts/test_check_fmt.py",
            "scripts/check-feature-parity.py",
            "scripts/check_feature_parity.py",
            "scripts/test_check_feature_parity.py",
            "scripts/prune-target-cache.py",
            "scripts/prune_target_cache.py",
            "scripts/prune_target_cache_units.py",
            "scripts/cargo-env.sh",
            "scripts/cargo-tee-active-units.sh",
            "scripts/cargo-tee-active-units.cmd",
            "scripts/cargo_tee_active_units.py",
            "scripts/sccache-probe.sh",
            "scripts/sccache-probe.ps1",
            "scripts/aws-lc-prefix.py",
            "scripts/aws_lc_prefix.py",
            "scripts/onramp-action-test.sh",
            "scripts/generate-firewall-graph.py",
            "scripts/generate_firewall_graph.py",
            "actions/cargo-registry-cache/action.yml",
            "actions/export-gha-cache-env/action.yml",
            "actions/restore-aws-lc-prefix/action.yml",
            "actions/setup-ci-tools/action.yml",
            "scripts/agent-workflows-doc-smoke.sh",
            "actions/setup-rust-toolchain/action.yml",
        )
        for ci_path in scoped_ci_config_paths:
            with self.subTest(standalone_ci_config=ci_path):
                plan = graph.compute_worker_plan(ROOT, [ci_path])
                self.assertFalse(plan.fail_closed, f"{ci_path} should not fail closed")
                self.assertEqual(plan.crates, ())
            with self.subTest(mixed_ci_config=ci_path):
                mixed_plan = graph.compute_worker_plan(
                    ROOT, ["crates/pqvcs-bench/src/lib.rs", ci_path]
                )
                self.assertFalse(mixed_plan.fail_closed, f"mixed {ci_path} should not fail closed")
                self.assertEqual(mixed_plan.crates, ("pqvcs-bench",))

        # Worker plan contract check on audited CI helpers and .gitattributes (standalone + mixed).
        for sample_path in (
            "scripts/check_fmt.py",
            "scripts/agent-workflows-doc-smoke.sh",
            "actions/setup-rust-toolchain/action.yml",
            ".gitattributes",
        ):
            with self.subTest(cli_worker_plan_path=sample_path):
                cli_standalone = self._run_worker_plan(f"{sample_path}\n")
                self.assertIn("FAIL_CLOSED=0", cli_standalone)
                self.assertIn("fault=false", cli_standalone)
                self.assertIn("no_default=false", cli_standalone)
                self.assertIn("e5=false", cli_standalone)
                self.assertIn("doctest=false", cli_standalone)
                self.assertEqual([ln for ln in cli_standalone if ln.startswith("CRATE=")], [])

                cli_mixed = self._run_worker_plan(
                    f"crates/pqvcs-bench/src/lib.rs\n{sample_path}\n",
                )
                self.assertIn("FAIL_CLOSED=0", cli_mixed)
                self.assertIn("fault=false", cli_mixed)
                self.assertIn("no_default=false", cli_mixed)
                self.assertIn("e5=false", cli_mixed)
                self.assertIn("doctest=false", cli_mixed)
                self.assertEqual(
                    [ln for ln in cli_mixed if ln.startswith("CRATE=")],
                    ["CRATE=pqvcs-bench"],
                )

        # Workspace-wide lint config files must continue to fail closed in compute_worker_plan.
        for lint_cfg in ("rustfmt.toml", "clippy.toml"):
            with self.subTest(fail_closed_lint_cfg=lint_cfg):
                self.assertTrue(graph.compute_worker_plan(ROOT, [lint_cfg]).fail_closed)
                self.assertTrue(
                    graph.compute_worker_plan(
                        ROOT, ["crates/pqvcs-bench/src/lib.rs", lint_cfg]
                    ).fail_closed
                )

    def test_local_rust_flags_parity_with_non_secondary_ci_configs(self) -> None:
        graph = self._ci_scope_graph
        tracked_scopes = self.get_tracked_non_crate_check_scopes()
        tracked_non_crate = list(tracked_scopes)
        self.assertGreater(len(tracked_non_crate), 0)

        expected_ci_only_paths = sorted(
            p
            for p in tracked_non_crate
            if graph._matches_any(p, graph.LOCAL_CI_ONLY_RUST_PATTERNS)
            and not graph._matches_any(p, graph.WORKER_FAIL_CLOSED_CI_CONFIG_PATTERNS)
        )
        self.assertEqual(len(expected_ci_only_paths), 38)
        self.assertIn(graph.CHECK_WORKFLOW_PATH, expected_ci_only_paths)

        actual_local_rust_false_ci_paths: list[str] = []
        for path, scoped in tracked_scopes.items():
            if scoped["rust"] == "true" and scoped["local_rust"] == "false":
                self.assertEqual(scoped["local_rust_workspace"], "false", path)
                actual_local_rust_false_ci_paths.append(path)

        self.assertEqual(
            sorted(actual_local_rust_false_ci_paths),
            expected_ci_only_paths,
            "Tracked CI-only paths with rust=true and local_rust=false in scripts/ci-scope.sh "
            "must match LOCAL_CI_ONLY_RUST_PATTERNS minus WORKER_FAIL_CLOSED_CI_CONFIG_PATTERNS",
        )

        # Verify standalone and mixed classification for CI-only check helpers.
        for ci_helper_path, expected_platform_flag in (
            ("scripts/check_sh/ci_modes.sh", "linux_rust"),
            ("scripts/check_ps1/sharding.ps1", "windows_rust"),
        ):
            with self.subTest(ci_only_check_helper=ci_helper_path):
                out = self.run_classify_stdin(f"{ci_helper_path}\n", mode="check", include_metadata=True)
                self.assertEqual(
                    (out[expected_platform_flag], out["rust"], out["local_rust"], out["local_rust_workspace"], out["automation"]),
                    ("true", "true", "false", "false", "true"),
                )
                worker_lines = self._run_worker_plan(f"crates/pqvcs-bench/src/lib.rs\n{ci_helper_path}\n")
                self.assertIn("FAIL_CLOSED=0", worker_lines)
                self.assertEqual([ln for ln in worker_lines if ln.startswith("CRATE=")], ["CRATE=pqvcs-bench"])

        check_wf_out = self.run_classify_stdin(
            f"{graph.CHECK_WORKFLOW_PATH}\n", mode="check", include_metadata=True
        )
        self.assertEqual(
            (
                check_wf_out["rust"],
                check_wf_out["local_rust"],
                check_wf_out["local_rust_workspace"],
                check_wf_out["actions"],
                check_wf_out["action_pins"],
                check_wf_out["automation"],
            ),
            ("true", "false", "false", "true", "true", "true"),
        )

        # Verify standalone and mixed classification for all CI-only files and .gitattributes.
        gitattr_out = self.run_classify_stdin(".gitattributes\n", mode="check", include_metadata=True, use_subprocess=True)
        self.assertEqual(
            (gitattr_out["rust"], gitattr_out["local_rust"], gitattr_out["local_rust_workspace"]),
            ("false", "false", "false"),
        )
        for path in [*expected_ci_only_paths, ".gitattributes"]:
            with self.subTest(mixed_local_rust_path=path):
                mixed = self.run_classify_stdin(
                    f"crates/pqvcs-bench/src/lib.rs\n{path}\n",
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(
                    (mixed["local_rust"], mixed["local_rust_workspace"], mixed["affected_crates"]),
                    ("true", "false", "pqvcs-bench"),
                )

        # Verify true workspace-wide local Rust triggers and fail-closed inputs stay local_rust_workspace=true.
        for ws_input in (
            "Cargo.toml\n",
            "Cargo.lock\n",
            ".cargo/config.toml\n",
            "rust-toolchain.toml\n",
            "rustfmt.toml\n",
            "clippy.toml\n",
            "scripts/check.sh\n",
            "scripts/check_sh/helpers.sh\n",
            "scripts/check_sh/worker.sh\n",
            "scripts/check_sh/local_run.sh\n",
            "scripts/check.ps1\n",
            "scripts/check_ps1/helpers.ps1\n",
            "scripts/check_ps1/worker_and_static.ps1\n",
            "scripts/check_ps1/ci_modes.ps1\n",
            "__unlisted_local_rust_sentinel__/file.txt\n",
            "",
        ):
            with self.subTest(workspace_local_trigger=ws_input.strip() or "<empty>"):
                out = self.run_classify_stdin(ws_input, mode="check", include_metadata=True)
                self.assertEqual((out["local_rust"], out["local_rust_workspace"]), ("true", "true"))

        for local_helper_path in (
            "scripts/check_sh/helpers.sh",
            "scripts/check_sh/worker.sh",
            "scripts/check_sh/local_run.sh",
            "scripts/check_ps1/helpers.ps1",
            "scripts/check_ps1/worker_and_static.ps1",
            "scripts/check_ps1/ci_modes.ps1",
        ):
            with self.subTest(fail_closed_local_check_helper=local_helper_path):
                self.assertIn("FAIL_CLOSED=1", self._run_worker_plan(f"{local_helper_path}\n"))

    def test_worker_plan_and_scope_helm_vscode_ord_tui(self) -> None:
        allowlisted_cases = (
            ("deploy/helm/ordinality-appliance/Chart.yaml", "automation", "false"),
            ("editors/vscode/package.json", "docs", "false"),
            ("sidecars/ord-tui/src/main.rs", "docs", "true"),
            ("sidecars/ord-tui/Cargo.toml", "automation", "true"),
            ("sidecars/ord-tui/Cargo.lock", "docs", "true"),
            ("sidecars/ord-tui/README.md", "automation", "false"),
        )
        for path, expected_tier, expected_codeql_rust in allowlisted_cases:
            with self.subTest(allowlisted_path=path):
                out_check = self.run_classify_stdin(
                    f"{path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out_check["rust"], "false")
                self.assertEqual(out_check["deps"], "false")
                self.assertEqual(out_check["tier"], expected_tier)

                out_codeql = self.run_classify_stdin(
                    f"{path}\n", mode="codeql", include_metadata=True
                )
                self.assertEqual(out_codeql["rust"], expected_codeql_rust)
                self.assertEqual(out_codeql["deps"], "false")

                standalone_lines = self._run_worker_plan(f"{path}\n")
                self.assertIn("fault=false", standalone_lines)
                self.assertIn("no_default=false", standalone_lines)
                self.assertIn("e5=false", standalone_lines)
                self.assertIn("doctest=false", standalone_lines)
                self.assertIn("FAIL_CLOSED=0", standalone_lines)
                self.assertEqual(
                    [ln for ln in standalone_lines if ln.startswith("CRATE=")], []
                )

                mixed_lines = self._run_worker_plan(
                    f"{path}\ncrates/pqvcs-server-ops/src/lib.rs\n"
                )
                self.assertIn("fault=false", mixed_lines)
                self.assertIn("no_default=false", mixed_lines)
                self.assertIn("e5=true", mixed_lines)
                self.assertIn("FAIL_CLOSED=0", mixed_lines)
                self.assertEqual(
                    [ln for ln in mixed_lines if ln.startswith("CRATE=")],
                    ["CRATE=pqvcs-server-ops"],
                )

        for unknown_path in (
            "sidecars/other/Cargo.toml",
            "sidecars/other/Cargo.lock",
        ):
            with self.subTest(unknown_sidecar_manifest=unknown_path):
                out_check = self.run_classify_stdin(
                    f"{unknown_path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out_check["rust"], "true")
                self.assertEqual(out_check["deps"], "true")

                fc_lines = self._run_worker_plan(f"{unknown_path}\n")
                self.assertIn("fault=true", fc_lines)
                self.assertIn("no_default=true", fc_lines)
                self.assertIn("e5=true", fc_lines)
                self.assertIn("FAIL_CLOSED=1", fc_lines)
                self.assertEqual(
                    [ln for ln in fc_lines if ln.startswith("CRATE=")], []
                )

    def test_worker_plan_and_scope_split_crates_and_fixtures(self) -> None:
        fixture_cases = (
            ("docs/m4/operations-guide.md", ["CRATE=pqvcs-server-hosted-lifecycle"], "true"),
            (
                "docs/m7/wire-vectors/manifest.json",
                ["CRATE=pqvcs-server-proofs-witness", "CRATE=pqvcs-wire-proofs"],
                "true",
            ),
            (
                "docs/m7/roster-transition-vectors/accept-epoch-1.bin",
                [
                    "CRATE=pqvcs-hosted-service",
                    "CRATE=pqvcs-server-proofs-witness",
                    "CRATE=pqvcs-wire",
                ],
                "true",
            ),
            ("docs/m5/demo_contract.py", ["CRATE=pqvcs-server-sim"], "false"),
            ("docs/harness_common.py", ["CRATE=pqvcs-server-sim"], "false"),
        )
        for path, expected_crates, expected_e5 in fixture_cases:
            with self.subTest(fixture_worker_plan=path):
                lines = self._run_worker_plan(f"{path}\n")
                self.assertIn("FAIL_CLOSED=0", lines)
                self.assertIn(f"e5={expected_e5}", lines)
                self.assertEqual(
                    [ln for ln in lines if ln.startswith("CRATE=")],
                    expected_crates,
                )
                self.assertIn(f"EXISTING={path}", lines)

        split_high_risk_crates = (
            "pqvcs-server-hosted-lifecycle",
            "pqvcs-server-hosted-ops",
            "pqvcs-server-hosted-runtime",
            "pqvcs-server-hosted-types",
            "pqvcs-server-ops-core",
            "pqvcs-server-ops-workflows",
            "pqvcs-server-proofs-aux",
            "pqvcs-server-proofs-change",
            "pqvcs-server-proofs-core",
            "pqvcs-server-proofs-custody",
            "pqvcs-server-proofs-witness",
        )
        for crate in split_high_risk_crates:
            with self.subTest(split_high_risk_crate=crate):
                src_out = self.run_classify_stdin(
                    f"crates/{crate}/src/lib.rs\n", mode="check", include_metadata=True
                )
                self.assertEqual(src_out["tier"], "high-risk-core")
                self.assertEqual(src_out["affected_crates"], crate)
                test_out = self.run_classify_stdin(
                    f"crates/{crate}/tests/unit/case.rs\n",
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(test_out["tier"], "tests-only")

        for non_high_risk_crate in (
            "pqvcs-server-sim",
            "pqvcs-server-error",
            "pqvcs-server-qualification",
        ):
            with self.subTest(non_high_risk_crate=non_high_risk_crate):
                out = self.run_classify_stdin(
                    f"crates/{non_high_risk_crate}/src/lib.rs\n",
                    mode="check",
                    include_metadata=True,
                )
                self.assertEqual(out["tier"], "crate-local")

        for path, exp_verify in (
            ("crates/pqvcs-cli-proof/src/commands/proof_verify.rs", "true"),
            ("crates/pqvcs-cli-proof/src/tests/example.rs", "true"),
            ("crates/pqvcs-cli-core/src/lib.rs", "true"),
            ("crates/pqvcs-cli-test-support/src/lib.rs", "false"),
            ("crates/pqvcs-cli-proof/tests/unit.rs", "false"),
            ("crates/pqvcs-cli-proof/benches/bench.rs", "false"),
            ("crates/pqvcs-cli-proof/examples/demo.rs", "false"),
        ):
            with self.subTest(split_cli_verify_proof_action=path):
                out = self.run_classify_stdin(
                    f"{path}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out["verify_proof_action"], exp_verify)

    def test_kernel_store_embedded_vectors_scope_owner_and_consumer(self) -> None:
        graph = self._ci_scope_graph
        include_re = re.compile(r'include_(?:str|bytes)!\s*\(\s*"([^"]+)"')
        embedded: set[str] = set()
        for rs_file in (ROOT / "crates/pqvcs-kernel-store").rglob("*.rs"):
            for match in include_re.finditer(rs_file.read_text(encoding="utf-8")):
                rel = (rs_file.parent / match.group(1)).resolve().relative_to(ROOT.resolve()).as_posix()
                if not rel.startswith("crates/pqvcs-kernel-store/"):
                    embedded.add(rel)
        self.assertIn("crates/pqvcs-kernel/vectors/pack/pack-v3.txt", embedded)
        self.assertIn("crates/pqvcs-kernel/vectors/objects/loose-framing.txt", embedded)

        both = ["pqvcs-kernel", "pqvcs-kernel-store"]
        for path in sorted(embedded):
            with self.subTest(embedded_vector=path):
                self.assertEqual(graph._match_cross_crate_vector_consumers(path), ("pqvcs-kernel-store",))
                lines = self._run_worker_plan(f"{path}\n")
                self.assertIn("FAIL_CLOSED=0", lines)
                self.assertIn("RUN_CLIPPY=1", lines)
                self.assertEqual([ln for ln in lines if ln.startswith("CRATE=")], [f"CRATE={c}" for c in both])
                self.assertEqual([ln for ln in lines if ln.startswith("CLIPPY_CRATE=")], [f"CLIPPY_CRATE={c}" for c in both])
                scoped = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(
                    (scoped["rust"], scoped["rust_compile"], scoped["rust_workspace"], scoped["affected_crates"]),
                    ("true", "true", "false", ",".join(both)),
                )

        kernel_only = "crates/pqvcs-kernel/vectors/objects/blob.txt"
        self.assertEqual(graph._match_cross_crate_vector_consumers(kernel_only), ())
        self.assertEqual([ln for ln in self._run_worker_plan(f"{kernel_only}\n") if ln.startswith("CRATE=")], ["CRATE=pqvcs-kernel"])
        scoped = self.run_classify_stdin(f"{kernel_only}\n", mode="check", include_metadata=True)
        self.assertEqual(scoped["affected_crates"], "pqvcs-kernel")

    def test_worker_plan_splits_compile_embedded_from_runtime_fixtures(self) -> None:
        # 1. All 5 include_str!-embedded fixtures emit RUN_CLIPPY=1 and matching CLIPPY_CRATE=.
        for path, expected_crate in (
            ("docs/m4/operations-guide.md", "pqvcs-server-hosted-lifecycle"),
            ("artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json", "pqvcs-evidence-gate-adapter"),
            ("artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json", "pqvcs-evidence-gate-adapter"),
            ("artifacts/public-release-gate/public-release-packet.schema.json", "pqvcs-evidence-gate-adapter"),
            ("artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json", "pqvcs-evidence-gate-adapter"),
        ):
            with self.subTest(embedded_fixture=path):
                lines = self._run_worker_plan(f"{path}\n")
                self.assertIn("FAIL_CLOSED=0", lines)
                self.assertIn("RUN_CLIPPY=1", lines)
                self.assertIn("CLIPPY_FAULT=0", lines)
                self.assertIn("CLIPPY_NO_DEFAULT=0", lines)
                self.assertEqual([ln for ln in lines if ln.startswith("CLIPPY_CRATE=")], [f"CLIPPY_CRATE={expected_crate}"])
                self.assertEqual([ln for ln in lines if ln.startswith("CRATE=")], [f"CRATE={expected_crate}"])

        # 2. Runtime-only fixtures emit RUN_CLIPPY=0, CLIPPY_FAULT=0, CLIPPY_NO_DEFAULT=0, no CLIPPY_CRATE=, but keep CRATE=.
        for path, expected_crates in (
            ("docs/m9/schemas/log-v1.schema.json", ["CRATE=pqvcs-cli"]),
            ("docs/format-spec/01-encoding.md", ["CRATE=pqvcs-kernel"]),
            ("docs/m2/format.md", ["CRATE=pqvcs-kernel", "CRATE=pqvcs-kernel-store"]),
            ("docs/m3/format.md", ["CRATE=pqvcs-kernel"]),
            ("docs/m7/wire-vectors/manifest.json", ["CRATE=pqvcs-server-proofs-witness", "CRATE=pqvcs-wire-proofs"]),
            ("artifacts/evidence-gate/platform-artifact.schema.json", ["CRATE=pqvcs-evidence-gate-adapter"]),
        ):
            with self.subTest(runtime_fixture=path):
                lines = self._run_worker_plan(f"{path}\n")
                self.assertIn("FAIL_CLOSED=0", lines)
                self.assertIn("RUN_CLIPPY=0", lines)
                self.assertIn("CLIPPY_FAULT=0", lines)
                self.assertIn("CLIPPY_NO_DEFAULT=0", lines)
                self.assertEqual([ln for ln in lines if ln.startswith("CLIPPY_CRATE=")], [])
                self.assertEqual([ln for ln in lines if ln.startswith("CRATE=")], expected_crates)

        # 3. Mixed runtime-only fixture + compile-affecting .rs scopes Clippy only to the .rs crate.
        mixed = self._run_worker_plan("docs/m9/schemas/log-v1.schema.json\ncrates/pqvcs-server-ops/src/lib.rs\n")
        self.assertIn("FAIL_CLOSED=0", mixed)
        self.assertIn("fault=true", mixed)
        self.assertIn("RUN_CLIPPY=1", mixed)
        self.assertIn("CLIPPY_FAULT=0", mixed)
        self.assertIn("CLIPPY_NO_DEFAULT=0", mixed)
        self.assertEqual([ln for ln in mixed if ln.startswith("CLIPPY_CRATE=")], ["CLIPPY_CRATE=pqvcs-server-ops"])
        self.assertEqual([ln for ln in mixed if ln.startswith("CRATE=")], ["CRATE=pqvcs-cli", "CRATE=pqvcs-server-ops"])

        # 4. docs/m7/wire-vectors/README.md is pure documentation with no crates and RUN_CLIPPY=0.
        readme_lines = self._run_worker_plan("docs/m7/wire-vectors/README.md\n")
        self.assertIn("FAIL_CLOSED=0", readme_lines)
        self.assertIn("RUN_CLIPPY=0", readme_lines)
        self.assertIn("CLIPPY_FAULT=0", readme_lines)
        self.assertIn("CLIPPY_NO_DEFAULT=0", readme_lines)
        self.assertEqual([ln for ln in readme_lines if ln.startswith("CLIPPY_CRATE=")], [])
        self.assertEqual([ln for ln in readme_lines if ln.startswith("CRATE=")], [])

    def test_worker_plan_non_graph_scoping_scripts_allowlisted_and_graph_scripts_fail_closed(self) -> None:
        graph_mod = self._ci_scope_graph
        non_graph_scripts = (
            "scripts/ci-scope.sh",
            "scripts/ci_scope_workflow_diff.py",
            "scripts/ci_scope_workflow_subjob.py",
            "scripts/ci_scope_helper.py",
        )
        graph_closure_scripts = (
            "scripts/ci-scope-graph.py",
            "scripts/ci_scope_graph.py",
            "scripts/ci_scope_graph_cache.py",
            "scripts/ci_scope_fixture_patterns.py",
        )
        for path in non_graph_scripts:
            with self.subTest(allowlisted_scoping_script=path):
                self.assertFalse(graph_mod._matches_any(path, graph_mod.FAIL_CLOSED_PATTERNS))
                self.assertTrue(graph_mod._matches_any(path, graph_mod.NON_RUST_ALLOWLIST_PATTERNS))
                lines = self._run_worker_plan(
                    f"crates/pqvcs-cli-core/src/lib.rs\n{path}\n",
                )
                self.assertIn("FAIL_CLOSED=0", lines)
                self.assertIn("e5=false", lines)
                self.assertIn("doctest=false", lines)
                self.assertIn("sign_action=false", lines)
                self.assertEqual([ln for ln in lines if ln.startswith("CRATE=")], ["CRATE=pqvcs-cli-core"])
                self.assertEqual([ln for ln in lines if ln.startswith("CLIPPY_CRATE=")], ["CLIPPY_CRATE=pqvcs-cli-core"])
                clippy_plan = graph_mod.compute_static_clippy_plan_for_graph(
                    self._workspace_graph, ["crates/pqvcs-cli-core/src/lib.rs", path]
                )
                self.assertFalse(clippy_plan.fail_closed)
                self.assertIn("pqvcs-cli-core", clippy_plan.packages)

        for path in graph_closure_scripts:
            with self.subTest(fail_closed_graph_script=path):
                self.assertTrue(graph_mod._matches_any(path, graph_mod.FAIL_CLOSED_PATTERNS))
                self.assertFalse(graph_mod._matches_any(path, graph_mod.NON_RUST_ALLOWLIST_PATTERNS))
                lines = self._run_worker_plan(
                    f"crates/pqvcs-cli-core/src/lib.rs\n{path}\n",
                )
                self.assertIn("FAIL_CLOSED=1", lines)
                self.assertIn("e5=true", lines)
                self.assertIn("doctest=true", lines)
                clippy_plan = graph_mod.compute_static_clippy_plan_for_graph(
                    self._workspace_graph, ["crates/pqvcs-cli-core/src/lib.rs", path]
                )
                self.assertTrue(clippy_plan.fail_closed)

        for preserved in (
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/*",
            "deny.toml",
            "supply-chain/*",
            "scripts/check.sh",
            "scripts/check.ps1",
        ):
            self.assertIn(preserved, graph_mod.FAIL_CLOSED_PATTERNS)