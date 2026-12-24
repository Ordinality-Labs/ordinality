import json
import os
import re
import subprocess
import sys
import unittest

from ci_scope_test_support import (
    CHECK_WORKFLOW,
    CiScopeTestBase,
    GRAPH_HELPER,
    ROOT,
    expected_check_outputs,
    git,
    parse_kv,
)


class CiScopeWorkflowContractsTest(CiScopeTestBase):
    def test_classify_stdin_cache_pruning_scope(self) -> None:
        trigger_paths = (
            ".github/workflows/check.yml",
            "scripts/check.ps1",
            "scripts/check.sh",
            "scripts/prune-target-cache.py",
            "scripts/prune-gha-target-caches.py",
        )
        for path in trigger_paths:
            with self.subTest(trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "true")

        non_trigger_paths = (
            "crates/pqvcs-kernel/src/lib.rs",
            "crates/pqvcs-cli/src/main.rs",
            "docs/architecture.md",
            "scripts/ci-scope.sh",
            "scripts/restore-git-mtime.py",
            ".github/workflows/codeql.yml",
        )
        for path in non_trigger_paths:
            with self.subTest(non_trigger_path=path):
                out = self.run_classify_stdin(f"{path}\n", mode="check")
                self.assertEqual(out["cache_pruning"], "false")

        # Empty input fails open to cache_pruning=true.
        self.assertEqual(self.run_classify_stdin("", mode="check")["cache_pruning"], "true")

    def test_check_workflow_scoped_cache_pruning_dry_run_contract(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")

        def get_job_body(job_name: str) -> str:
            job_match = re.search(
                rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                workflow_text,
                flags=re.MULTILINE | re.DOTALL,
            )
            self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
            assert job_match is not None
            return job_match.group(1)

        # Scope job must expose cache_pruning.
        scope_body = get_job_body("scope")
        self.assertIn(
            "cache_pruning: ${{ steps.scope.outputs.cache_pruning }}",
            scope_body,
            "scope must expose cache_pruning output",
        )

        # All six compile jobs must run Prepare & Prune on PRs with cache_pruning == 'true'
        # in --dry-run mode, while keeping Save target cache strictly main-push-only.
        compile_jobs = (
            "linux_build",
            "linux_static",
            "linux_secondary",
            "windows_build",
            "windows_static",
            "windows_secondary",
        )
        for job_name in compile_jobs:
            with self.subTest(compile_job=job_name):
                body = get_job_body(job_name)
                pr_clause = (
                    "(github.event_name == 'pull_request' && "
                    "needs.scope.outputs.cache_pruning == 'true')"
                )

                prep_match = re.search(
                    r"^      - name: Prepare target cache pruning\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prep_match, f"{job_name} missing Prepare target cache pruning")
                assert prep_match is not None
                self.assertIn(pr_clause, prep_match.group(1))
                self.assertIn("--prepare", prep_match.group(1))
                if job_name.startswith("windows_"):
                    self.assertIn("CARGO_ACTIVE_UNITS_FILE=", prep_match.group(1))

                prune_match = re.search(
                    r"^      - name: Prune stale target artifacts\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(prune_match, f"{job_name} missing Prune stale target artifacts")
                assert prune_match is not None
                self.assertIn(pr_clause, prune_match.group(1))
                self.assertIn("--dry-run", prune_match.group(1))

                save_match = re.search(
                    r"^      - name: Save target cache\n(.*?)(?=^      - |\Z)",
                    body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(save_match, f"{job_name} missing Save target cache")
                assert save_match is not None
                save_if = next(
                    (
                        line.strip()
                        for line in save_match.group(1).splitlines()
                        if line.strip().startswith("if:")
                    ),
                    "",
                )
                self.assertEqual(
                    save_if,
                    "if: runner.environment == 'github-hosted' && github.event_name == 'push' && github.ref == 'refs/heads/main' && steps.target_cache.outputs.cache-hit != 'true'",
                )

        # Read-only PR dry-run cache pruning job must not request actions: write.
        dry_run_body = get_job_body("prune_target_caches_dry_run")
        self.assertIn(
            "if: github.event_name == 'pull_request' && needs.scope.outputs.skip != 'true' && needs.scope.outputs.cache_pruning == 'true'",
            dry_run_body,
        )
        perm_match = re.search(
            r"^    permissions:\n(.*?)(?=^    [A-Za-z0-9_-]+:|\Z)",
            dry_run_body,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(perm_match)
        assert perm_match is not None
        perm_lines = {
            line.strip() for line in perm_match.group(1).splitlines() if line.strip()
        }
        self.assertEqual(
            perm_lines,
            {"actions: read", "contents: read", "pull-requests: read"},
        )
        self.assertNotIn("actions: write", dry_run_body)
        self.assertIn(
            "python3 scripts/prune-gha-target-caches.py --ref refs/heads/main --keep 1 --dry-run",
            dry_run_body,
        )

        # Live prune_target_caches job must remain push-to-main only.
        live_prune_body = get_job_body("prune_target_caches")
        self.assertIn(
            "if: always() && github.event_name == 'push' && github.ref == 'refs/heads/main'",
            live_prune_body,
        )

        # Linux aggregator must depend on and enforce prune_target_caches_dry_run.
        linux_body = get_job_body("linux")
        self.assertIn("prune_target_caches_dry_run", linux_body)

    def test_check_mode_pr_secondary_lane_closures_against_real_workspace(self) -> None:
        repo, base = self.init_workspace_repo()
        cases = (
            ("sim_tests_only", ["crates/pqvcs-server-sim/tests/pr545.rs"], False, False, False),
            ("bench_crate_only", ["crates/pqvcs-bench/src/lib.rs"], False, False, False),
            ("hosted_service_no_doctest", ["crates/pqvcs-hosted-service/src/lib.rs"], False, False, False),
            ("hosted_store_no_doctest", ["crates/pqvcs-hosted-store/src/lib.rs"], False, False, False),
            ("sim_lib_no_doctest_dep", ["crates/pqvcs-server-sim/src/lib.rs"], False, False, False),
            ("concealment_doctest", ["crates/pqvcs-server-concealment/src/lib.rs"], False, False, True),
            ("server_ops_e5", ["crates/pqvcs-server-ops/src/lib.rs"], False, False, True),
            ("wire_test_support_dev_dep_of_e5_root", ["crates/pqvcs-wire-test-support/src/lib.rs"], False, False, True),
            ("sign_no_default_only", ["crates/pqvcs-sign/src/lib.rs"], False, True, False),
            ("cli_fault_and_no_default", ["crates/pqvcs-cli/src/main.rs"], True, True, False),
            ("kernel_fault_and_no_default_decoupled_from_e5", ["crates/pqvcs-kernel/src/lib.rs"], True, True, False),
            ("wire_all_closures", ["crates/pqvcs-wire/src/lib.rs"], True, True, True),
            ("sim_tests_plus_readme", ["crates/pqvcs-server-sim/tests/pr545.rs", "README.md"], False, False, False),
            ("sim_tests_plus_ci_scope_fails_closed", ["crates/pqvcs-server-sim/tests/pr545.rs", "scripts/ci-scope.sh"], True, True, True),
        )
        for idx, (label, rel_paths, exp_fault, exp_no_default, exp_e5) in enumerate(cases):
            with self.subTest(case=label):
                git(repo, "checkout", "-B", f"pr-{idx}", base)
                for rel_path in rel_paths:
                    target = repo / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(f"// change {label}\n", encoding="utf-8")
                    git(repo, "add", rel_path)
                git(repo, "commit", "-m", label)
                head = git(repo, "rev-parse", "HEAD")

                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(
                        True,
                        False,
                        sign_action=any(p.startswith("crates/pqvcs-sign/") for p in rel_paths),
                        fault=exp_fault,
                        no_default=exp_no_default,
                        e5=exp_e5,
                    ),
                )

    def test_check_mode_pr_doctest_enabled_crate_and_dev_dep_trigger_e5(self) -> None:
        repo, _ = self.init_workspace_repo()
        hosted_manifest = repo / "crates" / "pqvcs-hosted-service" / "Cargo.toml"
        hosted_manifest.write_text(
            hosted_manifest.read_text(encoding="utf-8").replace("doctest = false\n", ""),
            encoding="utf-8",
        )
        git(repo, "add", "crates/pqvcs-hosted-service/Cargo.toml")
        git(repo, "commit", "-m", "enable doctests on pqvcs-hosted-service")
        base = git(repo, "rev-parse", "HEAD")

        cases = (
            ("hosted_service_doctest", "crates/pqvcs-hosted-service/src/lib.rs"),
            ("sim_lib_dev_dep_of_doctest", "crates/pqvcs-server-sim/src/lib.rs"),
        )
        for idx, (label, rel_path) in enumerate(cases):
            with self.subTest(case=label):
                git(repo, "checkout", "-B", f"doctest-{idx}", base)
                target = repo / rel_path
                target.write_text(f"// change {label}\n", encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", label)
                head = git(repo, "rev-parse", "HEAD")

                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(
                        True,
                        False,
                        sign_action=False,
                        fault=False,
                        no_default=False,
                        e5=True,
                    ),
                )

    def test_check_mode_pr_fail_closed_triggers_and_graph_errors(self) -> None:
        repo, base = self.init_workspace_repo()
        fail_closed_cases = (
            ("root_cargo_toml", "Cargo.toml", False, True, True, False),
            ("cargo_lock", "Cargo.lock", False, True, True, False),
            ("rust_toolchain", "rust-toolchain.toml", False, True, True, False),
            ("cargo_config", ".cargo/config.toml", False, True, True, False),
            ("deny_toml", "deny.toml", False, True, True, False),
            ("supply_chain", "supply-chain/approved-graph.toml", False, True, True, False),
            ("check_sh", "scripts/check.sh", False, True, False, True),
            ("check_ps1", "scripts/check.ps1", False, False, True, True),
            ("check_workflow", ".github/workflows/check.yml", True, True, True, True),
            ("sidecar_other", "sidecars/other/src/main.rs", False, True, True, False),
            ("unknown_crate_dir", "crates/pqvcs-unknown/src/lib.rs", False, True, True, False),
            ("unknown_top_level", "new-top-level/file.txt", False, True, True, False),
        )
        for idx, (label, rel_path, exp_actions, exp_linux_rust, exp_windows_rust, exp_cache_pruning) in enumerate(fail_closed_cases):
            with self.subTest(case=label):
                git(repo, "checkout", "-B", f"fc-{idx}", base)
                target = repo / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                if rel_path == "Cargo.toml":
                    target.write_text(target.read_text(encoding="utf-8") + "\n# touch\n", encoding="utf-8")
                else:
                    target.write_text(f"# touch {label}\n", encoding="utf-8")
                git(repo, "add", rel_path)
                git(repo, "commit", "-m", label)
                head = git(repo, "rev-parse", "HEAD")

                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": "pull_request",
                        "BASE_SHA": base,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(
                        True,
                        exp_actions,
                        linux_rust=exp_linux_rust,
                        windows_rust=exp_windows_rust,
                        cache_pruning=exp_cache_pruning,
                        sign_action=rel_path in {
                            "Cargo.toml",
                            "Cargo.lock",
                            "rust-toolchain.toml",
                            ".github/workflows/check.yml",
                        },
                        fault=True,
                        no_default=True,
                        e5=True,
                    ),
                )

        # Malformed root Cargo.toml on an isolated crate PR must fail closed.
        git(repo, "checkout", "-B", "bad-manifest", base)
        sim_test = repo / "crates" / "pqvcs-server-sim" / "tests" / "case.rs"
        sim_test.parent.mkdir(parents=True, exist_ok=True)
        sim_test.write_text("// isolated\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-sim/tests/case.rs")
        git(repo, "commit", "-m", "isolated sim test")
        head = git(repo, "rev-parse", "HEAD")
        (repo / "Cargo.toml").write_text("[workspace\nbroken toml\n", encoding="utf-8")

        out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base,
                "HEAD_SHA": head,
            },
            mode="check",
        )
        self.assertEqual(out, expected_check_outputs(True, False, fault=True, no_default=True, e5=True))

    def test_check_mode_non_pr_events_always_enable_all_secondary_lanes(self) -> None:
        repo, base = self.init_workspace_repo()
        sim_test = repo / "crates" / "pqvcs-server-sim" / "tests" / "pr545.rs"
        sim_test.parent.mkdir(parents=True, exist_ok=True)
        sim_test.write_text("// isolated test\n", encoding="utf-8")
        git(repo, "add", "crates/pqvcs-server-sim/tests/pr545.rs")
        git(repo, "commit", "-m", "isolated sim test")
        head = git(repo, "rev-parse", "HEAD")

        # Push to main with an isolated crate change still runs all secondary lanes.
        bin_dir, config_path, _ = self.install_gh_json_stub()
        config_path.write_text(
            json.dumps(
                {
                    "repos/danielrwhitaker/ordinality/actions/workflows/check.yml/runs": {
                        "json": {
                            "workflow_runs": [
                                {
                                    "id": 900,
                                    "event": "push",
                                    "conclusion": "success",
                                    "head_sha": base,
                                }
                            ]
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        push_out = self.run_gha_mode(
            repo,
            {
                "PATH": str(bin_dir) + os.pathsep + os.environ.get("PATH", ""),
                "GH_API_CONFIG": str(config_path),
                "EVENT_NAME": "push",
                "EVENT_FORCED": "false",
                "BASE_SHA": base,
                "HEAD_SHA": head,
                "GH_REPO": "danielrwhitaker/ordinality",
                "WORKFLOW_FILE": "check.yml",
                "REF_NAME": "main",
                "CURRENT_RUN_ID": "901",
            },
            mode="check",
        )
        self.assertEqual(push_out, expected_check_outputs(True, False, fault=True, no_default=True, e5=True))

        # workflow_dispatch and schedule always fail closed with all secondary lanes enabled.
        for event in ("workflow_dispatch", "schedule"):
            with self.subTest(event=event):
                out = self.run_gha_mode(
                    repo,
                    {
                        "EVENT_NAME": event,
                        "BASE_SHA": head,
                        "HEAD_SHA": head,
                    },
                    mode="check",
                )
                self.assertEqual(
                    out,
                    expected_check_outputs(True, True, cache_pruning=True, fault=True, no_default=True, e5=True),
                )

    def test_static_jobs_check_preinstalled_cargo_deny_before_cache(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        for job_name in ("linux_static", "windows_static"):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                preinstalled_pos = job_body.find("- name: Check preinstalled cargo-deny")
                cache_pos = job_body.find("- name: Cache cargo-deny")
                install_pos = job_body.find("- name: Install cargo-deny")
                self.assertGreater(preinstalled_pos, -1)
                self.assertGreater(cache_pos, preinstalled_pos)
                self.assertGreater(install_pos, cache_pos)

                cache_step = re.search(
                    r"^      - name: Cache cargo-deny\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(cache_step)
                assert cache_step is not None
                cache_lines = {line.strip() for line in cache_step.group(1).splitlines()}
                self.assertIn("id: cargo_deny_cache", cache_lines)
                self.assertIn(
                    "if: runner.environment == 'github-hosted' && steps.preinstalled.outputs.deny != 'true'",
                    cache_lines,
                )

                install_step = re.search(
                    r"^      - name: Install cargo-deny\n(.*?)(?=^      - |\Z)",
                    job_body,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(install_step)
                assert install_step is not None
                install_lines = {line.strip() for line in install_step.group(1).splitlines()}
                self.assertIn(
                    "if: steps.preinstalled.outputs.deny != 'true' && steps.cargo_deny_cache.outputs.cache-hit != 'true'",
                    install_lines,
                )

    def test_non_rust_paths_and_static_scripts_scope_and_allowlist(self) -> None:
        non_rust_paths = (
            "infra/pulumi/.gitignore",
            "infra/pulumi/Pulumi.dev.yaml",
            "infra/pulumi/Pulumi.yaml",
            "infra/pulumi/esc/ordinality-dev.yaml",
            "infra/pulumi/index.ts",
            "infra/pulumi/package-lock.json",
            "infra/pulumi/package.json",
            "infra/pulumi/policy/PulumiPolicy.yaml",
            "infra/pulumi/policy/index.ts",
            "infra/pulumi/policy/package.json",
            "infra/pulumi/policy/tsconfig.json",
            "infra/pulumi/tsconfig.json",
            "scripts/install-ord.ps1",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            ".github/badges/license-apache-2.0.svg",
            "Dockerfile",
            ".dockerignore",
            ".devcontainer/devcontainer.json",
        )
        static_script_paths = (
            "scripts/check_fmt.py",
            "scripts/test_check_fmt.py",
            "scripts/check-legacy-names.py",
            "scripts/check-no-path-attrs.py",
            "scripts/check-wildcard-reexports.py",
            "scripts/check-file-size-ratchet.py",
            "scripts/file-size-ratchet-baseline.json",
            "scripts/check-cli-docs-coverage.py",
            "scripts/prune-target-cache.py",
            "scripts/test_artifact_schemas.py",
            "scripts/validate_artifact_schemas.py",
            "scripts/test_doc_honesty.py",
        )

        # Empty diff must fail open to static_scripts=true, conformance_static=true, and binary_replay=true as well.
        for mode in ("check", "codeql"):
            empty_out = self.run_classify_stdin("", mode=mode, include_metadata=True)
            self.assertEqual(empty_out["static_scripts"], "true")
            self.assertEqual(empty_out["conformance_static"], "true")
            self.assertEqual(empty_out["binary_replay"], "true")
            self.assertEqual(empty_out["rust"], "true")

        for path in non_rust_paths:
            for mode in ("check", "codeql"):
                with self.subTest(non_rust_path=path, mode=mode):
                    out = self.run_classify_stdin(f"{path}\n", mode=mode, include_metadata=True)
                    self.assertEqual(out["rust"], "false")
                    self.assertEqual(out["linux_rust"], "false")
                    self.assertEqual(out["windows_rust"], "false")
                    self.assertEqual(out["static_scripts"], "false")
                    self.assertEqual(out["deps"], "false")

        for path in static_script_paths:
            with self.subTest(static_script_path=path):
                out_check = self.run_classify_stdin(f"{path}\n", mode="check", include_metadata=True)
                self.assertEqual(out_check["static_scripts"], "true")
                self.assertEqual(out_check["rust"], "false")
                self.assertEqual(out_check["linux_rust"], "false")
                self.assertEqual(out_check["windows_rust"], "false")
                self.assertEqual(out_check["deps"], "false")
                self.assertEqual(out_check["tier"], "automation")

                out_codeql = self.run_classify_stdin(f"{path}\n", mode="codeql", include_metadata=True)
                self.assertEqual(out_codeql["static_scripts"], "true")
                self.assertEqual(out_codeql["rust"], "false")

        # All 20 non-Rust paths and 12 static scripts must remain allowlisted in ci-scope-graph.py
        # when paired with a crate-local change that needs no secondary lanes.
        for path in (*non_rust_paths, *static_script_paths):
            with self.subTest(graph_allowlist_path=path):
                proc = subprocess.run(
                    [sys.executable, str(GRAPH_HELPER), "--repo-root", str(ROOT)],
                    input=f"crates/pqvcs-bench/src/lib.rs\n{path}\n",
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(
                    parse_kv(proc.stdout),
                    {"fault": "false", "no_default": "false", "e5": "false"},
                )

        # Preserve existing Rust and dependency coverage for artifacts/* and sidecars/sentry-telemetry/Cargo.{toml,lock}.
        artifact_out = self.run_classify_stdin(
            "artifacts/m5-handoff/m5-handoff-packet.schema.json\n",
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(artifact_out["rust"], "true")
        self.assertEqual(artifact_out["linux_rust"], "true")
        self.assertEqual(artifact_out["windows_rust"], "true")
        self.assertEqual(artifact_out["static_scripts"], "false")

        for sidecar_manifest in (
            "sidecars/sentry-telemetry/Cargo.toml",
            "sidecars/sentry-telemetry/Cargo.lock",
        ):
            with self.subTest(sidecar_manifest=sidecar_manifest):
                out = self.run_classify_stdin(
                    f"{sidecar_manifest}\n", mode="check", include_metadata=True
                )
                self.assertEqual(out["deps"], "true")
                self.assertEqual(out["tier"], "high-risk-core")

        # Verify GHA check mode emits static_scripts=true on static-script-only and mixed PR diffs.
        repo, base = self.init_workspace_repo()
        git(repo, "checkout", "-B", "static-only", base)
        target = repo / "scripts" / "check_fmt.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# static script edit\n", encoding="utf-8")
        git(repo, "add", "scripts/check_fmt.py")
        git(repo, "commit", "-m", "edit static script")
        static_head = git(repo, "rev-parse", "HEAD")

        static_gha = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": static_head},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(static_gha["static_scripts"], "true")
        self.assertEqual(static_gha["rust"], "false")
        self.assertEqual(static_gha["linux_rust"], "false")
        self.assertEqual(static_gha["windows_rust"], "false")
        self.assertEqual(static_gha["tier"], "automation")
        self.assertEqual(static_gha["fault"], "false")
        self.assertEqual(static_gha["no_default"], "false")
        self.assertEqual(static_gha["e5"], "false")

        git(repo, "checkout", "-B", "static-plus-crate", base)
        (repo / "scripts").mkdir(parents=True, exist_ok=True)
        (repo / "scripts" / "check_fmt.py").write_text("# static script edit\n", encoding="utf-8")
        (repo / "crates" / "pqvcs-bench" / "src" / "lib.rs").write_text("// bench\n", encoding="utf-8")
        git(repo, "add", "scripts/check_fmt.py", "crates/pqvcs-bench/src/lib.rs")
        git(repo, "commit", "-m", "edit static script and bench crate")
        mixed_head = git(repo, "rev-parse", "HEAD")

        mixed_gha = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": mixed_head},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(mixed_gha["static_scripts"], "true")
        self.assertEqual(mixed_gha["rust"], "true")
        self.assertEqual(mixed_gha["linux_rust"], "true")
        self.assertEqual(mixed_gha["windows_rust"], "true")
        self.assertEqual(mixed_gha["tier"], "crate-local")
        self.assertEqual(mixed_gha["fault"], "false")
        self.assertEqual(mixed_gha["no_default"], "false")
        self.assertEqual(mixed_gha["e5"], "false")

        # Sidecar Cargo.toml in GHA check mode still promotes rust=true and fails closed on secondary lanes.
        git(repo, "checkout", "-B", "sidecar-cargo", base)
        sidecar_toml = repo / "sidecars" / "sentry-telemetry" / "Cargo.toml"
        sidecar_toml.parent.mkdir(parents=True, exist_ok=True)
        sidecar_toml.write_text("[package]\nname = \"sentry-telemetry\"\n", encoding="utf-8")
        git(repo, "add", "sidecars/sentry-telemetry/Cargo.toml")
        git(repo, "commit", "-m", "edit sidecar cargo toml")
        sidecar_head = git(repo, "rev-parse", "HEAD")

        sidecar_gha = self.run_gha_mode(
            repo,
            {"EVENT_NAME": "pull_request", "BASE_SHA": base, "HEAD_SHA": sidecar_head},
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(sidecar_gha["rust"], "true")
        self.assertEqual(sidecar_gha["linux_rust"], "true")
        self.assertEqual(sidecar_gha["windows_rust"], "true")
        self.assertEqual(sidecar_gha["fault"], "true")
        self.assertEqual(sidecar_gha["no_default"], "true")
        self.assertEqual(sidecar_gha["e5"], "true")

    def test_macos_rust_scope_and_workflow_contract(self) -> None:
        cases = (
            ("crates/pqvcs-cli/src/main.rs\n", "true"),
            ("Cargo.toml\n", "true"),
            ("Cargo.lock\n", "true"),
            ("scripts/check.sh\n", "true"),
            ("scripts/cargo-env.sh\n", "true"),
            (".github/workflows/check.yml\n", "true"),
            ("actions/setup-rust-toolchain/action.yml\n", "true"),
            ("scripts/check.ps1\n", "false"),
            ("scripts/sccache-probe.sh\n", "false"),
            ("README.md\n", "false"),
            ("docs/onramp/README.md\n", "false"),
            ("", "true"),
        )
        for paths, expected_macos_rust in cases:
            with self.subTest(paths=paths.strip() or "<empty>"):
                out = self.run_classify_stdin(paths, mode="check", include_metadata=True)
                self.assertEqual(out["macos_rust"], expected_macos_rust)

        # In GHA check mode, deps=true (e.g. deny.toml) promotes macos_rust=true.
        repo, base_sha = self.init_repo()
        (repo / "deny.toml").write_text("# test\n", encoding="utf-8")
        git(repo, "add", "deny.toml")
        git(repo, "commit", "-m", "touch deny.toml")
        head_sha = git(repo, "rev-parse", "HEAD")
        gha_out = self.run_gha_mode(
            repo,
            {
                "EVENT_NAME": "pull_request",
                "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha,
            },
            mode="check",
            include_metadata=True,
        )
        self.assertEqual(gha_out["macos_rust"], "true")

        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        scope_match = re.search(
            r"^  scope:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(scope_match)
        assert scope_match is not None
        self.assertIn(
            "macos_rust: ${{ steps.scope.outputs.macos_rust }}",
            scope_match.group(1),
        )

        macos_match = re.search(
            r"^  macos:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            workflow_text,
            flags=re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(macos_match, "missing macos job in check.yml")
        assert macos_match is not None
        macos_body = macos_match.group(1)
        self.assertIn("runs-on: macos-15", macos_body)
        self.assertIn(
            "if: github.event_name == 'workflow_dispatch' && needs.scope.outputs.skip != 'true'",
            macos_body,
        )
        self.assertNotIn("mold", macos_body)
        self.assertIn("--no-default-features", macos_body)
        self.assertIn("--features fault-injection", macos_body)

        toolchain_action = (
            ROOT / "actions" / "setup-rust-toolchain" / "action.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("aarch64-apple-darwin", toolchain_action)
        self.assertIn("x86_64-apple-darwin", toolchain_action)

    def test_compile_jobs_disable_debuginfo(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        compile_jobs = (
            "linux_build",
            "linux_static",
            "linux_secondary",
            "windows_build",
            "windows_static",
            "windows_secondary",
            "macos",
        )
        for job_name in compile_jobs:
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                env_match = re.search(
                    r"^    env:\n((?:      [^\n]*\n)*)",
                    job_body,
                    flags=re.MULTILINE,
                )
                self.assertIsNotNone(env_match, f"missing env block in job {job_name}")
                assert env_match is not None
                env_lines = {line.strip() for line in env_match.group(1).splitlines()}
                self.assertIn("CARGO_PROFILE_DEV_DEBUG: 0", env_lines)
                self.assertIn("CARGO_PROFILE_TEST_DEBUG: 0", env_lines)

    def test_prebuilt_shards_gate_toolchain_to_shard_one_and_probe_cargo_nextest_directly(self) -> None:
        workflow_text = CHECK_WORKFLOW.read_text(encoding="utf-8")
        for job_name in ("linux_shard", "windows_shard"):
            with self.subTest(job=job_name):
                job_match = re.search(
                    rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                    workflow_text,
                    flags=re.MULTILINE | re.DOTALL,
                )
                self.assertIsNotNone(job_match, f"missing job {job_name} in check.yml")
                assert job_match is not None
                job_body = job_match.group(1)

                self.assertIn(
                    "      - name: Setup pinned Rust toolchain\n"
                    "        if: matrix.shard == 1\n"
                    "        uses: ./actions/setup-rust-toolchain",
                    job_body,
                )
                self.assertNotIn("Swatinem/rust-cache", job_body)
                self.assertIn(
                    'if [[ "$(cargo-nextest nextest --version 2>/dev/null)" == "cargo-nextest ',
                    job_body,
                )
                self.assertNotIn("cargo nextest --version", job_body)

    def test_setup_rust_toolchain_action_windows_pwsh_contract(self) -> None:
        action_text = (
            ROOT / "actions" / "setup-rust-toolchain" / "action.yml"
        ).read_text(encoding="utf-8")

        steps = re.split(r"(?=^    - name: )", action_text, flags=re.MULTILINE)
        steps_by_name: dict[str, str] = {}
        for block in steps[1:]:
            first_line = block.splitlines()[0]
            name = first_line.split("- name: ", 1)[1].strip()
            steps_by_name[name] = block

        self.assertIn("Resolve pinned Rust toolchain cache path", steps_by_name)
        self.assertIn("Resolve pinned Rust toolchain cache path (Windows)", steps_by_name)
        self.assertIn("Restore pinned Rust toolchain cache", steps_by_name)
        self.assertIn("Install pinned Rust toolchain", steps_by_name)
        self.assertIn("Install pinned Rust toolchain (Windows)", steps_by_name)
        self.assertIn("Save pinned Rust toolchain cache", steps_by_name)

        unix_resolve = steps_by_name["Resolve pinned Rust toolchain cache path"]
        self.assertIn("id: rust_toolchain_unix", unix_resolve)
        self.assertIn(
            "if: runner.environment == 'github-hosted' && runner.os != 'Windows'",
            unix_resolve,
        )
        self.assertIn("shell: bash", unix_resolve)

        win_resolve = steps_by_name["Resolve pinned Rust toolchain cache path (Windows)"]
        self.assertIn("id: rust_toolchain_windows", win_resolve)
        self.assertIn(
            "if: runner.environment == 'github-hosted' && runner.os == 'Windows'",
            win_resolve,
        )
        self.assertIn("shell: pwsh", win_resolve)
        self.assertIn("$env:RUSTUP_HOME", win_resolve)
        self.assertIn("$env:USERPROFILE", win_resolve)
        self.assertIn("RUNNER_TEMP", win_resolve)
        self.assertIn("rustc -vV", win_resolve)
        self.assertIn("x86_64-pc-windows-msvc", win_resolve)
        self.assertIn("GITHUB_OUTPUT", win_resolve)
        self.assertNotRegex(win_resolve, r"(?i)\$host\s*=")

        cache_expr = (
            "steps.rust_toolchain_windows.outputs.toolchain_dir || "
            "steps.rust_toolchain_unix.outputs.toolchain_dir"
        )
        restore_step = steps_by_name["Restore pinned Rust toolchain cache"]
        self.assertIn(f"({cache_expr}) != ''", restore_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", restore_step)
        self.assertIn(
            "key: rust-toolchain-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('rust-toolchain.toml') }}",
            restore_step,
        )

        save_step = steps_by_name["Save pinned Rust toolchain cache"]
        self.assertIn(f"({cache_expr}) != ''", save_step)
        self.assertIn(f"path: ${{{{ {cache_expr} }}}}", save_step)

        unix_install = steps_by_name["Install pinned Rust toolchain"]
        self.assertIn("if: runner.os != 'Windows'", unix_install)
        self.assertIn("shell: bash", unix_install)
        self.assertNotIn("runner.environment", unix_install)

        win_install = steps_by_name["Install pinned Rust toolchain (Windows)"]
        self.assertIn("if: runner.os == 'Windows'", win_install)
        self.assertIn("shell: pwsh", win_install)
        self.assertNotIn("runner.environment", win_install)
        self.assertIn("rustup toolchain install", win_install)
        self.assertIn("rustc --version", win_install)
        self.assertIn("cargo --version", win_install)
        self.assertIn("$LASTEXITCODE", win_install)


if __name__ == "__main__":
    unittest.main()
