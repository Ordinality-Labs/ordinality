#!/usr/bin/env bash
# Path-scoping classifier shared by GitHub Actions and local Git hooks.
# Decides whether changed files can affect Rust checks (rust), dependency /
# build-firewall / policy checks (deps), GitHub Actions workflows/actions
# (actions), action SHA pin validation (action_pins), automation / hook
# scripts (automation), the M8 local lab harness (m8_lab), CI cache-pruning
# workflows/scripts (cache_pruning), the actions/sign composite smoke test
# (sign_action), the actions/verify-proof composite smoke test
# (verify_proof_action), the actions/verify-provenance composite smoke test
# (verify_provenance_action), cold-runner action verification (action_cold), the
# isolated Sentry telemetry sidecar (sentry_sidecar), Pulumi TypeScript
# packages (pulumi), or the self-hosted appliance container build
# (appliance_container). Fails open when the diff cannot be read or classified
# so a checkout or history problem never becomes a silent skipped check.
#
# Modes:
#   scripts/ci-scope.sh [--mode check|codeql]
#     GitHub Actions mode (writes scope booleans including rust, platform/secondary lanes,
#     actions, automation, sidecars, tier, and affected_crates to GITHUB_OUTPUT).
#   scripts/ci-scope.sh [--mode check|codeql] --classify-stdin
#     Reads newline-delimited paths from stdin and prints scope key=value lines to stdout.
set -euo pipefail

is_zero_oid() { case "${1:-}" in ""|*[!0]*) return 1 ;; *) return 0 ;; esac; }

tier_rank() {
    case "$1" in
        docs) _tier_rank=0 ;; automation) _tier_rank=1 ;; milestone-python) _tier_rank=2 ;;
        tests-only) _tier_rank=3 ;; crate-local) _tier_rank=4 ;; *) _tier_rank=5 ;;
    esac
}

promote_tier() {
    local candidate_rank current_rank
    tier_rank "$1"; candidate_rank="$_tier_rank"
    tier_rank "$tier"; current_rank="$_tier_rank"
    (( candidate_rank > current_rank )) && tier="$1"
    return 0
}

reset_scope_flags() {
    rust=false; rust_compile=false; linux_rust=false; linux_rust_static=false; cli_smoke=false; windows_rust=false; macos_rust=false; macos_specific=false; rust_workspace=false
    local_rust=false; local_rust_workspace=false
    static_scripts=false; conformance_static=false; docs_static=false; prototype_browser=false; binary_replay=false
    deps=false; actions=false; action_pins=false; automation=false; m8_lab=false; cache_pruning=false
    sign_action=false; verify_proof_action=false; verify_provenance_action=false; action_cold=false
    sentry_sidecar=false; ord_tui=false; ord_mcp=false; vscode_extension=false; neovim_plugin=false; pulumi=false; site=false; appliance_container=false
    tier=docs; affected_crates=""
}

set_fail_closed_scope_defaults() {
    rust=true; rust_compile=true; linux_rust=true; linux_rust_static=true; cli_smoke=true; windows_rust=true; macos_rust=true; macos_specific=true; rust_workspace=true
    local_rust=true; local_rust_workspace=true
    static_scripts=true; conformance_static=true; docs_static=true; prototype_browser=true; binary_replay=true
    deps=true; actions=true; action_pins=true; automation=true; m8_lab=true; cache_pruning=true
    sign_action=true; verify_proof_action=true; verify_provenance_action=true; action_cold=true
    sentry_sidecar=true; ord_tui=true; ord_mcp=true; vscode_extension=true; neovim_plugin=true; pulumi=true; site=true; appliance_container=true
    tier=high-risk-core
    affected_crates=""
}

join_sorted_unique_crates() {
    local LC_ALL=C _item _j _n _dup IFS=,
    local -a sorted_crates=()
    for _item in "$@"; do
        _n="${#sorted_crates[@]}"; _dup=false; _j=0
        while (( _j < _n )); do
            if [[ "${sorted_crates[$_j]}" == "$_item" ]]; then _dup=true; break
            elif [[ "$_item" < "${sorted_crates[$_j]}" ]]; then break; fi
            _j=$(( _j + 1 ))
        done
        if [[ "$_dup" == false ]]; then
            if (( _j == _n )); then sorted_crates+=("$_item")
            elif (( _j == 0 )); then sorted_crates=("$_item" "${sorted_crates[@]}")
            else sorted_crates=("${sorted_crates[@]:0:$_j}" "$_item" "${sorted_crates[@]:$_j}"); fi
        fi
    done
    affected_crates="${sorted_crates[*]}"
}

classify_paths() {
    local changed="$1" saw_path=false first_crate="" multi_crates=false
    local -a crates_arr=()
    set_fail_closed_scope_defaults
    [[ -z "$changed" ]] && return 0
    reset_scope_flags
    while IFS= read -r path; do
        path="${path%$'\r'}"
        [[ -z "${path//[[:space:]]/}" ]] && continue
        saw_path=true
        local path_automation=false path_static_script=false path_rust=false path_local_rust=false path_deps=false path_wildcard=false
        case "$path" in .github/workflows/*|.github/actions/*|actions/*) actions=true ;; esac
        case "$path" in .github/workflows/*|.github/actions/*|actions/*/action.yml|actions/*/action.yaml|scripts/check-action-pins.py|scripts/check_action_pins.py) action_pins=true ;; esac
        case "$path" in
            scripts/automation/*.md) ;;
            scripts/automation/*|site/*|scripts/ci-runner/*|scripts/ci_runner_staleness.py|Dockerfile|deploy/appliance/*|deploy/helm/*|scripts/build-appliance-binaries.sh|rust-toolchain.toml|.githooks/*|scripts/check.sh|scripts/check_sh/*|scripts/check.ps1|scripts/check_ps1/*|scripts/macos-pr-core-build.sh|.config/linux-shard-weights.json|.config/macos-shard-weights.json|.config/windows-shard-weights.json|.config/nextest.toml|.config/nextest-archive-bins.txt|scripts/update-windows-shard-weights.py|scripts/update_windows_shard_weights.py|scripts/ci-scope.sh|scripts/ci-scope-graph.py|scripts/ci_scope_graph.py|scripts/ci_scope_graph_cache.py|scripts/ci_scope_fixture_patterns.py|scripts/ci_scope_helper.py|scripts/ci_scope_automation_head.py|scripts/ci_scope_lock_diff.py|scripts/ci_scope_workflow_diff.py|scripts/ci_scope_workflow_subjob.py|scripts/sccache-probe.sh|scripts/sccache-probe.ps1|scripts/aws-lc-prefix.py|scripts/aws_lc_prefix.py|scripts/zstd-prefix.py|scripts/zstd_prefix.py|scripts/guard_git.py|scripts/privacy-guard.py|scripts/privacy_guard.py|scripts/naming-guard.py|scripts/naming_guard.py|scripts/naming-guard-baseline.json|scripts/prune-gha-target-caches.py|scripts/prune_gha_target_caches.py|scripts/prune_gha_api.py|scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/diff-pe-summary.py|scripts/diff_pe_summary.py|scripts/check-pe-imports.py|scripts/check_pe_imports.py|scripts/cargo-env.sh|scripts/cargo-tee-active-units.sh|scripts/cargo-tee-active-units.cmd|scripts/cargo_tee_active_units.py|scripts/check-action-pins.py|scripts/check_action_pins.py|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|scripts/cli_docs_parity.py|scripts/clap_manual_parser.py|scripts/cli_docs_drift.py|scripts/cli_docs_guide_checks.py|scripts/cli_docs_hosted_checks.py|scripts/check-cli-mldsa-cfg.py|scripts/check_cli_mldsa_cfg.py|scripts/check-archive-bin-allowlist.py|scripts/check_archive_bin_allowlist.py|scripts/check-test-target-hygiene.py|scripts/check_test_target_hygiene.py|scripts/partition-nextest-archive.py|scripts/partition_nextest_archive.py|scripts/partition_nextest_archive_io.py|scripts/check-file-size-ratchet.py|scripts/check_file_size_ratchet.py|scripts/file-size-ratchet-baseline.json|scripts/check-visibility-ratchet.py|scripts/check_visibility_ratchet.py|scripts/visibility-ratchet-baseline.json|scripts/check-no-path-attrs.py|scripts/check_no_path_attrs.py|scripts/check-wildcard-reexports.py|scripts/check_wildcard_reexports.py|scripts/rust_lexer.py|scripts/install-ord.sh|scripts/install-ord.ps1|scripts/fetch-release-binary.sh|scripts/repro-record.ps1|scripts/repro-record.sh|scripts/render-homebrew-formula.py|scripts/render_homebrew_formula.py|packaging/homebrew/*|scripts/generate-firewall-graph.py|scripts/generate_firewall_graph.py|scripts/stitch_loop_sync.py|.mergify.yml|.github/workflows/*|.github/npm-tools/*|.github/scip/*|.github/ISSUE_TEMPLATE.md|.github/codeql/codeql-config.yml|.github/hooks/entire.json|.agents/hooks.json|.claude/settings.json|.factory/settings.json|.cursor/hooks.json|.ignore|crates/.ignore|docs/.ignore|scripts/.ignore|.github/badges/.ignore|crates/pqvcs-kernel/vectors/.ignore|.spannercgignore|spannercg.json|.gitignore|infra/pulumi/esc/ordinality-dev.yaml|infra/pulumi/esc/ordinality-dev.example.yaml|actions/fetch-preview-binary.sh|actions/resolve-source-build-cache-keys.sh|actions/verify-common.sh|actions/push-and-attest-ghcr/action.yml|actions/sign/action.yml|actions/sign/README.md|actions/verify-proof/action.yml|actions/verify-proof/README.md|actions/verify-provenance/*|docs/onramp/README.md|examples/ci/sign-release.yml|examples/ci/verify-proofs.yml|examples/ci/verify-provenance.yml|actions/setup-rust-toolchain/action.yml|actions/setup-ci-tools/action.yml|actions/cargo-registry-cache/action.yml|actions/restore-aws-lc-prefix/action.yml|actions/restore-zstd-prefix/action.yml|actions/configure-windows-lld-link/action.yml|actions/disable-windows-defender/action.yml|actions/download-artifact-retry/action.yml|scripts/ci-gate-linux.sh|scripts/ci-gate-windows.sh|scripts/ci-gate-macos.sh|scripts/ci-gate-platform.sh|actions/batch-upload-artifacts/*|actions/export-gha-cache-env/*|.cargo/*|Cargo.toml|sidecars/ord-mcp/Cargo.toml|sidecars/ord-tui/Cargo.toml|sidecars/sentry-telemetry/Cargo.toml|book.toml|docs/SUMMARY.md|AGENTS.md|CLAUDE.md|CODE_OF_CONDUCT.md|CONTRIBUTING.md|.entire/stream-guide.md|.entire/agent-guide.md|docs/agent-context/*|crates/pqvcs-cli/src/cli.rs|crates/pqvcs-cli/src/cli/*|crates/pqvcs-cli/src/commands/*|crates/pqvcs-cli-*/src/*|sidecars/ord-tui/README.md|scripts/site_try_smoke.py|scripts/generate_try_fixtures.py|scripts/try_fixtures_workflow.py|scripts/try_companion_fixtures.py|scripts/staged_rustfmt.py|scripts/update-third-party-notice.py|scripts/update_third_party_notice.py)
                automation=true
                path_automation=true
                ;;
        esac
        case "$path" in scripts/m8_lab/*) m8_lab=true ;; esac
        case "$path" in scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/prune-gha-target-caches.py|scripts/prune_gha_target_caches.py|scripts/prune_gha_api.py|scripts/run-active-units.py) cache_pruning=true ;; esac
        case "$path" in
            scripts/check_fmt.py|scripts/test_check_fmt.py|scripts/check-feature-parity.py|scripts/check_feature_parity.py|scripts/test_check_feature_parity.py|scripts/update-third-party-notice.py|scripts/update_third_party_notice.py|scripts/naming-guard.py|scripts/naming_guard.py|scripts/naming-guard-baseline.json|scripts/check-no-path-attrs.py|scripts/check_no_path_attrs.py|scripts/check-wildcard-reexports.py|scripts/check_wildcard_reexports.py|scripts/test_check_wildcard_reexports.py|scripts/wildcard-ratchet-baseline.json|scripts/rust_lexer.py|scripts/check-python-imports.py|scripts/check_python_imports.py|scripts/test_check_python_imports.py|scripts/audit_root.py|scripts/test_audit_root_split_tree.py|scripts/check-cli-mldsa-cfg.py|scripts/check_cli_mldsa_cfg.py|scripts/check-archive-bin-allowlist.py|scripts/check_archive_bin_allowlist.py|scripts/check-test-target-hygiene.py|scripts/check_test_target_hygiene.py|scripts/test_check_test_target_hygiene.py|scripts/check-file-size-ratchet.py|scripts/check_file_size_ratchet.py|scripts/file-size-ratchet-baseline.json|scripts/check-visibility-ratchet.py|scripts/check_visibility_ratchet.py|scripts/visibility-ratchet-baseline.json|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|scripts/cli_docs_parity.py|scripts/clap_manual_parser.py|scripts/cli_docs_drift.py|scripts/cli_docs_guide_checks.py|scripts/cli_docs_hosted_checks.py|scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/artifact_schema_fixtures.py|scripts/onramp_schema_fixtures.py|scripts/test_artifact_schemas.py|scripts/test_artifact_schemas_batch.py|scripts/validate_artifact_schemas.py|scripts/test_doc_honesty.py|scripts/doc_honesty_scanner.py|scripts/doc_honesty_spec_paths.py|scripts/doc_honesty_appliance.py|scripts/doc_honesty_appliance_cli.py|scripts/doc_honesty_appliance_flags.py|scripts/doc_honesty_billing.py|scripts/doc_honesty_homebrew.py|scripts/doc_honesty_onboarding.py) static_scripts=true; path_static_script=true ;;
        esac
        case "$path" in
            docs/m8/test_qualification_cases.py|docs/m7/protected_journey_evidence.py|scripts/m8-check.py|scripts/m8_check.py|scripts/m8_replay.py) ;;
            docs/wire_cursor_common.py|docs/harness_common.py|docs/m4/*|docs/m5/*|docs/m6/*|docs/m7/*|docs/m8/*|docs/m9/*|docs/prototypes/*|scripts/m5-*|scripts/m6-*|scripts/m7-*|scripts/m7_*|scripts/m8-*|scripts/m8_*|scripts/qualify_common.py) conformance_static=true ;;
        esac
        case "$path" in
            *.md|LICENSE-COMMERCIAL|book.toml|docs/*|site/*|sidecars/*|.github/ISSUE_TEMPLATE/*|.github/workflows/release.yml|.github/workflows/preview-release.yml|packaging/homebrew/*|crates/pqvcs-cli/src/cli.rs|crates/pqvcs-cli/src/cli/help.rs|crates/pqvcs-cli/src/cli/dispatch.rs|crates/pqvcs-cli/src/commands/*|crates/pqvcs-cli-*/src/*|crates/pqvcs-sign/src/*|crates/pqvcs-sign-cli-schema/src/*|actions/*/action.yml|actions/*/action.yaml|deploy/*|infra/*|scripts/test_doc_honesty.py|scripts/doc_honesty_scanner.py|scripts/doc_honesty_spec_paths.py|scripts/doc_honesty_appliance.py|scripts/doc_honesty_appliance_cli.py|scripts/doc_honesty_appliance_flags.py|scripts/doc_honesty_billing.py|scripts/doc_honesty_homebrew.py|scripts/doc_honesty_onboarding.py|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|scripts/cli_docs_parity.py|scripts/clap_manual_parser.py|scripts/cli_docs_drift.py|scripts/cli_docs_guide_checks.py|scripts/cli_docs_hosted_checks.py|scripts/cli_contract_*.py|docs/prototypes/prototype_audit.py) docs_static=true ;;
        esac
        case "$path" in docs/prototypes/*|.github/workflows/check.yml) prototype_browser=true ;; esac
        if [[ "$mode" == "codeql" ]]; then
            case "$path" in
                .github/workflows/codeql.yml)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true; actions=true ;;
                .github/codeql/*)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                scripts/*.rs|scripts/Cargo.toml|scripts/*/Cargo.toml|scripts/Cargo.lock|scripts/*/Cargo.lock)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                .github/workflows/*|.github/actions/*|.github/ISSUE_TEMPLATE/*|.github/badges/*|.github/npm-tools/*|.github/scip/*|actions/*|book.toml|docs/*|site/*|examples/ci/*|examples/parallel-agents-demo/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|infra/pulumi/*|deploy/appliance/*|deploy/billing/*|deploy/helm/*|editors/vscode/*|editors/neovim/*|rustfmt.toml|clippy.toml|packaging/homebrew/*|pyproject.toml|Dockerfile|.dockerignore|.devcontainer/*|scripts/*|LICENSE*|NOTICE|.gitignore|.gitattributes|.ignore|.spannercgignore|spannercg.json|.mergify.yml) ;;
                crates/pqvcs-server-sim/*|crates/pqvcs-bench/*|crates/pqvcs-e5-test-adapter/*|crates/pqvcs-feature-qualification-adapter/*|crates/pqvcs-nextest-adapter-common/*|crates/pqvcs-evidence-gate-adapter/*) ;;
                *)
                    if [[ ! "$path" =~ ^crates/[^/]+/tests/ ]]; then
                        linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true
                    fi
                    ;;
            esac
        else
            case "$path" in
                artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json|artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json|artifacts/public-release-gate/public-release-packet.schema.json|artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                artifacts/*/*.schema.json)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true ;;
                docs/m8/test_qualification_cases.py|docs/m7/protected_journey_evidence.py|scripts/m8-check.py|scripts/m8_check.py|scripts/m8_replay.py|docs/m8/qualification-evidence-schema.json|docs/m8/disposable-topology-contract.md|docs/m8/qualification-case-registry.json|docs/m8/case-fragments/*.json)
                    binary_replay=true ;;
                rustfmt.toml|clippy.toml)
                    linux_rust_static=true; path_local_rust=true; rust_compile=true ;;
                NOTICE|scripts/check_fmt.py|scripts/test_check_fmt.py|scripts/check-feature-parity.py|scripts/check_feature_parity.py|scripts/test_check_feature_parity.py|scripts/update-third-party-notice.py|scripts/update_third_party_notice.py)
                    linux_rust_static=true ;;
                scripts/agent-workflows-doc-smoke.sh|scripts/tutorial-doc-smoke.sh|docs/guides/tutorial.md|examples/parallel-agents-demo/run.sh|scripts/site_try_smoke.py|scripts/generate_try_fixtures.py|scripts/try_fixtures_workflow.py|scripts/try_companion_fixtures.py|site/try.html|site/try-fixtures.generated.json|site/workflow-proof-fixtures.generated.json|site/docs.html)
                    cli_smoke=true ;;
                docs/m7/wire-vectors/README.md|docs/format-spec/README.md) ;;
                docs/m4/operations-guide.md)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                scripts/check_sh/ci_modes.sh|scripts/cargo-env.sh|scripts/cargo-tee-active-units.sh|.config/linux-shard-weights.json|scripts/prune-target-cache.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|scripts/ci-target-rebuilt.py)
                    linux_rust=true; path_rust=true; rust_compile=true ;;
                .cargo/linux-x86_64-linker.sh|scripts/check.sh|scripts/check_sh/*)
                    linux_rust=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                docs/onramp/format.md|docs/onramp/schemas/*|docs/format-spec/*|docs/m2/format.md|docs/m3/format.md|docs/m4/approved-wire-table.json|docs/m4/standalone-format/*.json|docs/m5/demo_contract.py|docs/harness_common.py|docs/m6/local_baseline.py|docs/m7/wire-tables.json|docs/m7/wire-vectors/*|docs/m7/roster-transition-vectors/*|docs/m9/schemas/*)
                    linux_rust=true; path_rust=true; path_local_rust=true ;;
                scripts/aws-lc-prefix.py|scripts/aws_lc_prefix.py|scripts/zstd-prefix.py|scripts/zstd_prefix.py|.config/nextest-archive-bins.txt)
                    linux_rust=true; windows_rust=true; macos_rust=true; macos_specific=true; path_rust=true; rust_compile=true ;;
                crates/pqvcs-build-firewall/src/regular_file.rs|crates/pqvcs-cli-agent/src/sandbox/macos.rs|crates/pqvcs-cli-agent/src/sandbox/mod.rs|crates/pqvcs-cli-git/src/hooks/exec.rs|crates/pqvcs-cli-mutate/src/commands/resolve/extract.rs|crates/pqvcs-cli-mutate/src/commands/resolve/tests/hfs_alias.rs|crates/pqvcs-cli-rehearse/src/forge/http_tls.rs|crates/pqvcs-cli-wc/src/wc/checkout.rs|crates/pqvcs-cli-wc/src/wc/checkout/path_helpers.rs|crates/pqvcs-cli-wc/src/wc/checkout/plan.rs|crates/pqvcs-cli-wc/src/wc/checkout/tests.rs|crates/pqvcs-cli-wc/src/wc/materialize.rs|crates/pqvcs-cli-wc/src/wc/materialize/tests.rs|crates/pqvcs-cli/tests/integration/cli_bisect.rs|crates/pqvcs-cli/tests/integration/cli_sparse_partial/matcher_hydration.rs|crates/pqvcs-cli/tests/integration/prop_unmaterialized.rs|crates/pqvcs-cli/tests/integration/unit_repo.rs|crates/pqvcs-keystore/src/signer.rs|crates/pqvcs-sign/src/oidc_pkce.rs)
                    linux_rust=true; windows_rust=true; macos_rust=true; macos_specific=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                scripts/check_ps1/sharding.ps1|scripts/cargo-tee-active-units.cmd|scripts/cargo_tee_active_units.py|scripts/sccache-probe.ps1|.config/windows-shard-weights.json|actions/configure-windows-lld-link/action.yml|actions/disable-windows-defender/*|.github/workflows/windows-checks.yml)
                    windows_rust=true; path_rust=true; rust_compile=true ;;
                scripts/check.ps1|scripts/check_ps1/*)
                    windows_rust=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                .config/macos-shard-weights.json|.github/workflows/macos-checks.yml)
                    macos_rust=true; macos_specific=true; path_rust=true; rust_compile=true ;;
                scripts/macos-pr-core-build.sh)
                    macos_rust=true; path_rust=true; rust_compile=true ;;
                .github/workflows/check.yml|.config/nextest.toml|scripts/generate-firewall-graph.py|scripts/generate_firewall_graph.py|scripts/partition-nextest-archive.py|scripts/partition_nextest_archive.py|scripts/partition_nextest_archive_io.py|actions/batch-upload-artifacts/*|actions/cargo-registry-cache/*|actions/download-artifact-retry/*|actions/export-gha-cache-env/*|actions/restore-aws-lc-prefix/*|actions/restore-zstd-prefix/*|actions/setup-ci-tools/*|actions/setup-rust-toolchain/*)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; rust_compile=true ;;
                sidecars/sentry-telemetry/*.md) ;;
                sidecars/sentry-telemetry/*) sentry_sidecar=true ;;
                scripts/naming-guard.py|scripts/naming_guard.py|scripts/naming-guard-baseline.json|scripts/check-no-path-attrs.py|scripts/check_no_path_attrs.py|scripts/check-wildcard-reexports.py|scripts/check_wildcard_reexports.py|scripts/test_check_wildcard_reexports.py|scripts/wildcard-ratchet-baseline.json|scripts/rust_lexer.py|scripts/check-python-imports.py|scripts/check_python_imports.py|scripts/test_check_python_imports.py|scripts/audit_root.py|scripts/test_audit_root_split_tree.py|scripts/check-cli-mldsa-cfg.py|scripts/check_cli_mldsa_cfg.py|scripts/check-archive-bin-allowlist.py|scripts/check_archive_bin_allowlist.py|scripts/check-test-target-hygiene.py|scripts/check_test_target_hygiene.py|scripts/test_check_test_target_hygiene.py|scripts/check-file-size-ratchet.py|scripts/check_file_size_ratchet.py|scripts/file-size-ratchet-baseline.json|scripts/check-visibility-ratchet.py|scripts/check_visibility_ratchet.py|scripts/visibility-ratchet-baseline.json|scripts/check-cli-docs-coverage.py|scripts/check_cli_docs_coverage.py|scripts/cli_docs_parity.py|scripts/clap_manual_parser.py|scripts/cli_docs_drift.py|scripts/cli_docs_guide_checks.py|scripts/cli_docs_hosted_checks.py|scripts/cli_contract_*.py|scripts/artifact_schema_fixtures.py|scripts/onramp_schema_fixtures.py|scripts/test_artifact_schemas.py|scripts/test_artifact_schemas_batch.py|scripts/validate_artifact_schemas.py|scripts/test_doc_honesty.py|scripts/doc_honesty_scanner.py|scripts/doc_honesty_spec_paths.py|scripts/doc_honesty_appliance.py|scripts/doc_honesty_appliance_cli.py|scripts/doc_honesty_appliance_flags.py|scripts/doc_honesty_billing.py|scripts/doc_honesty_homebrew.py|scripts/doc_honesty_onboarding.py) ;;
                .github/workflows/*|.github/dependabot.yml|.github/hooks/*|.github/codeql/*|.github/ISSUE_TEMPLATE/*|.github/badges/*|.github/npm-tools/*|.github/scip/*|.githooks/*|.gitleaks.toml|book.toml|docs/*|site/*|*.md|.kiro/*|.agents/*|.claude/*|.codex/*|.cursor/*|.factory/*|.opencode/*|.pi/*|.entire/*|infra/pulumi/*|deploy/appliance/*|deploy/billing/*|deploy/helm/*|editors/vscode/*|editors/neovim/*|sidecars/ord-mcp/*|sidecars/ord-tui/*|packaging/homebrew/*|pyproject.toml|Dockerfile|.dockerignore|.devcontainer/*|scripts/automation/*|scripts/ci-runner/*|scripts/ci_runner_staleness.py|scripts/m8_lab/*|LICENSE*|.gitignore|.gitattributes|.ignore|crates/.ignore|scripts/.ignore|.spannercgignore|spannercg.json|.mergify.yml|\
                scripts/__init__.py|scripts/build-appliance-binaries.sh|scripts/ci-appliance-builder-image.sh|scripts/ci-gate-linux.sh|scripts/ci-gate-windows.sh|scripts/ci-gate-macos.sh|scripts/ci-gate-platform.sh|scripts/ci-scope.sh|scripts/ci-scope-graph.py|scripts/ci_scope_graph.py|scripts/ci_scope_graph_cache.py|scripts/ci_scope_fixture_patterns.py|scripts/ci_scope_helper.py|scripts/ci_scope_automation_head.py|scripts/ci_scope_lock_diff.py|scripts/ci_scope_workflow_diff.py|scripts/ci_scope_workflow_subjob.py|scripts/guard_git.py|scripts/privacy-guard.py|scripts/privacy_guard.py|scripts/check-action-pins.py|scripts/check_action_pins.py|scripts/check-sidecar-deny.py|scripts/check_sidecar_deny.py|scripts/test_check_sidecar_deny.py|scripts/run-active-units.py|scripts/diff-pe-summary.py|scripts/diff_pe_summary.py|scripts/check-pe-imports.py|scripts/check_pe_imports.py|scripts/fetch-release-binary.sh|scripts/install-hooks.*|scripts/install-ord.sh|scripts/install-ord.ps1|scripts/onramp-action-test.sh|scripts/prune-gha-target-caches.py|scripts/prune_gha_target_caches.py|scripts/prune_gha_api.py|scripts/render-homebrew-formula.py|scripts/render_homebrew_formula.py|scripts/sccache-probe.sh|scripts/staged_rustfmt.py|scripts/stitch_loop_sync.py|scripts/update-windows-shard-weights.py|scripts/update_windows_shard_weights.py|\
                scripts/m5-*|scripts/m6-*|scripts/m7-*|scripts/m7_*|scripts/m8-*|scripts/m8_*|scripts/qualify_common.py|\
                scripts/experiment-2*|scripts/evidence-gate.*|scripts/final-unresolved-items-register.*|scripts/independent-acceptance.*|scripts/public-release-gate.*|scripts/repro-record.ps1|scripts/repro-record.sh|scripts/verifier-admission-checkpoint.*|\
                examples/ci/*|examples/parallel-agents-demo/*|actions/compare-repro-records/*|actions/fetch-preview-binary.sh|actions/resolve-source-build-cache-keys.sh|actions/verify-common.sh|actions/push-and-attest-ghcr/*|actions/sign/*|actions/verify-proof/*|actions/verify-provenance/*|deny.toml|supply-chain/*) ;;
                crates/*|Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/*|.github/actions/*|actions/*/action.yml|actions/*/action.yaml)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true ;;
                *)
                    linux_rust=true; windows_rust=true; macos_rust=true; path_rust=true; path_local_rust=true; rust_compile=true; automation=true; path_automation=true; path_wildcard=true ;;
            esac
        fi
        [[ "$linux_rust" != true && "$linux_rust_static" != true && "$static_scripts" != true && "$automation" != true ]] && case "$path" in sidecars/ord-*.rs|scripts/experiment-2/*|scripts/agent-workflows-doc-smoke.sh|scripts/tutorial-doc-smoke.sh) automation=true ;; sidecars/sentry-telemetry/*.rs) static_scripts=true ;; docs/prototypes/*|.opencode/*|editors/*|infra/*|actions/*|site/*) case "$path" in *.py|*.sh|*.ps1|*.js|*.mjs|*.cjs|*.jsx|*.ts|*.tsx|*.css|*.html) automation=true ;; esac ;; scripts/*|docs/*) case "$path" in *.py|*.sh|*.ps1|*.js|*.mjs|*.cjs|*.jsx|*.ts|*.tsx|*.css|*.html) static_scripts=true ;; esac ;; esac
        case "$path" in
            .cargo/linux-x86_64-linker.sh|sidecars/sentry-telemetry/Cargo.toml|sidecars/sentry-telemetry/Cargo.lock|sidecars/ord-tui/Cargo.toml|sidecars/ord-tui/Cargo.lock|sidecars/ord-mcp/Cargo.toml|sidecars/ord-mcp/Cargo.lock) ;;
            Cargo.toml|*/Cargo.toml|Cargo.lock|*/Cargo.lock|deny.toml|supply-chain/*|crates/pqvcs-build-firewall/*|rust-toolchain.toml|.cargo/*|.github/workflows/check.yml)
                deps=true; path_deps=true ;;
        esac
        case "$path" in actions/sign/*.md) ;; actions/sign/*|actions/fetch-preview-binary.sh|actions/resolve-source-build-cache-keys.sh|scripts/fetch-release-binary.sh|scripts/onramp-action-test.sh|crates/pqvcs-sign/*|crates/pqvcs-sign-cli-schema/*|Cargo.toml|Cargo.lock|rust-toolchain.toml|actions/setup-rust-toolchain/*|.github/workflows/linux-action-tests.yml) sign_action=true ;; esac
        case "$path" in actions/verify-proof/*.md|crates/pqvcs-cli-test-support/*) ;; actions/verify-proof/*|actions/fetch-preview-binary.sh|actions/resolve-source-build-cache-keys.sh|actions/verify-common.sh|scripts/fetch-release-binary.sh|Cargo.toml|Cargo.lock|rust-toolchain.toml|actions/setup-rust-toolchain/*|.github/workflows/linux-action-tests.yml) verify_proof_action=true ;; crates/pqvcs-cli/*|crates/pqvcs-cli-*/*) [[ ! "$path" =~ ^crates/pqvcs-cli(-[^/]+)?/(tests|benches|examples)/ ]] && verify_proof_action=true ;; esac
        case "$path" in actions/verify-provenance/*.md|crates/pqvcs-cli-test-support/*) ;; actions/verify-provenance/*|actions/fetch-preview-binary.sh|actions/resolve-source-build-cache-keys.sh|actions/verify-common.sh|scripts/fetch-release-binary.sh|Cargo.toml|Cargo.lock|rust-toolchain.toml|actions/setup-rust-toolchain/*|.github/workflows/linux-action-tests.yml) verify_provenance_action=true ;; crates/pqvcs-cli/*|crates/pqvcs-cli-*/*) [[ ! "$path" =~ ^crates/pqvcs-cli(-[^/]+)?/(tests|benches|examples)/ ]] && verify_provenance_action=true ;; esac
        case "$path" in actions/sign/*.md|actions/verify-proof/*.md|actions/verify-provenance/*.md) ;; actions/sign/*|actions/verify-proof/*|actions/verify-provenance/*|actions/fetch-preview-binary.sh|actions/resolve-source-build-cache-keys.sh|actions/verify-common.sh|scripts/fetch-release-binary.sh|Cargo.toml|Cargo.lock|rust-toolchain.toml|.cargo/*|.github/workflows/check.yml|.github/workflows/linux-action-tests.yml) action_cold=true ;; esac
        case "$path" in sidecars/sentry-telemetry/*.md) ;; sidecars/sentry-telemetry/*|deny.toml|scripts/check-sidecar-deny.py|scripts/check_sidecar_deny.py|scripts/run-active-units.py|rust-toolchain.toml|.github/workflows/check.yml|.github/workflows/linux-satellites.yml|.github/workflows/windows-checks.yml) sentry_sidecar=true ;; esac
        case "$path" in
            crates/pqvcs-cli-test-support/*|sidecars/ord-tui/*.md|sidecars/ord-mcp/*.md|editors/vscode/*.md|editors/neovim/*.md) ;;
            sidecars/ord-tui/*) ord_tui=true ;; sidecars/ord-mcp/*) ord_mcp=true ;;
            deny.toml|scripts/check-sidecar-deny.py|scripts/check_sidecar_deny.py|scripts/run-active-units.py) ord_tui=true; ord_mcp=true ;;
            editors/vscode/*) vscode_extension=true ;; editors/neovim/*|.github/workflows/linux-neovim-plugin.yml) neovim_plugin=true ;;
            .github/workflows/linux-satellites.yml) ord_tui=true; ord_mcp=true; vscode_extension=true ;; .github/workflows/windows-checks.yml|.github/workflows/macos-checks.yml) ord_tui=true; vscode_extension=true ;;
            Cargo.toml|Cargo.lock|rust-toolchain.toml|.github/workflows/check.yml) ord_tui=true; ord_mcp=true; vscode_extension=true; neovim_plugin=true ;;
            crates/pqvcs-cli/*|crates/pqvcs-cli-*/*) if [[ ! "$path" =~ ^crates/pqvcs-cli(-[^/]+)?/(tests|benches|examples)/ ]]; then ord_tui=true; ord_mcp=true; vscode_extension=true; neovim_plugin=true; fi ;;
        esac
        case "$path" in infra/pulumi/*.md) ;; infra/pulumi/*|.github/workflows/check.yml) pulumi=true ;; esac
        case "$path" in site/*|docs/prototypes/tokens.css|README.md|docs/format-spec/README.md|docs/index.md|docs/SUMMARY.md|docs/prototypes/prototype_audit.py|docs/prototypes/test_prototype_site_audit.py|scripts/cli_contract_*.py|.github/workflows/check.yml|crates/pqvcs-cli-runtime/src/json.rs|crates/pqvcs-cli/src/cli/metadata.rs|crates/pqvcs-cli-proof/src/commands/proof_create.rs|crates/pqvcs-cli-proof/src/commands/proof_protect.rs|crates/pqvcs-cli-mutate/src/commands/restore.rs|crates/pqvcs-cli-inspect/src/commands/config.rs|crates/pqvcs-cli-inspect/src/commands/config/*|crates/pqvcs-cli-inspect/src/commands/version.rs|crates/pqvcs-kernel/src/git.rs|crates/pqvcs-cli-git/src/git/drift.rs) site=true ;; esac
        case "$path" in deploy/appliance/*.md|deploy/helm/*.md) ;; deploy/appliance/*|deploy/helm/*|.dockerignore|rust-toolchain.toml|Cargo.toml|Cargo.lock|.cargo/*|.github/workflows/check.yml|.github/workflows/linux-satellites.yml|scripts/build-appliance-binaries.sh|scripts/ci-appliance-builder-image.sh|scripts/ci-target-rebuilt.py|scripts/prune_target_cache.py|scripts/prune_target_cache_units.py|crates/pqvcs-m8-production-service/*|crates/pqvcs-hosted-service/*) appliance_container=true ;; esac

        local crate_names="" _crate
        if [[ "$path" =~ ^crates/([^/]+)/ ]]; then
            crate_names="${BASH_REMATCH[1]}"
        else
            case "$path" in
                docs/onramp/format.md|docs/onramp/schemas/*) crate_names="pqvcs-sign" ;;
                artifacts/*/*.schema.json) crate_names="pqvcs-evidence-gate-adapter" ;;
                docs/format-spec/*|docs/m3/format.md) crate_names="pqvcs-kernel" ;;
                docs/m4/approved-wire-table.json|docs/m4/standalone-format/*.json|docs/m5/demo_contract.py|docs/harness_common.py|docs/m6/local_baseline.py) crate_names="pqvcs-server-sim" ;;
                docs/m4/operations-guide.md) crate_names="pqvcs-server-hosted-lifecycle" ;;
                docs/m7/wire-tables.json) crate_names="pqvcs-server-proofs" ;;
                docs/m7/wire-vectors/README.md|docs/format-spec/README.md) ;;
                docs/m7/wire-vectors/*) crate_names="pqvcs-wire-proofs pqvcs-server-proofs-witness" ;;
                docs/m7/roster-transition-vectors/*) crate_names="pqvcs-wire pqvcs-server-proofs-witness pqvcs-hosted-service" ;;
                docs/m9/schemas/*) crate_names="pqvcs-cli" ;;
            esac
        fi
        case "$path" in crates/pqvcs-kernel/vectors/pack/*.txt|crates/pqvcs-kernel/vectors/objects/loose-framing.txt|docs/m2/format.md) crate_names="pqvcs-kernel pqvcs-kernel-store" ;; esac
        [[ "$path_local_rust" == true ]] && local_rust=true
        if [[ -n "$crate_names" ]]; then
            for _crate in $crate_names; do
                if [[ -z "$first_crate" ]]; then
                    first_crate="$_crate"
                elif [[ "$_crate" != "$first_crate" ]]; then
                    multi_crates=true
                fi
                crates_arr+=("$_crate")
            done
        else
            if [[ "$path_rust" == true ]]; then
                rust_workspace=true
            fi
            if [[ "$path_local_rust" == true ]]; then
                local_rust_workspace=true
            fi
        fi

        if [[ "$path_deps" == true || "$path_wildcard" == true ]]; then
            promote_tier "high-risk-core"
        elif [[ "$path" =~ ^crates/[^/]+/(tests|benches|examples)/ ]]; then
            promote_tier "tests-only"
        elif [[ "$path" =~ ^crates/(pqvcs-crypto|pqvcs-kernel|pqvcs-keystore|pqvcs-wire|pqvcs-wire-proofs|pqvcs-server-(admission|concealment|core|foundation|governance|hosted(-[^/]+)?|identity|ops(-[^/]+)?|proofs(-[^/]+)?)|pqvcs-sync)/ ]]; then
            promote_tier "high-risk-core"
        elif [[ "$path" =~ ^crates/[^/]+/ ]]; then
            promote_tier "crate-local"
        elif [[ "$path" == scripts/m[4-8]* || "$path" == scripts/qualify_common.py || "$path" == docs/wire_cursor_common.py || "$path" == docs/harness_common.py || ( "$path" == docs/m[4-9]/* && "$path" == *.py ) || "$path" == docs/prototypes/* ]]; then
            promote_tier "milestone-python"
        elif [[ "$path_automation" == true || "$path_static_script" == true ]]; then
            promote_tier "automation"
        elif [[ "$path_rust" == true ]]; then
            promote_tier "high-risk-core"
        else
            promote_tier "docs"
        fi
    done <<< "$changed"

    if [[ "$linux_rust" == true || "$windows_rust" == true || "$macos_rust" == true ]]; then
        rust=true
    fi

    if [[ -n "$first_crate" ]]; then
        if [[ "$multi_crates" == true ]]; then
            join_sorted_unique_crates "${crates_arr[@]}"
        else
            affected_crates="$first_crate"
        fi
    fi

    if [[ "$saw_path" != true ]]; then
        set_fail_closed_scope_defaults
    fi
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
    return 0
fi

mode="${SCOPE_MODE:-check}"
classify_stdin=false; classify_stdin_batch=false
stdin_staged=false; stdin_base_sha=""; stdin_head_sha=""; stdin_diff_mode=""

usage() {
    printf 'Usage: %s [--mode check|codeql] [--classify-stdin [--staged | --base-sha <sha> --head-sha <sha> --diff-mode <two-dot|three-dot>] | --classify-stdin-batch]\n' "$0" >&2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --classify-stdin) classify_stdin=true; shift ;;
        --classify-stdin-batch) classify_stdin=true; classify_stdin_batch=true; shift ;;
        --staged) stdin_staged=true; shift ;;
        --mode) [[ $# -ge 2 ]] || { usage; exit 2; }; mode="$2"; shift 2 ;;
        --mode=*) mode="${1#--mode=}"; shift ;;
        --base-sha) [[ $# -ge 2 ]] || { usage; exit 2; }; stdin_base_sha="$2"; shift 2 ;;
        --base-sha=*) stdin_base_sha="${1#--base-sha=}"; shift ;;
        --head-sha) [[ $# -ge 2 ]] || { usage; exit 2; }; stdin_head_sha="$2"; shift 2 ;;
        --head-sha=*) stdin_head_sha="${1#--head-sha=}"; shift ;;
        --diff-mode) [[ $# -ge 2 ]] || { usage; exit 2; }; stdin_diff_mode="$2"; shift 2 ;;
        --diff-mode=*) stdin_diff_mode="${1#--diff-mode=}"; shift ;;
        *) usage; exit 2 ;;
    esac
done

case "$mode" in check|codeql) ;; *) usage; exit 2 ;; esac
if [[ "$stdin_staged" == true || -n "$stdin_base_sha" || -n "$stdin_head_sha" || -n "$stdin_diff_mode" ]]; then
    [[ "$classify_stdin" == true && "$classify_stdin_batch" == false ]] || { usage; exit 2; }
    if [[ "$stdin_staged" == true ]]; then
        [[ -z "$stdin_base_sha" && -z "$stdin_head_sha" && -z "$stdin_diff_mode" ]] || { usage; exit 2; }
    else
        [[ -n "$stdin_base_sha" && -n "$stdin_head_sha" ]] || { usage; exit 2; }
        stdin_diff_mode="${stdin_diff_mode:-two-dot}"
        case "$stdin_diff_mode" in two-dot|three-dot) ;; *) usage; exit 2 ;; esac
    fi
fi

_resolve_py_bin() {
    if [[ -n "${CI_SCOPE_PYTHON:-}" && -f "${CI_SCOPE_PYTHON}" && -x "${CI_SCOPE_PYTHON}" ]]; then printf '%s\n' "$CI_SCOPE_PYTHON"
    else command -v python3 2>/dev/null || command -v python 2>/dev/null || true; fi
}
_resolve_script_dir() { local _s="${BASH_SOURCE[0]}" _d="."; case "$_s" in */*) _d="${_s%/*}"; _d="${_d:-/}" ;; esac; (cd -- "$_d" && pwd); }
_drop_exact_line() { local _o="" _l; while IFS= read -r _l || [[ -n "$_l" ]]; do _l="${_l%$'\r'}"; [[ "$_l" == "$2" ]] || _o+="${_l}"$'\n'; done <<< "$1"; printf '%s' "${_o%$'\n'}"; }
_helper_state=0; _helper_pid=""; _helper_dir=""; _helper_in_fd=7; _helper_out_fd=8
_json_esc() {
    _esc_out="${1//\\/\\\\}"; _esc_out="${_esc_out//\"/\\\"}"
    _esc_out="${_esc_out//$'\r'/}"; _esc_out="${_esc_out//$'\t'/\\t}"; _esc_out="${_esc_out//$'\n'/\\n}"
}
_helper_close() {
    [[ "$_helper_state" == "1" ]] || return 0
    exec 7>&- 2>/dev/null || true
    [[ "$_helper_out_fd" == "8" ]] && exec 8<&- 2>/dev/null || true
    [[ -n "$_helper_pid" ]] && { wait "$_helper_pid" 2>/dev/null || true; _helper_pid=""; }
    [[ -n "$_helper_dir" ]] && { rm -rf "$_helper_dir" 2>/dev/null || true; _helper_dir=""; }
    _helper_state=0
}
_helper_start() {
    [[ "$_helper_state" == "1" ]] && return 0; [[ "$_helper_state" == "2" ]] && return 1
    if [[ -n "${CI_SCOPE_HELPER_ADDR:-}" ]]; then
        local _h_host="${CI_SCOPE_HELPER_ADDR%:*}" _h_port="${CI_SCOPE_HELPER_ADDR##*:}"
        if [[ -n "$_h_host" && "$_h_port" =~ ^[0-9]+$ ]] && { exec 7<>"/dev/tcp/${_h_host}/${_h_port}"; } 2>/dev/null; then
            _helper_in_fd=7; _helper_out_fd=7; _helper_state=1; trap _helper_close EXIT; return 0
        fi
        _helper_state=2; return 1
    fi
    local _h_script="${script_dir}/ci-scope-graph.py"
    [[ -n "$py_bin" && -f "$_h_script" ]] || { _helper_state=2; return 1; }
    _helper_dir="$(mktemp -d 2>/dev/null || true)"
    if [[ -z "$_helper_dir" ]] || ! mkfifo "$_helper_dir/in" "$_helper_dir/out" 2>/dev/null; then
        [[ -n "$_helper_dir" ]] && rm -rf "$_helper_dir" 2>/dev/null || true
        _helper_dir=""; _helper_state=2; return 1
    fi
    "$py_bin" "$_h_script" --serve-json <"$_helper_dir/in" >"$_helper_dir/out" 2>/dev/null &
    _helper_pid=$!
    if { exec 7>"$_helper_dir/in" 8<"$_helper_dir/out"; } 2>/dev/null; then
        _helper_in_fd=7; _helper_out_fd=8; _helper_state=1; trap _helper_close EXIT; return 0
    fi
    _helper_close; _helper_state=2; return 1
}
_parse_helper_json() {
    local raw="${1%$'\r'}" body key val rest ok_val=""; _helper_kv=""
    [[ "$raw" == "{"*"}" ]] || return 1; body="${raw:1:${#raw}-2}"
    while [[ -n "$body" ]]; do
        if [[ "$body" =~ ^\"([a-z0-9_]+)\":\"([]A-Za-z0-9_,[-]*)\"(,(.*))?$ ]] || [[ "$body" =~ ^\"([a-z0-9_]+)\":(true|false)(,(.*))?$ ]]; then
            key="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"; rest="${BASH_REMATCH[4]}"
            [[ -n "${BASH_REMATCH[3]}" && -z "$rest" ]] && return 1
            if [[ "$key" == "ok" ]]; then ok_val="$val"; else _helper_kv+="${key}=${val}"$'\n'; fi
            body="$rest"
        else return 1; fi
    done
    [[ "$ok_val" == "true" ]]
}
_helper_call() {
    local req="$1" resp=""; _helper_start || return 1
    if [[ -n "${CI_SCOPE_HELPER_TOKEN:-}" ]]; then _json_esc "$CI_SCOPE_HELPER_TOKEN"; req="${req%\}},\"token\":\"${_esc_out}\"}"; fi
    if ! printf '%s\n' "$req" >&"$_helper_in_fd" 2>/dev/null || ! IFS= read -r resp <&"$_helper_out_fd"; then _helper_close; _helper_state=2; return 1; fi
    _parse_helper_json "$resp"
}

_merge_lock_crates() {
    local -a _mc=() _lc=()
    local _old_ifs="$IFS"; IFS=,
    [[ -n "$affected_crates" ]] && read -r -a _mc <<< "$affected_crates"
    read -r -a _lc <<< "$1"; IFS="$_old_ifs"
    join_sorted_unique_crates "${_mc[@]}" "${_lc[@]}"
}
_apply_lock_diff_out() {
    local _fc=true _tc="" _k _v
    while IFS='=' read -r _k _v; do
        _v="${_v%$'\r'}"; [[ "$_k" == "fail_closed" ]] && _fc="$_v"; [[ "$_k" == "touched_crates" ]] && _tc="$_v"
    done <<< "$1"
    if [[ "$_fc" == "false" && "$_tc" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ ]]; then
        cargo_lock_internal_only=true; cargo_lock_crates="$_tc"
        classify_input="$(_drop_exact_line "$classify_input" "Cargo.lock")"
    fi
}
_stdin_diff_call() {
    local _op="$1" _py_file="$2" _req=""; _stdin_diff_out=""
    if [[ -n "${CI_SCOPE_HELPER_ADDR:-}" ]]; then
        _json_esc "$PWD"; local _jr="$_esc_out"
        if [[ "$stdin_staged" == true ]]; then _json_esc "${GIT_INDEX_FILE:-}"; _req="{\"op\":\"${_op}\",\"repo_root\":\"${_jr}\",\"staged\":true,\"git_index_file\":\"${_esc_out}\"}"
        else _json_esc "$stdin_base_sha"; local _jb="$_esc_out"; _json_esc "$stdin_head_sha"; local _jh="$_esc_out"; _json_esc "$stdin_diff_mode"; _req="{\"op\":\"${_op}\",\"repo_root\":\"${_jr}\",\"base_sha\":\"${_jb}\",\"head_sha\":\"${_jh}\",\"diff_mode\":\"${_esc_out}\"}"; fi
        _helper_call "$_req" && _stdin_diff_out="$_helper_kv"
    else
        script_dir="${script_dir:-$(_resolve_script_dir)}"; py_bin="${py_bin:-$(_resolve_py_bin)}"
        if [[ -n "$py_bin" && -f "${script_dir}/${_py_file}" ]]; then
            local -a _args=(--repo-root "$PWD")
            if [[ "$stdin_staged" == true ]]; then _args+=(--staged); else _args+=(--base-sha "$stdin_base_sha" --head-sha "$stdin_head_sha" --diff-mode "$stdin_diff_mode"); fi
            _stdin_diff_out="$("$py_bin" "${script_dir}/${_py_file}" "${_args[@]}" 2>/dev/null || true)"
        fi
    fi
}
_classify_stdin_block() {
    local input="$1" _norm_input has_check_wf=false has_cargo_lock=false
    stdin_base_sha="${2:-}"; stdin_head_sha="${3:-}"; stdin_diff_mode="${4:-}"
    check_workflow_scoped=false; cargo_lock_internal_only=false; cargo_lock_crates=""
    classify_input="$input"; _norm_input="${input//$'\r'/}"; wf_linux_rust=false; wf_windows_rust=false; wf_macos_rust=false; wf_flags=()
    [[ $'\n'"${_norm_input}"$'\n' == *$'\n'".github/workflows/check.yml"$'\n'* ]] && has_check_wf=true
    [[ $'\n'"${_norm_input}"$'\n' == *$'\n'"Cargo.lock"$'\n'* ]] && has_cargo_lock=true
    if [[ "$mode" == "check" && ( "$stdin_staged" == true || ( -n "$stdin_base_sha" && -n "$stdin_head_sha" ) ) ]]; then
        if [[ "$has_check_wf" == true ]]; then
            _stdin_diff_call "workflow_diff" "ci_scope_workflow_diff.py"
            if [[ -n "$_stdin_diff_out" ]]; then
                wf_fail_closed=true
                while IFS='=' read -r k v; do
                    v="${v%$'\r'}"; if [[ "$k" == "fail_closed" ]]; then wf_fail_closed="$v"; elif [[ "$v" == "true" && "$k" =~ ^[a-z0-9_]+$ ]]; then wf_flags+=("$k"); fi
                done <<< "$_stdin_diff_out"
                if [[ "$wf_fail_closed" == "false" ]]; then check_workflow_scoped=true; classify_input="$(_drop_exact_line "$classify_input" ".github/workflows/check.yml")"; fi
            fi
        fi
        if [[ "$has_cargo_lock" == true ]]; then
            _stdin_diff_call "lock_diff" "ci_scope_lock_diff.py"
            [[ -n "$_stdin_diff_out" ]] && _apply_lock_diff_out "$_stdin_diff_out"
        fi
    fi
    if [[ ( "$check_workflow_scoped" == true || "$cargo_lock_internal_only" == true ) && -z "${classify_input//[[:space:]]/}" ]]; then
        reset_scope_flags; [[ "$check_workflow_scoped" == true ]] && promote_tier "automation"
    else
        classify_paths "$classify_input"; [[ "$check_workflow_scoped" == true ]] && promote_tier "automation"
    fi
    if [[ "$cargo_lock_internal_only" == true ]]; then
        rust=true; rust_compile=true; linux_rust=true; windows_rust=true; macos_rust=true; local_rust=true
        _merge_lock_crates "$cargo_lock_crates"; promote_tier "crate-local"
    fi
    if [[ "$check_workflow_scoped" == true ]]; then
        for _flag in ${wf_flags[@]+"${wf_flags[@]}"}; do
            case "$_flag" in
                rust|linux_rust|linux_rust_static|cli_smoke|windows_rust|macos_rust|macos_specific|deps|static_scripts|conformance_static|docs_static|prototype_browser|actions|action_pins|automation|m8_lab|cache_pruning|sign_action|verify_proof_action|verify_provenance_action|action_cold|sentry_sidecar|ord_tui|ord_mcp|vscode_extension|neovim_plugin|pulumi|site|appliance_container)
                    printf -v "$_flag" '%s' true
                    case "$_flag" in linux_rust) wf_linux_rust=true ;; windows_rust) wf_windows_rust=true ;; macos_rust) wf_macos_rust=true ;; esac ;;
            esac
        done
        [[ "$wf_linux_rust" == true || "$wf_windows_rust" == true || "$wf_macos_rust" == true ]] && { rust=true; rust_compile=true; rust_workspace=true; }
    fi
    printf 'rust=%s\nrust_compile=%s\nlinux_rust=%s\nlinux_rust_static=%s\ncli_smoke=%s\nwindows_rust=%s\nmacos_rust=%s\nmacos_specific=%s\nrust_workspace=%s\nlocal_rust=%s\nlocal_rust_workspace=%s\nstatic_scripts=%s\nconformance_static=%s\ndocs_static=%s\nprototype_browser=%s\nbinary_replay=%s\ndeps=%s\nactions=%s\naction_pins=%s\nautomation=%s\nm8_lab=%s\ncache_pruning=%s\nsign_action=%s\nverify_proof_action=%s\nverify_provenance_action=%s\naction_cold=%s\nsentry_sidecar=%s\nord_tui=%s\nord_mcp=%s\nvscode_extension=%s\nneovim_plugin=%s\npulumi=%s\nsite=%s\nappliance_container=%s\ntier=%s\naffected_crates=%s\ncheck_workflow_scoped=%s\ncargo_lock_internal_only=%s\ncargo_lock_crates=%s\n' \
        "$rust" "$rust_compile" "$linux_rust" "$linux_rust_static" "$cli_smoke" "$windows_rust" "$macos_rust" "$macos_specific" "$rust_workspace" "$local_rust" "$local_rust_workspace" "$static_scripts" "$conformance_static" "$docs_static" "$prototype_browser" "$binary_replay" "$deps" "$actions" "$action_pins" "$automation" "$m8_lab" "$cache_pruning" "$sign_action" "$verify_proof_action" "$verify_provenance_action" "$action_cold" "$sentry_sidecar" "$ord_tui" "$ord_mcp" "$vscode_extension" "$neovim_plugin" "$pulumi" "$site" "$appliance_container" "$tier" "$affected_crates" "$check_workflow_scoped" "$cargo_lock_internal_only" "$cargo_lock_crates"
    if [[ "$classify_stdin_batch" == true ]]; then printf 'has_check_workflow=%s\nhas_cargo_lock=%s\n:::ORD_REF_END:::\n' "$has_check_wf" "$has_cargo_lock"; fi
}
if [[ "$classify_stdin" == true ]]; then
    if [[ "$classify_stdin_batch" == true ]]; then
        _in_blk=false; _blk_cnt=0; _blk_in=""; _blk_b=""; _blk_h=""; _blk_m=""
        while IFS= read -r _bl || [[ -n "$_bl" ]]; do
            _bl="${_bl%$'\r'}"
            if [[ "$_bl" == ":::ORD_REF:::"$'\t'* ]]; then
                [[ "$_in_blk" == true ]] && _classify_stdin_block "$_blk_in" "$_blk_b" "$_blk_h" "$_blk_m"
                IFS=$'\t' read -r _ _blk_b _blk_h _blk_m <<< "$_bl"
                _blk_in=""; _in_blk=true; _blk_cnt=$(( _blk_cnt + 1 ))
            elif [[ "$_in_blk" == true ]]; then _blk_in+="${_bl}"$'\n'; fi
        done
        [[ "$_in_blk" == true ]] && _classify_stdin_block "$_blk_in" "$_blk_b" "$_blk_h" "$_blk_m"
        (( _blk_cnt > 0 )) || exit 1
    else
        input=""; IFS= read -r -d '' input || true
        _classify_stdin_block "$input" "$stdin_base_sha" "$stdin_head_sha" "$stdin_diff_mode"
    fi
    exit 0
fi

is_valid_oid() { case "${1:-}" in ""|*[!0-9a-fA-F]*) return 1 ;; esac; [[ ${#1} -eq 40 || ${#1} -eq 64 ]]; }

reset_forced_scope_flags() {
    force_rust=false; force_linux_rust=false; force_linux_rust_static=false; force_cli_smoke=false; force_windows_rust=false; force_macos_rust=false; force_macos_specific=false
    force_static_scripts=false; force_conformance_static=false; force_docs_static=false; force_deps=false; force_prototype_browser=false; force_actions=false; force_action_pins=false; force_automation=false; force_m8_lab=false
    force_cache_pruning=false; force_sign_action=false; force_verify_proof_action=false; force_verify_provenance_action=false; force_action_cold=false; force_sentry_sidecar=false; force_ord_tui=false; force_ord_mcp=false; force_vscode_extension=false; force_neovim_plugin=false; force_pulumi=false; force_site=false; force_appliance_container=false
    force_linux_fault=false; force_linux_no_default=false; force_windows_fault=false; force_windows_no_default=false; force_windows_pr_core=false; force_windows_static=false; force_macos_fault=false; force_macos_no_default=false; force_macos_pr_core=false; force_macos_clippy=false; force_e5=false; force_doctest=false
    saw_linux_leaf_failure=false; saw_linux_gate_failure=false; saw_windows_leaf_failure=false; saw_windows_gate_failure=false; saw_macos_leaf_failure=false; saw_macos_gate_failure=false; saw_codeql_leaf_failure=false; saw_codeql_gate_failure=false; saw_mapped_leaf_failure=false
}

map_failed_job_to_flags() {
    local job_name="${1##* / }"
    if [[ "$mode" == "codeql" ]]; then
        case "$job_name" in
            "CodeQL (actions)"|analyze_actions) force_actions=true; saw_codeql_leaf_failure=true; saw_mapped_leaf_failure=true; return 0 ;;
            "CodeQL (rust)"|analyze_rust) force_rust=true; force_linux_rust=true; force_windows_rust=true; force_macos_rust=true; saw_codeql_leaf_failure=true; saw_mapped_leaf_failure=true; return 0 ;;
            "CodeQL"|codeql) saw_codeql_gate_failure=true; return 0 ;;
            "prune caches"|prune_caches) force_cache_pruning=true; saw_mapped_leaf_failure=true; return 0 ;;
            *) return 1 ;;
        esac
    fi

    case "$job_name" in
        "check (linux automation)"|linux_automation) force_automation=true; force_m8_lab=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux conformance static)"|linux_conformance_static) force_conformance_static=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux prototype browser)"|linux_prototype_browser) force_prototype_browser=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux docs static)"|linux_docs_static) force_docs_static=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux pulumi)"|linux_pulumi) force_pulumi=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux site)"|linux_site) force_site=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux appliance container)"|linux_appliance_container) force_appliance_container=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux static)"|linux_static) force_rust=true; force_linux_rust=true; force_linux_rust_static=true; force_static_scripts=true; force_doctest=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux FaultInjection)") force_linux_fault=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux NoDefaultBackend)") force_linux_no_default=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux E5)"|linux_e5) force_rust=true; force_linux_rust=true; force_e5=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux build)"|linux_build|"check (linux refusals)"|linux_refusals|"check (linux shard "*|linux_shard) force_rust=true; force_linux_rust=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux cli smoke)"|linux_cli_smoke) force_cli_smoke=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux sign action)"|linux_sign_action) force_sign_action=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux sign action cold runner)"|linux_sign_action_cold) force_sign_action=true; force_action_cold=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux verify-proof action)"|linux_verify_proof_action) force_verify_proof_action=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux verify-proof action cold runner)"|linux_verify_proof_action_cold) force_verify_proof_action=true; force_action_cold=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux verify-provenance action)"|linux_verify_provenance_action) force_verify_provenance_action=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux verify-provenance action cold runner)"|linux_verify_provenance_action_cold) force_verify_provenance_action=true; force_action_cold=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux sentry sidecar)"|linux_sentry_sidecar) force_sentry_sidecar=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux ord-tui)"|linux_ord_tui) force_ord_tui=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux ord-mcp)"|linux_ord_mcp) force_ord_mcp=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux vscode extension)"|linux_vscode_extension) force_vscode_extension=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;; "check (linux neovim plugin)"|linux_neovim_plugin) force_neovim_plugin=true; saw_linux_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (linux)"|linux|"check (linux action tests)"|linux_action_tests|"check (linux satellites)"|linux_satellites|"Cancel failed merge-queue batch"|cancel_failed_mq_batch) saw_linux_gate_failure=true ;;
        "check (windows static)"|windows_static) force_rust=true; force_windows_rust=true; force_windows_static=true; force_doctest=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows E5)"|windows_e5) force_rust=true; force_windows_rust=true; force_e5=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows FaultTests build)"|windows_secondary_fault_build|"check (windows FaultTests shard "*|windows_secondary_fault_shard) force_windows_fault=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows NoDefaultTests)"|windows_secondary_no_default|"check (windows NoDefaultTests build)"|windows_secondary_no_default_build|"check (windows NoDefaultTests shard "*|windows_secondary_no_default_shard) force_windows_no_default=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows build)"|windows_build|"check (windows shard "*|windows_shard) force_rust=true; force_windows_rust=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows pr core build)"|windows_pr_core_build|"check (windows pr core shard "*|windows_pr_core_shard|windows_pr_core) force_rust=true; force_windows_rust=true; force_windows_pr_core=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows sentry sidecar)"|windows_sentry_sidecar) force_sentry_sidecar=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows ord-tui)"|windows_ord_tui) force_ord_tui=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows vscode extension)"|windows_vscode_extension) force_vscode_extension=true; saw_windows_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (windows)"|windows|"check (windows checks)"|windows_checks|"check (windows verify)"|windows_verify) saw_windows_gate_failure=true ;;
        "check (macos FaultInjection)") force_macos_fault=true; saw_macos_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (macos NoDefaultBackend)") force_macos_no_default=true; saw_macos_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (macos clippy)"|macos_clippy) force_rust=true; force_macos_rust=true; force_macos_clippy=true; saw_macos_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (macos pr core build)"|macos_pr_core_build|"check (macos pr core shard "*|macos_pr_core_shard) force_rust=true; force_macos_rust=true; force_macos_pr_core=true; saw_macos_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (macos build)"|macos_build|"check (macos shard "*|macos_shard|"check (macos extra checks)"|macos_extra_checks) force_rust=true; force_macos_rust=true; saw_macos_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (macos ord-tui)"|macos_ord_tui) force_ord_tui=true; saw_macos_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (macos vscode extension)"|macos_vscode_extension) force_vscode_extension=true; saw_macos_leaf_failure=true; saw_mapped_leaf_failure=true ;;
        "check (macos apple silicon)"|macos|"check (macos checks)"|macos_checks|"check (macos verify)"|macos_verify) saw_macos_gate_failure=true ;;
        "prune target caches"|prune_target_caches|"prune target caches (dry-run)"|prune_target_caches_dry_run) force_cache_pruning=true; saw_mapped_leaf_failure=true ;;
        *) return 1 ;;
    esac
    return 0
}

inspect_failed_run_jobs() {
    local repo="$1" failed_run_id="$2"
    local jobs_jq='"__META__|\((.jobs // []) | length)|\(.total_count // 0)", ((.jobs // [])[] | select((.status // "") != "completed" or (.conclusion != "success" and .conclusion != "skipped" and .conclusion != "neutral")) | .name // "")'
    local page=1 seen_jobs=0 expected_total=0 max_pages=20 job_lines="" job_name="" header="" page_count="" page_total=""

    while (( page <= max_pages )); do
        if ! job_lines="$(gh api "repos/${repo}/actions/runs/${failed_run_id}/jobs?per_page=100&page=${page}" --jq "$jobs_jq" 2>/dev/null)"; then
            return 2
        fi
        header="${job_lines%%$'\n'*}"; header="${header%$'\r'}"
        [[ "$header" == __META__\|* ]] || return 1
        IFS='|' read -r _ page_count page_total <<< "$header"
        [[ "$page_count" =~ ^[0-9]+$ && "$page_total" =~ ^[0-9]+$ && "$page_count" -gt 0 ]] || return 1
        (( page == 1 || page_total > expected_total )) && expected_total="$page_total"
        (( expected_total > 0 )) || return 1
        seen_jobs=$((seen_jobs + page_count))

        if [[ "$job_lines" == *$'\n'* ]]; then
            while IFS= read -r job_name; do
                job_name="${job_name%$'\r'}"
                [[ -z "$job_name" ]] && continue
                map_failed_job_to_flags "$job_name" || return 1
            done <<< "${job_lines#*$'\n'}"
        fi

        (( seen_jobs >= expected_total )) && break
        (( page_count < 100 )) && return 1
        page=$((page + 1))
    done
    (( seen_jobs >= expected_total && expected_total > 0 )) || return 1

    [[ "$saw_linux_gate_failure" == true && "$saw_linux_leaf_failure" != true ]] && return 1
    [[ "$saw_windows_gate_failure" == true && "$saw_windows_leaf_failure" != true ]] && return 1
    [[ "$saw_macos_gate_failure" == true && "$saw_macos_leaf_failure" != true ]] && return 1
    [[ "$saw_codeql_gate_failure" == true && "$saw_codeql_leaf_failure" != true ]] && return 1
    [[ "$saw_mapped_leaf_failure" != true ]] && return 1
    return 0
}

resolve_main_push_base() {
    local repo="$1"
    local workflow_file="${WORKFLOW_FILE:-}"
    local ref_name="${REF_NAME:-}"
    local run_id="${CURRENT_RUN_ID:-}"

    resolved_base=""
    reset_forced_scope_flags

    if [[ -z "$repo" || -z "$workflow_file" || -z "$ref_name" ]]; then
        return 1
    fi
    if [[ -n "$run_id" && ! "$run_id" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    if ! command -v gh >/dev/null 2>&1; then
        return 1
    fi

    local jq_filter
    jq_filter="((.workflow_runs // []) | map(select(.event != \"pull_request\" and ((.id | tostring) != \"${run_id}\") and ((.head_sha // \"\") != \"\") and (.conclusion != \"cancelled\")))) as \$runs | (\$runs[0] // {}) as \$latest | ((\$runs | map(select(.conclusion == \"success\")) | .[0].head_sha) // \"\") as \$green | [(\$latest.id // \"\" | tostring), (\$latest.conclusion // \"\"), (\$latest.head_sha // \"\"), \$green] | join(\"|\")"

    local per_page runs_meta="" latest_id="" latest_conclusion="" latest_sha="" green_sha="" inspected_failed_id=""
    for per_page in 10 100; do
        if ! runs_meta="$(gh api "repos/${repo}/actions/workflows/${workflow_file}/runs?branch=${ref_name}&status=completed&per_page=${per_page}" --jq "$jq_filter" 2>/dev/null)"; then
            return 1
        fi
        runs_meta="${runs_meta//$'\r'/}"; runs_meta="${runs_meta%%$'\n'*}"
        latest_id="" latest_conclusion="" latest_sha="" green_sha=""
        IFS='|' read -r latest_id latest_conclusion latest_sha green_sha <<< "$runs_meta"

        if [[ "$latest_conclusion" == "failure" && "$latest_id" =~ ^[0-9]+$ && "$latest_id" != "$inspected_failed_id" && -n "$latest_sha" ]] && ! is_zero_oid "$latest_sha" && is_valid_oid "$latest_sha"; then
            inspected_failed_id="$latest_id"
            local inspect_rc=0
            inspect_failed_run_jobs "$repo" "$latest_id" || inspect_rc=$?
            if [[ "$inspect_rc" -eq 0 ]]; then
                resolved_base="$latest_sha"
                return 0
            fi
            reset_forced_scope_flags
            if [[ "$inspect_rc" -eq 1 ]]; then
                return 1
            fi
        fi

        if [[ -n "$green_sha" ]] && ! is_zero_oid "$green_sha" && is_valid_oid "$green_sha"; then
            resolved_base="$green_sha"
            return 0
        fi
    done
    return 1
}

treeless_diff_ready() {
    local base_sha="$1" head_sha="$2" event_name="$3"
    if [[ "$event_name" == "pull_request" ]]; then git cat-file -e "${base_sha}^{commit}" 2>/dev/null && git cat-file -e "${head_sha}^{commit}" 2>/dev/null && git merge-base "$base_sha" "$head_sha" >/dev/null 2>&1
    else git merge-base --is-ancestor "${base_sha}^{commit}" "${head_sha}^{commit}" 2>/dev/null; fi
}

verify_empty_git_diff_trees() {
    local base_sha="$1" head_sha="$2" event_name="$3" ancestry_verified="${4:-false}" ref_base="$1" trees="" base_tree="" head_tree=""
    if [[ "$event_name" == "pull_request" ]]; then ref_base="$(git merge-base "$base_sha" "$head_sha" 2>/dev/null)" || return 1
    elif [[ "$ancestry_verified" != true ]]; then git merge-base --is-ancestor "$base_sha" "$head_sha" 2>/dev/null || return 1; fi
    is_valid_oid "$ref_base" && is_valid_oid "$head_sha" || return 1
    trees="$(git rev-parse "${ref_base}^{tree}" "${head_sha}^{tree}" 2>/dev/null)" && [[ "$trees" == *$'\n'* ]] || return 1
    base_tree="${trees%%$'\n'*}"; head_tree="${trees#*$'\n'}"
    [[ "$head_tree" != *$'\n'* ]] && is_valid_oid "$base_tree" && is_valid_oid "$head_tree" && [[ "$base_tree" == "$head_tree" ]]
}

fetch_treeless_diff() {
    local base_sha="$1" head_sha="$2" event_name="$3" ready=false deepen shallow_now=""
    is_valid_oid "$base_sha" && is_valid_oid "$head_sha" && git remote get-url origin >/dev/null 2>&1 || return 1
    GIT_TERMINAL_PROMPT=0 git fetch --quiet --no-tags --filter=blob:none --depth=1 origin "$base_sha" "$head_sha" 2>/dev/null || return 1
    if treeless_diff_ready "$base_sha" "$head_sha" "$event_name"; then ready=true
    else
        [[ "${is_shallow:-}" == "true" ]] && shallow_now="true"
        for deepen in 64 256 1024; do
            [[ -n "$shallow_now" ]] || shallow_now="$(git rev-parse --is-shallow-repository 2>/dev/null || true)"
            [[ "$shallow_now" == "true" ]] || break
            GIT_TERMINAL_PROMPT=0 git fetch --quiet --no-tags --filter=blob:none --deepen="$deepen" origin "$base_sha" "$head_sha" 2>/dev/null || return 1
            if treeless_diff_ready "$base_sha" "$head_sha" "$event_name"; then ready=true; break; fi
            shallow_now=""
        done
    fi
    [[ "$ready" == true ]] || return 1
    if [[ "$event_name" == "pull_request" ]]; then git diff --name-only --no-renames "${base_sha}...${head_sha}" 2>/dev/null
    else git diff --name-only --no-renames "${base_sha}..${head_sha}" 2>/dev/null; fi
}

build_json_array() {
    local first=true item
    printf '['
    for item in "$@"; do
        [[ "$first" == true ]] && first=false || printf ','
        printf '"%s"' "$item"
    done
    printf ']'
}

set_fail_closed_scope_defaults
changed=""; diff_resolved=false; can_scope_secondary=false; resolved_base=""
base_commit_checked=false; base_commit_exists=false; head_commit_exists=false; push_ancestry_checked=false; push_base_is_ancestor=false
reset_forced_scope_flags
if [[ "${EVENT_NAME:-}" == "pull_request" || "${EVENT_NAME:-}" == "push" ]]; then
    can_diff=true
    repo="${GH_REPO:-${GITHUB_REPOSITORY:-}}"
    if [[ -z "${BASE_SHA:-}" || -z "${HEAD_SHA:-}" ]] || is_zero_oid "${BASE_SHA:-}" || is_zero_oid "${HEAD_SHA:-}"; then can_diff=false; fi
    [[ "${EVENT_NAME:-}" == "push" && "${EVENT_FORCED:-}" == "true" ]] && can_diff=false
    if [[ "$can_diff" == true && "${EVENT_NAME:-}" == "push" && "${REF_NAME:-}" == "main" ]]; then
        if resolve_main_push_base "$repo"; then BASE_SHA="$resolved_base"; else can_diff=false; fi
    fi
    [[ "$can_diff" == true && "${EVENT_NAME:-}" == "push" && "$BASE_SHA" == "$HEAD_SHA" ]] && can_diff=false

    if [[ "$can_diff" == true ]]; then
        is_shallow=""
        _ensure_is_shallow() { [[ -n "$is_shallow" ]] && return 0; is_shallow=false; [[ "$(git rev-parse --is-shallow-repository 2>/dev/null || true)" == "true" ]] && is_shallow=true || true; }
        if [[ "${EVENT_NAME:-}" == "pull_request" ]]; then
            if changed="$(git diff --name-only --no-renames "$BASE_SHA...$HEAD_SHA" 2>/dev/null)"; then
                if [[ -n "${changed//[[:space:]]/}" ]]; then diff_resolved=true
                elif verify_empty_git_diff_trees "$BASE_SHA" "$HEAD_SHA" "pull_request"; then changed=""; diff_resolved=true; fi
            else
                changed=""
            fi
        else
            base_commit_checked=true; anc_rc=0
            git merge-base --is-ancestor "${BASE_SHA}^{commit}" "${HEAD_SHA}^{commit}" 2>/dev/null || anc_rc=$?
            if (( anc_rc > 1 )); then _ensure_is_shallow
                if [[ "$is_shallow" != true ]] && ! git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null && git remote get-url origin >/dev/null 2>&1; then
                    git fetch --no-tags --filter=blob:none origin "$BASE_SHA" >/dev/null 2>&1 || true
                    anc_rc=0; git merge-base --is-ancestor "${BASE_SHA}^{commit}" "${HEAD_SHA}^{commit}" 2>/dev/null || anc_rc=$?
                fi
            fi
            if (( anc_rc == 0 )); then
                base_commit_exists=true; head_commit_exists=true; push_ancestry_checked=true; push_base_is_ancestor=true
                if changed="$(git diff --name-only --no-renames "$BASE_SHA..$HEAD_SHA" 2>/dev/null)"; then
                    if [[ -n "${changed//[[:space:]]/}" ]]; then diff_resolved=true
                    elif verify_empty_git_diff_trees "$BASE_SHA" "$HEAD_SHA" "push" true; then changed=""; diff_resolved=true; fi
                else changed=""; fi
            elif (( anc_rc == 1 )); then base_commit_exists=true; head_commit_exists=true; push_ancestry_checked=true; _ensure_is_shallow; [[ "$is_shallow" != true ]] && can_diff=false
            else push_ancestry_checked=true; fi
        fi

        # Secondary fallback when local git history cannot resolve BASE_SHA:
        # Ask GitHub for the comparison between exact base and head commits;
        # unlike the pull-request files endpoint, this cannot drift on rerun.
        compare_truncated=false; compare_failed=false
        if [[ "$can_diff" == true && "$diff_resolved" != true ]]; then
            if [[ -n "$repo" ]] && command -v gh >/dev/null 2>&1; then
                if [[ "${EVENT_NAME:-}" == "push" ]]; then
                    compare_jq='"__META__|\(.status // "")|\((.files // []) | length)|\(.base_commit.commit.tree.sha // "")|\((.commits // [])[-1].commit.tree.sha // "")", (if .status == "ahead" then ((.files // [])[] | [(.filename // ""), (.previous_filename // "")] | @tsv) else empty end)'
                else
                    compare_jq='"__META__|\(.status // "")|\((.files // []) | length)|\(.merge_base_commit.commit.tree.sha // "")|\((.commits // [])[-1].commit.tree.sha // "")", ((.files // [])[] | [(.filename // ""), (.previous_filename // "")] | @tsv)'
                fi
                if api_rows="$(gh api "repos/${repo}/compare/${BASE_SHA}...${HEAD_SHA}" --jq "$compare_jq" 2>/dev/null)"; then
                    compare_header="${api_rows%%$'\n'*}"; compare_header="${compare_header%$'\r'}"
                    if [[ "$compare_header" == __META__\|* ]]; then
                        IFS='|' read -r _ cmp_status file_count cmp_base_tree cmp_head_tree <<< "$compare_header"
                        cmp_files=""; [[ "$api_rows" == *$'\n'* ]] && cmp_files="${api_rows#*$'\n'}"
                        if [[ "$file_count" =~ ^[0-9]+$ ]]; then
                            # The compare endpoint truncates its file list at 300 entries.
                            if [[ "$file_count" -ge 300 ]]; then
                                [[ "${EVENT_NAME:-}" != "push" || "$cmp_status" == "ahead" ]] && compare_truncated=true
                            elif [[ "$file_count" -gt 0 ]]; then
                                if [[ ( "${EVENT_NAME:-}" != "push" || "$cmp_status" == "ahead" ) && -n "${cmp_files//[[:space:]]/}" ]]; then
                                    changed="$(printf '%s\n' "$cmp_files" | tr '\t' '\n')"
                                    diff_resolved=true
                                fi
                            elif [[ -z "${cmp_files//[[:space:]]/}" ]] && is_valid_oid "$cmp_base_tree" && [[ "$cmp_base_tree" == "$cmp_head_tree" ]]; then
                                if [[ "$cmp_status" == "ahead" || ( "${EVENT_NAME:-}" == "pull_request" && "$cmp_status" == "diverged" ) ]]; then
                                    changed=""; diff_resolved=true
                                fi
                            fi
                        else
                            compare_failed=true
                        fi
                    else
                        compare_failed=true
                    fi
                else
                    compare_failed=true
                fi
            else
                compare_failed=true
            fi
        fi

        [[ "$can_diff" == true && "$diff_resolved" != true && "$compare_truncated" != true && "$compare_failed" == true ]] && _ensure_is_shallow
        if [[ "$can_diff" == true && "$diff_resolved" != true && ( "$compare_truncated" == true || ( "$is_shallow" == true && "$compare_failed" == true ) ) ]]; then
            if changed="$(fetch_treeless_diff "$BASE_SHA" "$HEAD_SHA" "${EVENT_NAME:-}")"; then
                [[ "${EVENT_NAME:-}" == "push" ]] && { base_commit_checked=true; base_commit_exists=true; head_commit_exists=true; push_ancestry_checked=true; push_base_is_ancestor=true; }
                if [[ -n "${changed//[[:space:]]/}" ]]; then diff_resolved=true
                elif verify_empty_git_diff_trees "$BASE_SHA" "$HEAD_SHA" "${EVENT_NAME:-}" "$push_base_is_ancestor"; then changed=""; diff_resolved=true; fi
            else
                changed=""; base_commit_checked=false; base_commit_exists=false; head_commit_exists=false; push_ancestry_checked=false; push_base_is_ancestor=false
            fi
        fi
    fi

    script_dir="$(_resolve_script_dir)"; py_bin="$(_resolve_py_bin)"
    check_workflow_scoped=false; check_workflow_changed=false; wf_scope_automation_all=false; cargo_lock_internal_only=false; cargo_lock_crates=""
    if [[ "$diff_resolved" != true ]]; then
        set_fail_closed_scope_defaults
    else
        if [[ -z "${changed//[[:space:]]/}" ]]; then
            reset_scope_flags
        else
            classify_input="$changed"; _norm_changed="${changed//$'\r'/}"
            if [[ $'\n'"${_norm_changed}"$'\n' == *$'\n'".github/workflows/check.yml"$'\n'* ]]; then
                check_workflow_changed=true
                if [[ "$mode" == "check" && "$can_diff" == true ]]; then
                    _json_esc "$PWD"; _j_root="$_esc_out"; _json_esc "$BASE_SHA"; _j_base="$_esc_out"; _json_esc "$HEAD_SHA"; _j_head="$_esc_out"; _json_esc "${EVENT_NAME:-}"; _j_ev="$_esc_out"
                    if _helper_call "{\"op\":\"workflow_diff\",\"repo_root\":\"${_j_root}\",\"base_sha\":\"${_j_base}\",\"head_sha\":\"${_j_head}\",\"event_name\":\"${_j_ev}\"}"; then
                        wf_fail_closed=true
                        while IFS='=' read -r k v; do
                            [[ -z "$k" ]] && continue
                            if [[ "$k" == "fail_closed" ]]; then wf_fail_closed="$v"
                            elif [[ "$v" == "true" && "$k" =~ ^[a-z0-9_]+$ ]]; then printf -v "wf_scope_${k}" '%s' true; fi
                        done <<< "$_helper_kv"
                        if [[ "$wf_fail_closed" == "false" ]]; then
                            check_workflow_scoped=true; classify_input="$(_drop_exact_line "$classify_input" ".github/workflows/check.yml")"
                        fi
                    fi
                fi
            fi
            if [[ "$mode" == "check" && "$can_diff" == true && $'\n'"${_norm_changed}"$'\n' == *$'\n'"Cargo.lock"$'\n'* ]]; then
                _json_esc "$PWD"; _j_root="$_esc_out"; _json_esc "$BASE_SHA"; _j_base="$_esc_out"; _json_esc "$HEAD_SHA"; _j_head="$_esc_out"; _json_esc "${EVENT_NAME:-}"; _j_ev="$_esc_out"; _json_esc "${CI_SCOPE_GRAPH_CACHE_FILE:-}"; _j_cache="$_esc_out"
                _helper_call "{\"op\":\"lock_diff\",\"repo_root\":\"${_j_root}\",\"base_sha\":\"${_j_base}\",\"head_sha\":\"${_j_head}\",\"event_name\":\"${_j_ev}\",\"graph_cache_file\":\"${_j_cache}\"}" && _apply_lock_diff_out "$_helper_kv"
            fi
            if [[ ( "$check_workflow_scoped" == true || "$cargo_lock_internal_only" == true ) && -z "${classify_input//[[:space:]]/}" ]]; then
                reset_scope_flags; [[ "$check_workflow_scoped" == true ]] && promote_tier "automation"
            else
                classify_paths "$classify_input"
                [[ "$check_workflow_scoped" == true ]] && promote_tier "automation"
            fi
            if [[ "$cargo_lock_internal_only" == true ]]; then
                rust=true; rust_compile=true; linux_rust=true; windows_rust=true; macos_rust=true; local_rust=true
                _merge_lock_crates "$cargo_lock_crates"; promote_tier "crate-local"
            fi
        fi
        for _flag in rust linux_rust linux_rust_static cli_smoke windows_rust macos_rust macos_specific deps static_scripts conformance_static \
            docs_static prototype_browser actions action_pins automation m8_lab cache_pruning \
            sign_action verify_proof_action verify_provenance_action action_cold sentry_sidecar ord_tui ord_mcp vscode_extension neovim_plugin \
            pulumi site appliance_container; do
            _force_var="force_${_flag}"; _wf_var="wf_scope_${_flag}"
            [[ "${!_force_var}" == true || ( "$check_workflow_scoped" == true && "${!_wf_var:-}" == true ) ]] && printf -v "$_flag" '%s' true
        done
        if [[ "$linux_rust" == true || "$windows_rust" == true || "$macos_rust" == true ]]; then
            rust=true
            [[ "$check_workflow_scoped" == true && -z "$affected_crates" ]] && rust_workspace=true
        fi
        if [[ ( "${EVENT_NAME:-}" == "pull_request" || "${EVENT_NAME:-}" == "push" ) && "$can_diff" == true ]]; then
            can_scope_secondary=true
        fi
    fi
fi

gha_rust="$rust"
gha_linux_rust="$linux_rust"
gha_windows_rust="$windows_rust"
gha_macos_rust="$macos_rust"
if [[ "$mode" == "check" && "$deps" == "true" ]]; then
    gha_rust=true; gha_linux_rust=true; gha_windows_rust=true; gha_macos_rust=true
fi

if [[ "$mode" == "check" ]]; then
    script_dir="${script_dir:-$(_resolve_script_dir)}"
    py_bin="${py_bin:-$(_resolve_py_bin)}"
    check_workflow_scoped="${check_workflow_scoped:-false}"; check_workflow_changed="${check_workflow_changed:-false}"; wf_scope_automation_all="${wf_scope_automation_all:-false}"
    if [[ "$automation" != "true" ]]; then
        automation_modules=""
    else
        automation_modules="all"
        if [[ "$can_scope_secondary" == true && "${FULL_CI:-false}" != "true" && "$force_automation" != true && "$wf_scope_automation_all" != true && ( "$check_workflow_changed" != true || "$check_workflow_scoped" == true ) && -n "$changed" ]]; then
            _json_esc "$changed"; _j_paths="$_esc_out"; _j_auto_extra=""; [[ "${EVENT_NAME:-}" == "pull_request" && -n "${HEAD_SHA:-}" ]] && { _json_esc "$PWD"; _j_root="$_esc_out"; _json_esc "${BASE_SHA:-}"; _j_base="$_esc_out"; _json_esc "$HEAD_SHA"; _j_head="$_esc_out"; _j_auto_extra=",\"repo_root\":\"${_j_root}\",\"base_sha\":\"${_j_base}\",\"head_sha\":\"${_j_head}\""; }
            if _helper_call "{\"op\":\"automation_modules\",\"paths_text\":\"${_j_paths}\"${_j_auto_extra}}"; then
                parsed_auto=""
                while IFS='=' read -r k v; do
                    [[ "$k" == "automation_modules" ]] && parsed_auto="$v"
                done <<< "$_helper_kv"
                if [[ -n "$parsed_auto" && "$parsed_auto" =~ ^[A-Za-z0-9_,]+$ && ${#parsed_auto} -le 4096 ]]; then
                    automation_modules="$parsed_auto"
                fi
            fi
        fi
    fi

    static_clippy_packages="workspace"; no_default_clippy=true; sign_https_clippy=true; firewall_provenance_clippy=true
    windows_pr_core=false; windows_static=false; macos_pr_core=false; macos_clippy=false; linux_test_packages="workspace"; linux_shard_matrix="[1,2,3,4]"; linux_shard_count="4"; windows_pr_core_packages="all"; windows_pr_core_shard_matrix="[1,2,3,4,5,6]"; windows_pr_core_shard_count="6"; macos_pr_core_packages="all"; macos_pr_core_shard_matrix="[1,2]"; macos_pr_core_shard_count="2"
    if [[ "$gha_rust" != "true" ]]; then
        fault=false; no_default=false; e5=false; doctest=false; [[ "$linux_rust_static" != "true" ]] && { no_default_clippy=false; sign_https_clippy=false; firewall_provenance_clippy=false; }
    elif [[ "$can_scope_secondary" == true && -z "$changed" ]]; then fault=false; no_default=false; e5=false; doctest=false
    else
        fault=true; no_default=true; e5=true; doctest=true; g_win_pr_core=true; g_win_static=true; g_mac_pr_core=true; g_mac_clippy=true; g_cli_smoke=true; graph_scoped=false
        if [[ "$can_scope_secondary" == true && -f "$PWD/Cargo.toml" ]]; then
            _json_esc "$PWD"; _j_root="$_esc_out"; _json_esc "$changed"; _j_paths="$_esc_out"; _json_esc "${CI_SCOPE_GRAPH_CACHE_FILE:-}"; _j_cache="$_esc_out"; _json_esc "${cargo_lock_crates:-}"; _j_lcrates="$_esc_out"
            _j_scoped=false; [[ "$check_workflow_scoped" == true ]] && _j_scoped=true; _j_lscoped=false; [[ "${cargo_lock_internal_only:-false}" == true ]] && _j_lscoped=true; _j_include_cli=false; [[ "$ord_tui" == "true" || "$vscode_extension" == "true" ]] && _j_include_cli=true
            if _helper_call "{\"op\":\"graph_scope\",\"repo_root\":\"${_j_root}\",\"paths_text\":\"${_j_paths}\",\"check_workflow_scoped\":${_j_scoped},\"cargo_lock_internal_only\":${_j_lscoped},\"cargo_lock_crates\":\"${_j_lcrates}\",\"include_cli\":${_j_include_cli},\"graph_cache_file\":\"${_j_cache}\"}"; then
                _g_keys="fault no_default e5 doctest sign_action verify_proof_action verify_provenance_action ord_tui ord_mcp vscode_extension neovim_plugin appliance_container windows_pr_core windows_static macos_pr_core macos_clippy cli_smoke"
                for _gk in $_g_keys; do printf -v "parsed_${_gk}" ''; done
                parsed_static_clippy_packages=""; parsed_no_default_clippy=""; parsed_sign_https_clippy=""; parsed_firewall_provenance_clippy=""; parsed_linux_test_packages=""; parsed_linux_shard_matrix=""; parsed_linux_shard_count=""; parsed_windows_pr_core_packages=""; parsed_windows_pr_core_shard_matrix=""; parsed_windows_pr_core_shard_count=""; parsed_macos_pr_core_packages=""; parsed_macos_pr_core_shard_matrix=""; parsed_macos_pr_core_shard_count=""
                while IFS='=' read -r k v; do
                    case "$k" in fault|no_default|e5|doctest|sign_action|verify_proof_action|verify_provenance_action|ord_tui|ord_mcp|vscode_extension|neovim_plugin|appliance_container|windows_pr_core|windows_static|macos_pr_core|macos_clippy|cli_smoke|static_clippy_packages|no_default_clippy|sign_https_clippy|firewall_provenance_clippy|linux_test_packages|linux_shard_matrix|linux_shard_count|windows_pr_core_packages|windows_pr_core_shard_matrix|windows_pr_core_shard_count|macos_pr_core_packages|macos_pr_core_shard_matrix|macos_pr_core_shard_count) printf -v "parsed_${k}" '%s' "$v" ;; esac
                done <<< "$_helper_kv"
                _g_ok=true; for _gk in $_g_keys; do _gv="parsed_${_gk}"; [[ "${!_gv}" == "true" || "${!_gv}" == "false" ]] || { _g_ok=false; break; }; done
                if [[ "$_g_ok" == true ]]; then
                    fault="$parsed_fault"; no_default="$parsed_no_default"; e5="$parsed_e5"; doctest="$parsed_doctest"; g_win_pr_core="$parsed_windows_pr_core"; g_win_static="$parsed_windows_static"; g_mac_pr_core="$parsed_macos_pr_core"; g_mac_clippy="$parsed_macos_clippy"; g_cli_smoke="$parsed_cli_smoke"
                    for _gk in sign_action verify_proof_action verify_provenance_action ord_tui ord_mcp vscode_extension neovim_plugin appliance_container; do _gv="parsed_${_gk}"; [[ "${!_gv}" == "true" ]] && printf -v "$_gk" '%s' true; done
                    [[ ( "$parsed_static_clippy_packages" == "workspace" || ( "$parsed_static_clippy_packages" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ && ${#parsed_static_clippy_packages} -le 4096 ) ) && "$parsed_no_default_clippy" =~ ^(true|false)$ && "$parsed_sign_https_clippy" =~ ^(true|false)$ && "$parsed_firewall_provenance_clippy" =~ ^(true|false)$ ]] && { static_clippy_packages="$parsed_static_clippy_packages"; no_default_clippy="$parsed_no_default_clippy"; sign_https_clippy="$parsed_sign_https_clippy"; firewall_provenance_clippy="$parsed_firewall_provenance_clippy"; }
                    _expected_matrix=""; case "$parsed_linux_shard_count" in 1) _expected_matrix="[1]" ;; 2) _expected_matrix="[1,2]" ;; 3) _expected_matrix="[1,2,3]" ;; 4) _expected_matrix="[1,2,3,4]" ;; esac
                    [[ ( "$parsed_linux_test_packages" == "workspace" || ( "$parsed_linux_test_packages" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ && ${#parsed_linux_test_packages} -le 4096 ) ) && -n "$_expected_matrix" && "$parsed_linux_shard_matrix" == "$_expected_matrix" ]] && { linux_test_packages="$parsed_linux_test_packages"; linux_shard_matrix="$parsed_linux_shard_matrix"; linux_shard_count="$parsed_linux_shard_count"; }
                    _expected_win_matrix=""; case "$parsed_windows_pr_core_shard_count" in 1) _expected_win_matrix="[1]" ;; 2) _expected_win_matrix="[1,2]" ;; 3) _expected_win_matrix="[1,2,3]" ;; 4) _expected_win_matrix="[1,2,3,4]" ;; 5) _expected_win_matrix="[1,2,3,4,5]" ;; 6) _expected_win_matrix="[1,2,3,4,5,6]" ;; esac
                    [[ ( "$parsed_windows_pr_core_packages" == "all" || ( "$parsed_windows_pr_core_packages" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ && ${#parsed_windows_pr_core_packages} -le 4096 ) ) && -n "$_expected_win_matrix" && "$parsed_windows_pr_core_shard_matrix" == "$_expected_win_matrix" ]] && { windows_pr_core_packages="$parsed_windows_pr_core_packages"; windows_pr_core_shard_matrix="$parsed_windows_pr_core_shard_matrix"; windows_pr_core_shard_count="$parsed_windows_pr_core_shard_count"; }
                    _expected_mac_matrix=""; case "$parsed_macos_pr_core_shard_count" in 1) _expected_mac_matrix="[1]" ;; 2) _expected_mac_matrix="[1,2]" ;; esac
                    [[ ( "$parsed_macos_pr_core_packages" == "all" || ( "$parsed_macos_pr_core_packages" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ && ${#parsed_macos_pr_core_packages} -le 4096 ) ) && -n "$_expected_mac_matrix" && "$parsed_macos_pr_core_shard_matrix" == "$_expected_mac_matrix" ]] && { macos_pr_core_packages="$parsed_macos_pr_core_packages"; macos_pr_core_shard_matrix="$parsed_macos_pr_core_shard_matrix"; macos_pr_core_shard_count="$parsed_macos_pr_core_shard_count"; }
                    graph_scoped=true
                fi
            fi
        fi
        [[ "$graph_scoped" != true ]] && { sign_action=true; verify_proof_action=true; verify_provenance_action=true; action_cold=true; ord_tui=true; ord_mcp=true; vscode_extension=true; neovim_plugin=true; appliance_container=true; }
        [[ "$graph_scoped" != true || "${EVENT_NAME:-}" != "pull_request" || "${FULL_CI:-false}" == "true" || "$cache_pruning" == "true" || "$macos_specific" == "true" || "$deps" == "true" ]] && { g_win_pr_core=true; g_win_static=true; g_mac_pr_core=true; g_mac_clippy=true; g_cli_smoke=true; windows_pr_core_packages="all"; windows_pr_core_shard_matrix="[1,2,3,4,5,6]"; windows_pr_core_shard_count="6"; macos_pr_core_packages="all"; macos_pr_core_shard_matrix="[1,2]"; macos_pr_core_shard_count="2"; }
        [[ "$gha_windows_rust" == "true" ]] && { windows_pr_core="$g_win_pr_core"; windows_static="$g_win_static"; }; [[ "$gha_macos_rust" == "true" ]] && { macos_pr_core="$g_mac_pr_core"; macos_clippy="$g_mac_clippy"; }; [[ "$gha_linux_rust" == "true" && "$g_cli_smoke" == "true" ]] && cli_smoke=true
    fi
    [[ "$force_e5" == true || ( "$check_workflow_scoped" == true && "${wf_scope_e5:-}" == true ) ]] && e5=true
    [[ "$force_doctest" == true || ( "$check_workflow_scoped" == true && "${wf_scope_doctest:-}" == true ) ]] && doctest=true
    [[ "$force_linux_no_default" == true || "$force_windows_no_default" == true || ( "$check_workflow_scoped" == true && ( "${wf_scope_linux_no_default:-}" == true || "${wf_scope_windows_no_default:-}" == true ) ) ]] && no_default_clippy=true
    [[ ( "$gha_rust" == "true" || "$linux_rust_static" == "true" ) && ( "${EVENT_NAME:-}" != "pull_request" || "$cache_pruning" == "true" ) ]] && { static_clippy_packages="workspace"; no_default_clippy=true; sign_https_clippy=true; firewall_provenance_clippy=true; }
    [[ "${EVENT_NAME:-}" != "pull_request" || "${FULL_CI:-}" == "true" || "$cache_pruning" == "true" || "$linux_test_packages" == "workspace" ]] && { linux_test_packages="workspace"; linux_shard_matrix="[1,2,3,4]"; linux_shard_count="4"; }
    [[ "${EVENT_NAME:-}" != "pull_request" || "${FULL_CI:-}" == "true" || "$cache_pruning" == "true" || "$deps" == "true" || "$windows_pr_core_packages" == "all" || ( ( "$ord_tui" == "true" || "$vscode_extension" == "true" ) && ",${windows_pr_core_packages}," != *",pqvcs-cli,"* ) ]] && { windows_pr_core_packages="all"; windows_pr_core_shard_matrix="[1,2,3,4,5,6]"; windows_pr_core_shard_count="6"; }
    [[ "${EVENT_NAME:-}" != "pull_request" || "${FULL_CI:-}" == "true" || "$cache_pruning" == "true" || "$deps" == "true" || "$macos_specific" == "true" || "$macos_pr_core_packages" == "all" || ( ( "$ord_tui" == "true" || "$vscode_extension" == "true" ) && ",${macos_pr_core_packages}," != *",pqvcs-cli,"* ) ]] && { macos_pr_core_packages="all"; macos_pr_core_shard_matrix="[1,2]"; macos_pr_core_shard_count="2"; }

    linux_fault=false; linux_no_default=false; windows_fault=false; windows_no_default=false; macos_fault=false; macos_no_default=false
    [[ "$gha_linux_rust" == "true" ]] && { linux_fault="$fault"; linux_no_default="$no_default"; }
    [[ "$gha_windows_rust" == "true" ]] && { windows_fault="$fault"; windows_no_default="$no_default"; }
    [[ "$gha_macos_rust" == "true" ]] && { macos_fault="$fault"; macos_no_default="$no_default"; }
    for _lane in linux_fault linux_no_default windows_fault windows_no_default macos_fault macos_no_default windows_pr_core windows_static macos_pr_core macos_clippy; do _fv="force_${_lane}"; _wv="wf_scope_${_lane}"; [[ "${!_fv}" == true || ( "$check_workflow_scoped" == true && "${!_wv:-}" == true ) ]] && printf -v "$_lane" '%s' true; done
    [[ "$force_windows_pr_core" == true || ( "$check_workflow_scoped" == true && "${wf_scope_windows_pr_core:-}" == true ) ]] && { windows_pr_core_packages="all"; windows_pr_core_shard_matrix="[1,2,3,4,5,6]"; windows_pr_core_shard_count="6"; }
    [[ "$force_macos_pr_core" == true || ( "$check_workflow_scoped" == true && "${wf_scope_macos_pr_core:-}" == true ) ]] && { macos_pr_core_packages="all"; macos_pr_core_shard_matrix="[1,2]"; macos_pr_core_shard_count="2"; }
    [[ "$linux_fault" == "true" || "$windows_fault" == "true" || "$macos_fault" == "true" ]] && fault=true; [[ "$linux_no_default" == "true" || "$windows_no_default" == "true" || "$macos_no_default" == "true" ]] && no_default=true
    linux_lanes=(); [[ "$linux_no_default" == "true" ]] && linux_lanes+=("NoDefaultBackend"); [[ "$linux_fault" == "true" ]] && linux_lanes+=("FaultInjection"); linux_secondary_lanes="$(build_json_array "${linux_lanes[@]}")"
    macos_lanes=(); [[ "$macos_no_default" == "true" ]] && macos_lanes+=("NoDefaultBackend"); [[ "$macos_fault" == "true" ]] && macos_lanes+=("FaultInjection"); macos_secondary_lanes="$(build_json_array "${macos_lanes[@]}")"
    windows_lanes=(); [[ "$windows_no_default" == "true" ]] && windows_lanes+=("NoDefaultTests"); [[ "$windows_fault" == "true" ]] && windows_lanes+=("FaultTests"); windows_secondary_lanes="$(build_json_array "${windows_lanes[@]}")"
fi

if [[ "${EVENT_NAME:-}" == "push" && "${REF_NAME:-}" == "main" && -n "$resolved_base" ]]; then
    main_push_commit_count="unknown"
    if [[ "$resolved_base" == "${BASE_SHA:-}" && "$push_base_is_ancestor" == true ]]; then main_push_commit_count="$(git rev-list --count "${resolved_base}..${HEAD_SHA}" 2>/dev/null || echo unknown)"
    elif [[ "$resolved_base" == "${BASE_SHA:-}" && ( "$push_ancestry_checked" == true || ( "$base_commit_checked" == true && "$base_commit_exists" != true ) ) ]]; then :
    elif git merge-base --is-ancestor "${resolved_base}^{commit}" "${HEAD_SHA}^{commit}" 2>/dev/null; then
        main_push_commit_count="$(git rev-list --count "${resolved_base}..${HEAD_SHA}" 2>/dev/null || echo unknown)"
    fi
    echo "Resolved main push base: ${resolved_base}..${HEAD_SHA} (commits=${main_push_commit_count})"
    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        printf '### CI Scope (`main` push)\n- Resolved base SHA: `%s`\n- Head SHA: `%s`\n- Commits in diff: `%s`\n' \
            "$resolved_base" "${HEAD_SHA:-unknown}" "$main_push_commit_count" >> "$GITHUB_STEP_SUMMARY"
    fi
fi

if [[ "$mode" == "check" ]]; then
    echo "Changed scope (mode=$mode): rust=$gha_rust linux_rust=$gha_linux_rust linux_rust_static=$linux_rust_static cli_smoke=$cli_smoke windows_rust=$gha_windows_rust windows_pr_core=$windows_pr_core windows_pr_core_packages=$windows_pr_core_packages windows_pr_core_shard_matrix=$windows_pr_core_shard_matrix windows_pr_core_shard_count=$windows_pr_core_shard_count windows_static=$windows_static macos_rust=$gha_macos_rust macos_pr_core=$macos_pr_core macos_pr_core_packages=$macos_pr_core_packages macos_pr_core_shard_matrix=$macos_pr_core_shard_matrix macos_pr_core_shard_count=$macos_pr_core_shard_count macos_clippy=$macos_clippy macos_specific=$macos_specific rust_workspace=$rust_workspace static_scripts=$static_scripts conformance_static=$conformance_static docs_static=$docs_static prototype_browser=$prototype_browser binary_replay=$binary_replay actions=$actions automation=$automation automation_modules=$automation_modules m8_lab=$m8_lab cache_pruning=$cache_pruning sign_action=$sign_action verify_proof_action=$verify_proof_action verify_provenance_action=$verify_provenance_action action_cold=$action_cold sentry_sidecar=$sentry_sidecar ord_tui=$ord_tui ord_mcp=$ord_mcp vscode_extension=$vscode_extension neovim_plugin=$neovim_plugin pulumi=$pulumi site=$site appliance_container=$appliance_container tier=$tier affected_crates=$affected_crates fault=$fault no_default=$no_default linux_fault=$linux_fault linux_no_default=$linux_no_default windows_fault=$windows_fault windows_no_default=$windows_no_default macos_fault=$macos_fault macos_no_default=$macos_no_default e5=$e5 doctest=$doctest static_clippy_packages=$static_clippy_packages no_default_clippy=$no_default_clippy sign_https_clippy=$sign_https_clippy firewall_provenance_clippy=$firewall_provenance_clippy linux_test_packages=$linux_test_packages linux_shard_matrix=$linux_shard_matrix linux_shard_count=$linux_shard_count linux_secondary_lanes=$linux_secondary_lanes macos_secondary_lanes=$macos_secondary_lanes windows_secondary_lanes=$windows_secondary_lanes"
else
    echo "Changed scope (mode=$mode): rust=$gha_rust linux_rust=$gha_linux_rust linux_rust_static=$linux_rust_static cli_smoke=$cli_smoke windows_rust=$gha_windows_rust macos_rust=$gha_macos_rust macos_specific=$macos_specific rust_workspace=$rust_workspace static_scripts=$static_scripts conformance_static=$conformance_static docs_static=$docs_static prototype_browser=$prototype_browser binary_replay=$binary_replay actions=$actions automation=$automation m8_lab=$m8_lab cache_pruning=$cache_pruning sign_action=$sign_action verify_proof_action=$verify_proof_action verify_provenance_action=$verify_provenance_action action_cold=$action_cold sentry_sidecar=$sentry_sidecar ord_tui=$ord_tui ord_mcp=$ord_mcp vscode_extension=$vscode_extension neovim_plugin=$neovim_plugin pulumi=$pulumi site=$site appliance_container=$appliance_container tier=$tier affected_crates=$affected_crates"
fi
printf 'rust=%s\nlinux_rust=%s\nlinux_rust_static=%s\ncli_smoke=%s\nwindows_rust=%s\nmacos_rust=%s\nmacos_specific=%s\nrust_workspace=%s\nstatic_scripts=%s\nconformance_static=%s\ndocs_static=%s\nprototype_browser=%s\nbinary_replay=%s\nactions=%s\nautomation=%s\nm8_lab=%s\ncache_pruning=%s\nsign_action=%s\nverify_proof_action=%s\nverify_provenance_action=%s\naction_cold=%s\nsentry_sidecar=%s\nord_tui=%s\nord_mcp=%s\nvscode_extension=%s\nneovim_plugin=%s\npulumi=%s\nsite=%s\nappliance_container=%s\ntier=%s\naffected_crates=%s\n' \
    "$gha_rust" "$gha_linux_rust" "$linux_rust_static" "$cli_smoke" "$gha_windows_rust" "$gha_macos_rust" "$macos_specific" "$rust_workspace" "$static_scripts" "$conformance_static" "$docs_static" "$prototype_browser" "$binary_replay" "$actions" "$automation" "$m8_lab" "$cache_pruning" "$sign_action" "$verify_proof_action" "$verify_provenance_action" "$action_cold" "$sentry_sidecar" "$ord_tui" "$ord_mcp" "$vscode_extension" "$neovim_plugin" "$pulumi" "$site" "$appliance_container" "$tier" "$affected_crates" >> "$GITHUB_OUTPUT"
if [[ "$mode" == "check" ]]; then
    printf 'automation_modules=%s\nwindows_pr_core=%s\nwindows_pr_core_packages=%s\nwindows_pr_core_shard_matrix=%s\nwindows_pr_core_shard_count=%s\nwindows_static=%s\nmacos_pr_core=%s\nmacos_pr_core_packages=%s\nmacos_pr_core_shard_matrix=%s\nmacos_pr_core_shard_count=%s\nmacos_clippy=%s\nfault=%s\nno_default=%s\nlinux_fault=%s\nlinux_no_default=%s\nwindows_fault=%s\nwindows_no_default=%s\nmacos_fault=%s\nmacos_no_default=%s\ne5=%s\ndoctest=%s\nstatic_clippy_packages=%s\nno_default_clippy=%s\nsign_https_clippy=%s\nfirewall_provenance_clippy=%s\nlinux_test_packages=%s\nlinux_shard_matrix=%s\nlinux_shard_count=%s\nlinux_secondary_lanes=%s\nmacos_secondary_lanes=%s\nwindows_secondary_lanes=%s\n' \
        "$automation_modules" "$windows_pr_core" "$windows_pr_core_packages" "$windows_pr_core_shard_matrix" "$windows_pr_core_shard_count" "$windows_static" "$macos_pr_core" "$macos_pr_core_packages" "$macos_pr_core_shard_matrix" "$macos_pr_core_shard_count" "$macos_clippy" "$fault" "$no_default" "$linux_fault" "$linux_no_default" "$windows_fault" "$windows_no_default" "$macos_fault" "$macos_no_default" "$e5" "$doctest" "$static_clippy_packages" "$no_default_clippy" "$sign_https_clippy" "$firewall_provenance_clippy" "$linux_test_packages" "$linux_shard_matrix" "$linux_shard_count" "$linux_secondary_lanes" "$macos_secondary_lanes" "$windows_secondary_lanes" >> "$GITHUB_OUTPUT"
fi
