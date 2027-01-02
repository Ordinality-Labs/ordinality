# Full local verification runner sourced by scripts/check.sh.

local_static_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
local_static_tmp="$(mktemp -d "${local_static_tmp_base%/}/ord-local-static-XXXXXX")"
local_static_pid=""
e5_evidence_tmp=""
local_tmp=""
bg_pool_pids=()
cleanup_local_run() {
    bg_pool_cleanup
    if [[ -n "${local_static_pid:-}" ]]; then
        kill_pid_tree "$local_static_pid"
        local_static_pid=""
    fi
    if [[ -n "${local_tmp:-}" ]]; then
        rm -rf "$local_tmp"
        local_tmp=""
    fi
    if [[ -n "${e5_evidence_tmp:-}" ]]; then
        rm -rf "$e5_evidence_tmp"
        e5_evidence_tmp=""
    fi
    if [[ -n "${local_static_tmp:-}" ]]; then
        rm -rf "$local_static_tmp"
        local_static_tmp=""
    fi
}
trap cleanup_local_run EXIT INT TERM

target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
firewall_bin="${target_dir%/}/debug/pqvcs-build-firewall"
local_static_metadata_json="$local_static_tmp/cargo-metadata.json"; local_static_fmt_receipt="$local_static_tmp/fmt-parity.json"; local_static_wildcard_receipt="$local_static_tmp/wildcard-reexports.json"; local_static_python_imports_receipt="$local_static_tmp/python-imports.json"
mkdir -p "$local_static_tmp/pre"
local_metadata_prefix="$local_static_tmp/pre/metadata"
run_bg_step "$local_metadata_prefix" generate_static_cargo_metadata "$local_static_metadata_json"
local_metadata_rc=0
flush_bg_step "cargo metadata (shared static graph)" "$local_metadata_prefix" || local_metadata_rc=$?
if [[ "$local_metadata_rc" -ne 0 ]]; then
    exit "$local_metadata_rc"
fi
step "cargo build (pqvcs-build-firewall)" cargo build --locked -q -p pqvcs-build-firewall

local_static_jobs="$(bg_job_limit)"
(
    export PYTHONDONTWRITEBYTECODE=1
    bg_pool_pids=()
    trap bg_pool_cleanup EXIT INT TERM
    if [[ -z "$compile_only" ]]; then
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/visibility_ratchet" "$python" scripts/check-visibility-ratchet.py --check-slack
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/deny" run_cargo_deny "$local_static_metadata_json"
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/sidecar_deny" "$python" scripts/check-sidecar-deny.py --all
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/fmt" "$python" scripts/check_fmt.py --metadata-path "$local_static_metadata_json" --verify-parity --parity-receipt "$local_static_fmt_receipt"
    fi
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/python_imports" "$python" scripts/check-python-imports.py --receipt-path "$local_static_python_imports_receipt"
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/wildcard_reexports" "$python" scripts/check-wildcard-reexports.py --receipt-path "$local_static_wildcard_receipt"
    if [[ -z "$compile_only" ]]; then
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/legacy_names" "$python" scripts/naming-guard.py --strict-baseline
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/file_size_ratchet" "$python" scripts/check-file-size-ratchet.py
    fi
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/cli_mldsa_cfg" "$python" scripts/check-cli-mldsa-cfg.py
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/archive_bin_allowlist" "$python" scripts/check-archive-bin-allowlist.py
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/test_target_hygiene" "$python" scripts/check-test-target-hygiene.py
    if [[ -z "$compile_only" ]]; then
        bg_pool_launch "$local_static_jobs" "$local_static_tmp/no_path_attrs" "$python" scripts/check-no-path-attrs.py; bg_pool_launch "$local_static_jobs" "$local_static_tmp/third_party_notice" "$python" scripts/update-third-party-notice.py --check
    fi
    bg_pool_launch "$local_static_jobs" "$local_static_tmp/firewall" "$firewall_bin" --metadata-path "$local_static_metadata_json" .; bg_pool_launch "$local_static_jobs" "$local_static_tmp/feature_parity" "$python" scripts/check-feature-parity.py --metadata-path "$local_static_metadata_json"
    bg_pool_wait_all
    trap - EXIT INT TERM
) &
local_static_pid=$!

local_fg_rc=0
step_rc "cargo clippy" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked --workspace --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} -- -D warnings || local_fg_rc=$?
# Scope secondary feature passes to feature-affected targets: fault-injection
# (pqvcs-cli-wc/git/cli), --no-default-features (mldsa-context-gated crates
# pqvcs-kernel/sign/keystore unified in one Cargo call; CLI crates enforced by
# check-cli-mldsa-cfg.py), pqvcs-sign's opt-in https-transport feature, and
# pqvcs-build-firewall's provenance feature. Extend these target lists if new
# feature-gated targets are added.
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (fault-injection)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings || local_fg_rc=$?; fi
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (no default features)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core -- -D warnings || local_fg_rc=$?; fi
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (pqvcs-sign https-transport)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration -- -D warnings || local_fg_rc=$?; fi
if [[ "$local_fg_rc" -eq 0 ]]; then step_rc "cargo clippy (pqvcs-build-firewall provenance)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-build-firewall --all-targets --features provenance -- -D warnings || local_fg_rc=$?; fi

wait "$local_static_pid" || true
local_static_pid=""

local_static_bg_rc=0
if [[ -z "$compile_only" ]]; then
    flush_bg_step "cargo fmt --check" "$local_static_tmp/fmt" || local_static_bg_rc=$?
    flush_bg_step "legacy naming guard" "$local_static_tmp/legacy_names" || local_static_bg_rc=$?
    flush_bg_step "no #[path] attributes" "$local_static_tmp/no_path_attrs" || local_static_bg_rc=$?
    flush_bg_step "file-size ratchet" "$local_static_tmp/file_size_ratchet" || local_static_bg_rc=$?
    flush_bg_step "visibility ratchet" "$local_static_tmp/visibility_ratchet" || local_static_bg_rc=$?
fi
flush_bg_step "wildcard re-export check" "$local_static_tmp/wildcard_reexports" || local_static_bg_rc=$?
flush_bg_step "python import hygiene check" "$local_static_tmp/python_imports" || local_static_bg_rc=$?
flush_bg_step "CLI mldsa-context cfg guard" "$local_static_tmp/cli_mldsa_cfg" || local_static_bg_rc=$?
flush_bg_step "archive binary allowlist" "$local_static_tmp/archive_bin_allowlist" || local_static_bg_rc=$?
flush_bg_step "test-target hygiene guard" "$local_static_tmp/test_target_hygiene" || local_static_bg_rc=$?
flush_bg_step "locked dependency qualification and build firewall" "$local_static_tmp/firewall" || local_static_bg_rc=$?; flush_bg_step "workspace feature parity" "$local_static_tmp/feature_parity" || local_static_bg_rc=$?
if [[ -z "$compile_only" ]]; then
    flush_bg_step "third-party NOTICE freshness" "$local_static_tmp/third_party_notice" || local_static_bg_rc=$?; flush_bg_step "cargo deny check" "$local_static_tmp/deny" || local_static_bg_rc=$?; flush_bg_step "sidecar cargo deny check" "$local_static_tmp/sidecar_deny" || local_static_bg_rc=$?
fi

if [[ "$local_fg_rc" -ne 0 ]]; then exit "$local_fg_rc"; fi
if [[ "$local_static_bg_rc" -ne 0 ]]; then exit "$local_static_bg_rc"; fi
# The interim build reruns only signature-backend-sensitive tests matching `backend_`
# (issue #20, .kiro/steering/rust-kernel.md) across the 5 --lib and 4 integration crates.
if [[ -z "$compile_only" && -z "${ORD_TEST_NO_FSYNC+x}" ]]; then
    export ORD_TEST_NO_FSYNC=1
fi
if command -v cargo-nextest >/dev/null 2>&1; then
    if [[ -n "$compile_only" ]]; then
        step "cargo nextest run (compile only)" "${nextest[@]}" --workspace ${feature_args[@]+"${feature_args[@]}"}
        step "cargo nextest run (compile only, no default features, lib)" "${nextest[@]}" "${interim_lib[@]}" --lib -E 'test(backend_)'
        step "cargo nextest run (compile only, no default features, integration)" "${nextest[@]}" "${interim_tests[@]}" --test integration --test unit_backend --test backend_integration -E 'test(backend_)'
        step "cargo nextest run (compile only, fault-injection)" "${nextest[@]}" -p pqvcs-cli --features fault-injection --test fault_integration -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env)'
        step "cargo nextest run (compile only, pqvcs-sign https-transport)" "${nextest[@]}" -p pqvcs-sign --features https-transport --lib --test integration
        step "cargo nextest run (compile only, pqvcs-build-firewall provenance)" "${nextest[@]}" -p pqvcs-build-firewall --features provenance --test integration -E 'test(at_c20_provenance) | test(provenance_bounded_reads)'
    else
        # Extra caller-selected features are outside the canonical qualification matrix.
        if [[ ${#feature_args[@]} -gt 0 ]]; then
            e5_adapter_args=(--workspace-build)
            if [[ -n "${CI:-}" ]]; then
                e5_adapter_args+=(--profile ci)
            fi
            e5_exclude=(
                --exclude pqvcs-server-admission
                --exclude pqvcs-server-concealment
                --exclude pqvcs-server-foundation
                --exclude pqvcs-server-governance
                --exclude pqvcs-server-hosted --exclude pqvcs-server-hosted-lifecycle --exclude pqvcs-server-hosted-ops --exclude pqvcs-server-hosted-runtime
                --exclude pqvcs-server-identity
                --exclude pqvcs-server-ops --exclude pqvcs-server-ops-core --exclude pqvcs-server-ops-workflows
                --exclude pqvcs-server-proofs --exclude pqvcs-server-proofs-aux --exclude pqvcs-server-proofs-change --exclude pqvcs-server-proofs-core --exclude pqvcs-server-proofs-custody --exclude pqvcs-server-proofs-witness
                --exclude pqvcs-server-qualification
            )
            step_tests "cargo nextest run (extra features)" "${nextest[@]}" --workspace "${e5_exclude[@]}" ${feature_args[@]+"${feature_args[@]}"}
            step "E5 qualified-test execution comparison" cargo run -q --locked -p pqvcs-e5-test-adapter -- "${e5_adapter_args[@]}" ${feature_args[@]+"${feature_args[@]}"}
            step "cargo test --doc" run_doctests
            # The adapter is the execution lane for the canonical default, backend,
            # fault-injection and production-refusal selectors; running those lanes
            # separately would duplicate the full test matrix.
            step "feature qualification exact-selector execution comparison" cargo run -q --locked -p pqvcs-feature-qualification-adapter --
        else
            e5_evidence_dir="${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}"
            e5_evidence_tmp=""
            if [[ -z "$e5_evidence_dir" ]]; then
                e5_evidence_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
                e5_evidence_tmp="$(mktemp -d "${e5_evidence_tmp_base%/}/ord-e5-evidence-XXXXXX")"
                e5_evidence_dir="$e5_evidence_tmp"
            fi
            # The adapter is the execution lane for the canonical default, backend,
            # fault-injection and production-refusal selectors; reuse its captured
            # DefaultWorkspace streams for E5 verification instead of running the
            # nine pqvcs-server-* suites twice.
            step "feature qualification exact-selector execution comparison" env PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR="$e5_evidence_dir" cargo run -q --locked -p pqvcs-feature-qualification-adapter --
            step "E5 qualified-test execution comparison" cargo run -q --locked -p pqvcs-e5-test-adapter -- --from-evidence "$e5_evidence_dir/default-workspace-list.json" "$e5_evidence_dir/default-workspace-execution.jsonl"
            if [[ -n "$e5_evidence_tmp" ]]; then
                rm -rf "$e5_evidence_tmp"
                e5_evidence_tmp=""
            fi
            step "cargo test --doc" run_doctests
        fi
        step_tests "cargo nextest run (pqvcs-sign https-transport)" "${nextest[@]}" -p pqvcs-sign --features https-transport --lib --test integration
        step_tests "cargo nextest run (pqvcs-build-firewall provenance)" "${nextest[@]}" -p pqvcs-build-firewall --features provenance --test integration -E 'test(at_c20_provenance) | test(provenance_bounded_reads)'
        if [[ -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]]; then
            step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"
        fi
    fi
elif [[ -n "$compile_only" ]]; then
    step "cargo test --no-run" cargo test --locked --no-run --workspace ${feature_args[@]+"${feature_args[@]}"}
    step "cargo test --no-run (no default features, lib)" cargo test --locked --no-run "${interim_lib[@]}" --lib
    step "cargo test --no-run (no default features, integration)" cargo test --locked --no-run "${interim_tests[@]}" --test integration --test unit_backend --test backend_integration
    step "cargo test --no-run (fault-injection)" cargo test --locked --no-run -p pqvcs-cli --features fault-injection --test fault_integration
    step "cargo test --no-run (pqvcs-sign https-transport)" cargo test --locked --no-run -p pqvcs-sign --features https-transport --lib --test integration
    step "cargo test --no-run (pqvcs-build-firewall provenance)" cargo test --locked --no-run -p pqvcs-build-firewall --features provenance --test integration
else
    printf '\033[33m==> cargo-nextest not found; falling back to cargo test\033[0m\n'
    step_tests "cargo test" cargo test --locked --workspace ${feature_args[@]+"${feature_args[@]}"}
    step_tests "cargo test (no default features, lib backend_ tests)" cargo test --locked "${interim_lib[@]}" --lib backend_
    step_tests "cargo test (no default features, integration backend_ tests)" cargo test --locked "${interim_tests[@]}" --test integration --test unit_backend --test backend_integration backend_
    step_tests "cargo test (checkout, bridge and export fault injection)" env -u ORD_TEST_NO_FSYNC cargo test --locked -p pqvcs-cli --features fault-injection --test fault_integration -- prop_checkout_safety backend_prop_git_crash export_fault_env
    step_tests "cargo test (pqvcs-sign https-transport)" cargo test --locked -p pqvcs-sign --features https-transport --lib --test integration
    step_tests "cargo test (pqvcs-build-firewall provenance)" cargo test --locked -p pqvcs-build-firewall --features provenance --test integration -- at_c20_provenance provenance_bounded_reads
fi
if [[ -n "$compile_only" ]]; then
    step "cargo test --doc (compile only)" run_doctests -- --list
    exit 0
fi
local_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
local_tmp="$(mktemp -d "${local_tmp_base%/}/ord-local-tail-XXXXXX")"

local_tail_jobs="$(bg_job_limit)"; export PYTHONDONTWRITEBYTECODE=1; bg_pool_pids=()
bg_pool_launch "$local_tail_jobs" "$local_tmp/automation_tests" "$python" scripts/automation/run_tests.py -j "$local_tail_jobs"
bg_pool_launch "$local_tail_jobs" "$local_tmp/m9_corpus" "$python" -m unittest discover -s docs/m9 -p 'test_*.py'
bg_pool_launch "$local_tail_jobs" "$local_tmp/prototype_audit" "$python" docs/prototypes/prototype_audit.py --json
bg_pool_launch "$local_tail_jobs" "$local_tmp/prototype_audit_tests" "$python" -m unittest docs/prototypes/test_prototype_audit.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/prototype_css_audit_tests" "$python" -m unittest docs/prototypes/test_prototype_css_audit.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/prototype_json_envelope_audit_tests" "$python" -m unittest docs/prototypes/test_prototype_json_envelope_audit.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/cli_contract_audit" "$python" scripts/cli_contract_audit.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/check_fmt_tests" env ORD_CARGO_METADATA_PATH="$local_static_metadata_json" ORD_FMT_PARITY_RECEIPT="$local_static_fmt_receipt" "$python" -m unittest scripts/test_check_fmt.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/static_guard_tests" env ORD_PYTHON_IMPORTS_RECEIPT="$local_static_python_imports_receipt" ORD_WILDCARD_REEXPORTS_RECEIPT="$local_static_wildcard_receipt" "$python" -m unittest scripts/test_check_python_imports.py scripts/test_check_wildcard_reexports.py scripts/test_check_feature_parity.py scripts/test_check_test_target_hygiene.py scripts/test_audit_root_split_tree.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/artifact_schemas" "$python" -m unittest scripts/test_artifact_schemas.py scripts/test_artifact_schemas_batch.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/experiment2" bash scripts/experiment-2/selftest.sh
bg_pool_launch "$local_tail_jobs" "$local_tmp/conformance_m8_binary" run_m8_binary_conformance_suite
bg_pool_launch "$local_tail_jobs" "$local_tmp/conformance_m8_static" run_m8_static_conformance_suites
for suite in m4 m5 m6 m7; do bg_pool_launch "$local_tail_jobs" "$local_tmp/conformance_$suite" "$python" -m unittest discover -s "docs/$suite" -p 'test_*.py'; done
bg_pool_launch "$local_tail_jobs" "$local_tmp/m8_lab" "$python" -m unittest discover -s scripts/m8_lab -p 'test_*.py'
bg_pool_launch "$local_tail_jobs" "$local_tmp/wire_m4" "$python" docs/m4/gen_wire_table.py --check
bg_pool_launch "$local_tail_jobs" "$local_tmp/wire_m7" "$python" docs/m7/gen_wire_table.py --check
bg_pool_launch "$local_tail_jobs" "$local_tmp/cli_docs" "$python" scripts/check-cli-docs-coverage.py
bg_pool_launch "$local_tail_jobs" "$local_tmp/snapshot_drift" "$python" scripts/automation/stitch_snapshot.py check
bg_pool_launch "$local_tail_jobs" "$local_tmp/doc_honesty" "$python" -m unittest discover -s scripts -p 'test_doc_honesty.py'
if [[ "${ORD_PROTOTYPE_BROWSER:-0}" == "1" ]]; then bg_pool_launch "$local_tail_jobs" "$local_tmp/prototype_browser" "$python" docs/prototypes/run_browser_tests.py; fi
bg_pool_wait_all

local_tail_rc=0
flush_bg_step "M4 wire table check" "$local_tmp/wire_m4" || local_tail_rc=$?
flush_bg_step "M7 wire table check" "$local_tmp/wire_m7" || local_tail_rc=$?
for suite in m4 m5 m6 m7; do flush_bg_step "conformance suites (docs/$suite)" "$local_tmp/conformance_$suite" || local_tail_rc=$?; done
flush_bg_step "conformance suites (docs/m8 static)" "$local_tmp/conformance_m8_static" || local_tail_rc=$?
flush_bg_step "conformance suites (docs/m8 binary)" "$local_tmp/conformance_m8_binary" || local_tail_rc=$?
flush_bg_step "CLI user-guide documentation coverage" "$local_tmp/cli_docs" || local_tail_rc=$?
flush_bg_step "M8 lab harness unit tests" "$local_tmp/m8_lab" || local_tail_rc=$?
flush_bg_step "M9 corpus, schema and byte-identical tests" "$local_tmp/m9_corpus" || local_tail_rc=$?
flush_bg_step "automation and snapshot contract tests" "$local_tmp/automation_tests" || local_tail_rc=$?
flush_bg_step "context doc and snapshot drift check" "$local_tmp/snapshot_drift" || local_tail_rc=$?
flush_bg_step "artifact JSON Schema validation" "$local_tmp/artifact_schemas" || local_tail_rc=$?
flush_bg_step "parallel rustfmt helper unit tests" "$local_tmp/check_fmt_tests" || local_tail_rc=$?
flush_bg_step "static guardrail unit tests" "$local_tmp/static_guard_tests" || local_tail_rc=$?
flush_bg_step "documentation honesty check" "$local_tmp/doc_honesty" || local_tail_rc=$?
flush_bg_step "CLI contract audit" "$local_tmp/cli_contract_audit" || local_tail_rc=$?
flush_bg_step "prototype suite audit" "$local_tmp/prototype_audit" || local_tail_rc=$?
flush_bg_step "prototype audit unit tests" "$local_tmp/prototype_audit_tests" || local_tail_rc=$?
flush_bg_step "prototype CSS audit unit tests" "$local_tmp/prototype_css_audit_tests" || local_tail_rc=$?
flush_bg_step "prototype JSON envelope audit unit tests" "$local_tmp/prototype_json_envelope_audit_tests" || local_tail_rc=$?
if [[ "${ORD_PROTOTYPE_BROWSER:-0}" == "1" ]]; then flush_bg_step "prototype browser suites" "$local_tmp/prototype_browser" || local_tail_rc=$?; fi
flush_bg_step "experiment-2 harness self-test" "$local_tmp/experiment2" || local_tail_rc=$?

cleanup_local_run
trap - EXIT INT TERM
if [[ "$local_tail_rc" -ne 0 ]]; then
    exit "$local_tail_rc"
fi
run_onramp_action_tests

printf '\033[32mAll checks passed.\033[0m\n'
