# CI mode dispatchers sourced by scripts/check.sh.

if [[ ( "$ci_mode_count" -gt 0 || -n "${CI:-}" ) && ( -z "$ci_shard" || -z "$archive_file" ) ]]; then
    restore_sparse_registry_config
fi

if [[ -n "$ci_build" ]]; then
    if ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "cargo-nextest is required for --ci-build." >&2
        exit 1
    fi
    if [[ -n "$binaries_metadata_json" ]]; then
        mkdir -p "$(dirname "$binaries_metadata_json")" "$(dirname "$cargo_metadata_json")"
        _write_binaries_metadata() {
            local tmp_path="${binaries_metadata_json}.tmp.$$"
            if [[ -n "$active_units_file" ]]; then
                mkdir -p "$(dirname "$active_units_file")"; local tee_wrapper="$PWD/scripts/cargo-tee-active-units.sh"; local real_cargo="${ORD_REAL_CARGO:-${CARGO:-}}"; [[ -z "$real_cargo" || "$real_cargo" == "$tee_wrapper" ]] && real_cargo="$(command -v cargo)"
                if env CARGO="$tee_wrapper" ORD_REAL_CARGO="$real_cargo" ORD_ACTIVE_UNITS_FILE="$active_units_file" cargo-nextest nextest list --list-type binaries-only --message-format json --locked "${ci_archive_build_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"} > "$tmp_path"; then
                    mv "$tmp_path" "$binaries_metadata_json"
                else rm -f "$tmp_path"; return 1; fi
            else
                if cargo nextest list --list-type binaries-only --message-format json --locked "${ci_archive_build_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"} > "$tmp_path"; then
                    mv "$tmp_path" "$binaries_metadata_json"
                else rm -f "$tmp_path"; return 1; fi
            fi
        }
        _write_cargo_metadata() {
            local tmp_path="${cargo_metadata_json}.tmp.$$"
            if cargo metadata --format-version 1 --locked > "$tmp_path"; then mv "$tmp_path" "$cargo_metadata_json"; else rm -f "$tmp_path"; return 1; fi
        }
        step "cargo nextest list (binaries metadata)" _write_binaries_metadata
        step "cargo metadata (direct packaging)" _write_cargo_metadata
    else
        nextest_zstd_level="${ORD_NEXTEST_ZSTD_LEVEL:-1}"
        if [[ ! "$nextest_zstd_level" =~ ^[0-9]+$ ]] || (( nextest_zstd_level < 1 || nextest_zstd_level > 19 )); then echo "ORD_NEXTEST_ZSTD_LEVEL must be an integer between 1 and 19, got: $nextest_zstd_level" >&2; exit 2; fi
        mkdir -p "$(dirname "$archive_file")"
        if [[ -n "$active_units_file" ]]; then
            mkdir -p "$(dirname "$active_units_file")"; tee_wrapper="$PWD/scripts/cargo-tee-active-units.sh"; real_cargo="${ORD_REAL_CARGO:-${CARGO:-}}"; [[ -z "$real_cargo" || "$real_cargo" == "$tee_wrapper" ]] && real_cargo="$(command -v cargo)"
            step "cargo nextest archive" env CARGO="$tee_wrapper" ORD_REAL_CARGO="$real_cargo" ORD_ACTIVE_UNITS_FILE="$active_units_file" cargo-nextest nextest archive --archive-file "$archive_file" --zstd-level "$nextest_zstd_level" --locked "${ci_archive_build_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}
        else step "cargo nextest archive" cargo nextest archive --archive-file "$archive_file" --zstd-level "$nextest_zstd_level" --locked "${ci_archive_build_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"}; fi
    fi
    if [[ "${ci_archive_pkg_args[0]}" != "--workspace" && ",${ci_packages}," == *",pqvcs-cli,"* ]]; then
        ci_build_target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        if [[ ! -x "${ci_build_target_dir%/}/debug/ord" ]]; then
            if [[ -n "$active_units_file" ]]; then
                record_cargo_json_units "cargo build (pqvcs-cli ord)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-cli --bin ord ${feature_args[@]+"${feature_args[@]}"}
            else
                step "cargo build (pqvcs-cli ord)" cargo build --locked -p pqvcs-cli --bin ord ${feature_args[@]+"${feature_args[@]}"}
            fi
        fi
    fi
    if [[ -n "$test_list_json" ]]; then
        step "cargo nextest list (precomputed default-workspace)" generate_precomputed_test_list "$test_list_json"
    fi
    adapter_build_args=(-p pqvcs-feature-qualification-adapter)
    adapter_build_label="pqvcs-feature-qualification-adapter"
    if [[ "$ci_build_scope_e5" != "false" ]]; then
        adapter_build_args+=(-p pqvcs-e5-test-adapter)
        adapter_build_label+=", pqvcs-e5-test-adapter"
    fi
    if [[ -n "$active_units_file" ]]; then
        record_cargo_json_units "cargo build ($adapter_build_label)" cargo build --locked --message-format=json-render-diagnostics "${adapter_build_args[@]}"
    else
        step "cargo build ($adapter_build_label)" cargo build --locked "${adapter_build_args[@]}"
    fi
    if [[ -n "$firewall_graph_json" ]]; then
        step "generate precomputed firewall graph" "$python" scripts/generate-firewall-graph.py --output "$firewall_graph_json"
    fi
    printf '\033[32mLinux CI build checks passed.\033[0m\n'
    exit 0
fi

if [[ -n "$ci_static" ]]; then
    static_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
    static_tmp="$(mktemp -d "${static_tmp_base%/}/ord-ci-static-XXXXXX")"
    pid_a=""; pid_b=""; pid_onramp_default=""; pid_onramp_strict=""
    cleanup_ci_static() {
        local pid
        for pid in "${pid_a:-}" "${pid_b:-}" "${pid_onramp_default:-}" "${pid_onramp_strict:-}"; do
            [[ -n "$pid" ]] && kill_pid_tree "$pid"
        done
        [[ -n "${static_tmp:-}" ]] && rm -rf "$static_tmp"
    }
    trap cleanup_ci_static EXIT INT TERM

    static_metadata_json="$static_tmp/cargo-metadata.json"
    static_fmt_receipt="$static_tmp/fmt-parity.json"
    static_wildcard_receipt="$static_tmp/wildcard-reexports.json"
    static_python_imports_receipt="$static_tmp/python-imports.json"
    firewall_bin=""; boundary_bin=""; onramp_launched=0; onramp_bash=""; sign_bin="${PQVCS_SIGN_BIN:-}"
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        firewall_bin="${target_dir%/}/debug/pqvcs-build-firewall"; boundary_bin="${target_dir%/}/debug/aws_lc_primitive_boundary"
        run_bg_step "$static_tmp/metadata" generate_static_cargo_metadata "$static_metadata_json"
        prebuild_args=(-p pqvcs-build-firewall --bin pqvcs-build-firewall -p pqvcs-primitive-boundary --bin aws_lc_primitive_boundary)
        if onramp_bash="$(resolve_onramp_bash)"; then
            if [[ -z "$sign_bin" ]]; then prebuild_args+=(-p pqvcs-sign --bin pqvcs-sign); sign_bin="${target_dir%/}/debug/pqvcs-sign"; fi
        else
            onramp_bash=""
        fi
        if [[ -n "$active_units_file" ]]; then
            record_cargo_json_units "cargo build (static pre-build)" cargo build --locked --message-format=json-render-diagnostics "${prebuild_args[@]}"
        else
            step "cargo build (static pre-build)" cargo build --locked -q "${prebuild_args[@]}"
        fi

        # Worker A: unified formatting + 1-to-1 discovery parity and cargo-deny policy checks
        # (do not lock target/ or package cache).
        (
            run_bg_step "$static_tmp/fmt" run_after_bg_step "$static_tmp/metadata.rc" "$$" "$python" scripts/check_fmt.py --metadata-path "$static_metadata_json" --verify-parity --parity-receipt "$static_fmt_receipt"
            run_bg_step "$static_tmp/deny" run_after_bg_step "$static_tmp/metadata.rc" "$$" run_cargo_deny "$static_metadata_json"
        ) &
        pid_a=$!

        if [[ -n "$onramp_bash" ]]; then
            (run_bg_step "$static_tmp/onramp_default" env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh default) & pid_onramp_default=$!
            (run_bg_step "$static_tmp/onramp_strict" env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh strict) & pid_onramp_strict=$!
            onramp_launched=1
        fi
    else
        printf '\033[36m==> Rust static checks (skipped; --scope-linux-rust false)\033[0m\n'
    fi

    # Worker B: prebuilt firewall binary, Python suites, and experiment-2 selftest.
    # Run independent checks concurrently with a bounded worker pool (longest first
    # to avoid straggler tails) while flushing logs in exact deterministic order below.
    # During Rust Clippy Pass 1, cap Worker B to 1 slot (configurable via
    # ORD_WORKER_B_CLIPPY_JOBS) so foreground Clippy gets priority CPU access, then
    # lift the cap to full bg_job_limit() as soon as Pass 1 completes.
    worker_b_jobs="$(bg_job_limit)"
    clippy_pass1_done=""
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        clippy_pass1_done="$static_tmp/clippy_pass1.done"
    fi
    (
        export PYTHONDONTWRITEBYTECODE=1
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
            export ORD_CARGO_METADATA_PATH="$static_metadata_json"
            export ORD_FMT_PARITY_RECEIPT="$static_fmt_receipt"
            export ORD_FMT_PARITY_RC_PATH="$static_tmp/fmt.rc"
            BG_POOL_CAP_UNTIL_FILE="$clippy_pass1_done"
            BG_POOL_CAP_JOBS="${ORD_WORKER_B_CLIPPY_JOBS:-1}"
        fi
        export ORD_WILDCARD_REEXPORTS_RECEIPT="$static_wildcard_receipt"
        export ORD_WILDCARD_REEXPORTS_RC_PATH="$static_tmp/wildcard_reexports.rc"
        export ORD_PYTHON_IMPORTS_RECEIPT="$static_python_imports_receipt"
        export ORD_PYTHON_IMPORTS_RC_PATH="$static_tmp/python_imports.rc"
        bg_pool_pids=()
        trap bg_pool_cleanup EXIT INT TERM
        bg_pool_launch "$worker_b_jobs" "$static_tmp/prototype_audit_tests" "$python" -m unittest docs/prototypes/test_prototype_audit.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/visibility_ratchet" "$python" scripts/check-visibility-ratchet.py --check-slack
        bg_pool_launch "$worker_b_jobs" "$static_tmp/python_imports" "$python" scripts/check-python-imports.py --receipt-path "$static_python_imports_receipt"
        bg_pool_launch "$worker_b_jobs" "$static_tmp/wildcard_reexports" "$python" scripts/check-wildcard-reexports.py --receipt-path "$static_wildcard_receipt"
        bg_pool_launch "$worker_b_jobs" "$static_tmp/prototype_audit" "$python" docs/prototypes/prototype_audit.py --json
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
            bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m4" env PQVCS_PRIMITIVE_BOUNDARY="${PQVCS_PRIMITIVE_BOUNDARY:-$boundary_bin}" "$python" -m unittest discover -s docs/m4 -p 'test_*.py'
            bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m7" "$python" -m unittest discover -s docs/m7 -p 'test_*.py'
            bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m8_static" run_after_bg_step "$static_tmp/metadata.rc" "$$" run_m8_static_conformance_suites
        fi
        bg_pool_launch "$worker_b_jobs" "$static_tmp/m9_corpus" "$python" -m unittest discover -s docs/m9 -p 'test_*.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/artifact_schemas" "$python" -m unittest scripts/test_artifact_schemas.py scripts/test_artifact_schemas_batch.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/experiment2" bash scripts/experiment-2/selftest.sh
        bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m5" "$python" -m unittest discover -s docs/m5 -p 'test_*.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/conformance_m6" "$python" -m unittest discover -s docs/m6 -p 'test_*.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/legacy_names" "$python" scripts/naming-guard.py --strict-baseline
        bg_pool_launch "$worker_b_jobs" "$static_tmp/file_size_ratchet" "$python" scripts/check-file-size-ratchet.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/cli_mldsa_cfg" "$python" scripts/check-cli-mldsa-cfg.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/no_path_attrs" "$python" scripts/check-no-path-attrs.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/archive_bin_allowlist" "$python" scripts/check-archive-bin-allowlist.py
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then bg_pool_launch "$worker_b_jobs" "$static_tmp/firewall" run_after_bg_step "$static_tmp/metadata.rc" "$$" "$firewall_bin" --metadata-path "$static_metadata_json" .; bg_pool_launch "$worker_b_jobs" "$static_tmp/feature_parity" run_after_bg_step "$static_tmp/metadata.rc" "$$" "$python" scripts/check-feature-parity.py --metadata-path "$static_metadata_json"; bg_pool_launch "$worker_b_jobs" "$static_tmp/third_party_notice" "$python" scripts/update-third-party-notice.py --check; fi
        bg_pool_launch "$worker_b_jobs" "$static_tmp/wire_m4" "$python" docs/m4/gen_wire_table.py --check
        bg_pool_launch "$worker_b_jobs" "$static_tmp/wire_m7" "$python" docs/m7/gen_wire_table.py --check
        bg_pool_launch "$worker_b_jobs" "$static_tmp/cli_docs" "$python" scripts/check-cli-docs-coverage.py
        bg_pool_launch "$worker_b_jobs" "$static_tmp/snapshot_drift" "$python" scripts/automation/stitch_snapshot.py check
        bg_pool_launch "$worker_b_jobs" "$static_tmp/doc_honesty" "$python" -m unittest discover -s scripts -p 'test_doc_honesty.py'
        bg_pool_launch "$worker_b_jobs" "$static_tmp/static_guard_tests" "$python" -m unittest scripts/test_check_python_imports.py scripts/test_check_wildcard_reexports.py scripts/test_check_feature_parity.py
        if [[ "$ci_static_scope_linux_rust" != "false" ]]; then bg_pool_launch "$worker_b_jobs" "$static_tmp/check_fmt_tests" run_after_bg_step "$static_tmp/metadata.rc" "$$" "$python" -m unittest scripts/test_check_fmt.py; fi
        bg_pool_wait_all
        trap - EXIT INT TERM
    ) &
    pid_b=$!

    fg_rc=0
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        ci_static_clippy_pkg_args=(--workspace)
        if [[ "$ci_static_scope_clippy_packages" != "workspace" && "$ci_static_scope_clippy_packages" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ ]]; then
            IFS=',' read -r -a _raw_clippy_pkgs <<< "$ci_static_scope_clippy_packages"
            ci_static_clippy_pkg_args=()
            for _pkg in "${_raw_clippy_pkgs[@]}"; do ci_static_clippy_pkg_args+=(-p "$_pkg"); done
        fi

        record_cargo_json_units_rc "cargo clippy" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked "${ci_static_clippy_pkg_args[@]}" --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
        [[ -n "$clippy_pass1_done" ]] && : > "$clippy_pass1_done"
        # Secondary feature passes lint targets affected by each feature config (fault-injection,
        # --no-default-features on mldsa-context-gated crates, pqvcs-sign https-transport, and
        # pqvcs-build-firewall provenance); omitted or invalid scope flags fail closed to enabled.
        if [[ "$fg_rc" -eq 0 ]]; then
            if [[ "$ci_static_scope_fault" != "false" ]]; then
                record_cargo_json_units_rc "cargo clippy (fault-injection)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
            else
                printf '\033[36m==> cargo clippy (fault-injection) (skipped; outside fault closure)\033[0m\n'
            fi
        fi
        if [[ "$fg_rc" -eq 0 ]]; then
            if [[ "$ci_static_scope_no_default" != "false" ]]; then
                record_cargo_json_units_rc "cargo clippy (no default features)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
            else
                printf '\033[36m==> cargo clippy (no default features) (skipped; outside no_default closure)\033[0m\n'
            fi
        fi
        if [[ "$fg_rc" -eq 0 ]]; then
            if [[ "$ci_static_scope_sign_https" != "false" ]]; then record_cargo_json_units_rc "cargo clippy (pqvcs-sign https-transport)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
            else printf '\033[36m==> cargo clippy (pqvcs-sign https-transport) (skipped; outside sign_https closure)\033[0m\n'; fi
        fi
        if [[ "$fg_rc" -eq 0 ]]; then
            if [[ "$ci_static_scope_firewall_provenance" != "false" ]]; then record_cargo_json_units_rc "cargo clippy (pqvcs-build-firewall provenance)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-build-firewall --all-targets --features provenance ${clippy_message_format_args[@]+"${clippy_message_format_args[@]}"} -- -D warnings || fg_rc=$?
            else printf '\033[36m==> cargo clippy (pqvcs-build-firewall provenance) (skipped; outside firewall_provenance closure)\033[0m\n'; fi
        fi

        if [[ "$fg_rc" -eq 0 ]]; then if [[ "${ci_static_clippy_pkg_args[0]}" == "--workspace" ]]; then run_adapter_lib_tests_rc || fg_rc=$?; else _adapter_pkgs=(); for _pkg in pqvcs-e5-test-adapter pqvcs-feature-qualification-adapter; do [[ ",${ci_static_scope_clippy_packages}," == *",${_pkg},"* ]] && _adapter_pkgs+=("$_pkg"); done; if (( ${#_adapter_pkgs[@]} > 0 )); then run_adapter_lib_tests_rc "${_adapter_pkgs[@]}" || fg_rc=$?; else printf '\033[36m==> cargo test (adapter crates) (skipped; outside clippy closure)\033[0m\n'; fi; fi; fi
        if [[ "$fg_rc" -eq 0 ]]; then if [[ "$ci_static_scope_firewall_provenance" != "false" ]]; then run_firewall_provenance_tests_rc || fg_rc=$?; else printf '\033[36m==> cargo test (pqvcs-build-firewall provenance) (skipped; outside firewall_provenance closure)\033[0m\n'; fi; fi
    fi

    if [[ -n "$pid_a" ]]; then wait "$pid_a" || true; pid_a=""; fi
    wait "$pid_b" || true; pid_b=""
    if [[ "$onramp_launched" -eq 1 ]]; then wait "$pid_onramp_default" || true; wait "$pid_onramp_strict" || true; pid_onramp_default=""; pid_onramp_strict=""; fi

    bg_rc=0
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        flush_bg_step "cargo metadata (shared static graph)" "$static_tmp/metadata" || bg_rc=$?
        flush_bg_step "cargo fmt --check" "$static_tmp/fmt" || bg_rc=$?
    fi
    flush_bg_step "legacy naming guard" "$static_tmp/legacy_names" || bg_rc=$?
    flush_bg_step "no #[path] attributes" "$static_tmp/no_path_attrs" || bg_rc=$?
    flush_bg_step "wildcard re-export check" "$static_tmp/wildcard_reexports" || bg_rc=$?
    flush_bg_step "python import hygiene check" "$static_tmp/python_imports" || bg_rc=$?
    flush_bg_step "CLI mldsa-context cfg guard" "$static_tmp/cli_mldsa_cfg" || bg_rc=$?
    flush_bg_step "archive binary allowlist" "$static_tmp/archive_bin_allowlist" || bg_rc=$?
    flush_bg_step "file-size ratchet" "$static_tmp/file_size_ratchet" || bg_rc=$?
    flush_bg_step "visibility ratchet" "$static_tmp/visibility_ratchet" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "locked dependency qualification and build firewall" "$static_tmp/firewall" || bg_rc=$?; flush_bg_step "workspace feature parity" "$static_tmp/feature_parity" || bg_rc=$?; flush_bg_step "third-party NOTICE freshness" "$static_tmp/third_party_notice" || bg_rc=$?; fi
    flush_bg_step "M4 wire table check" "$static_tmp/wire_m4" || bg_rc=$?
    flush_bg_step "M7 wire table check" "$static_tmp/wire_m7" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "conformance suites (docs/m4)" "$static_tmp/conformance_m4" || bg_rc=$?; fi
    flush_bg_step "conformance suites (docs/m5)" "$static_tmp/conformance_m5" || bg_rc=$?
    flush_bg_step "conformance suites (docs/m6)" "$static_tmp/conformance_m6" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then
        flush_bg_step "conformance suites (docs/m7)" "$static_tmp/conformance_m7" || bg_rc=$?
        flush_bg_step "conformance suites (docs/m8 static)" "$static_tmp/conformance_m8_static" || bg_rc=$?
    fi
    flush_bg_step "CLI user-guide documentation coverage" "$static_tmp/cli_docs" || bg_rc=$?
    flush_bg_step "M9 corpus, schema and byte-identical tests" "$static_tmp/m9_corpus" || bg_rc=$?
    flush_bg_step "context doc and snapshot drift check" "$static_tmp/snapshot_drift" || bg_rc=$?
    flush_bg_step "artifact JSON Schema validation" "$static_tmp/artifact_schemas" || bg_rc=$?
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "parallel rustfmt helper unit tests" "$static_tmp/check_fmt_tests" || bg_rc=$?; fi
    flush_bg_step "static guardrail unit tests" "$static_tmp/static_guard_tests" || bg_rc=$?
    flush_bg_step "documentation honesty check" "$static_tmp/doc_honesty" || bg_rc=$?
    flush_bg_step "prototype suite audit" "$static_tmp/prototype_audit" || bg_rc=$?
    flush_bg_step "prototype audit unit tests" "$static_tmp/prototype_audit_tests" || bg_rc=$?
    flush_bg_step "experiment-2 harness self-test" "$static_tmp/experiment2" || bg_rc=$?
    if [[ "$onramp_launched" -eq 1 ]]; then
        flush_bg_step "signing action tests (default profile)" "$static_tmp/onramp_default" || bg_rc=$?
        flush_bg_step "signing action tests (strict profile)" "$static_tmp/onramp_strict" || bg_rc=$?
    fi
    if [[ "$ci_static_scope_linux_rust" != "false" ]]; then flush_bg_step "cargo deny check" "$static_tmp/deny" || bg_rc=$?; fi

    if [[ "$fg_rc" -ne 0 ]]; then exit "$fg_rc"; fi
    if [[ "$bg_rc" -ne 0 ]]; then exit "$bg_rc"; fi
    printf '\033[32mLinux CI static checks passed.\033[0m\n'
    exit 0
fi

if [[ -n "$ci_doctests" ]]; then
    step "cargo test --doc" run_doctests
    printf '\033[32mLinux CI doctests passed.\033[0m\n'
    exit 0
fi
if [[ -n "$ci_lane" || -n "$ci_shard" ]] && [[ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] && [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)" != "0" ]] && command -v sudo >/dev/null 2>&1; then sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0 >/dev/null 2>&1 || true; fi
if [[ -n "$ci_lane" ]]; then
    if ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "cargo-nextest is required for --ci-lane." >&2
        exit 1
    fi
    if [[ "$ci_lane" == "E5" ]]; then
        e5_adapter_args=()
        if [[ -n "${CI:-}" ]]; then
            e5_adapter_args+=(--profile ci)
        fi
        if [[ ${#feature_args[@]} -eq 0 ]]; then
            e5_adapter_args+=(--e5-only)
        fi
        if [[ -n "$archive_file" ]]; then
            if [[ ! -f "$archive_file" ]]; then
                echo "Nextest archive not found: $archive_file" >&2
                exit 1
            fi
            extract_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
            extract_dir="$(mktemp -d "${extract_base%/}/nextest-extract-XXXXXX")"
            trap 'rm -rf "$extract_dir"' EXIT
            step "E5 qualified-test execution comparison" run_e5_test_adapter ${e5_adapter_args[@]+"${e5_adapter_args[@]}"} --archive-file "$archive_file" --extract-to "$extract_dir"
            extracted_ord_bin="${ORD_M8_REPLAY_BIN:-$extract_dir/target/debug/ord}"
            if [[ ! -x "$extracted_ord_bin" ]]; then
                echo "Extracted ord binary not found or not executable: $extracted_ord_bin" >&2
                exit 1
            fi
            ORD_M8_REPLAY_BIN="$extracted_ord_bin" run_binary_conformance_suites
        else
            step "E5 qualified-test execution comparison" run_e5_test_adapter ${e5_adapter_args[@]+"${e5_adapter_args[@]}"} ${feature_args[@]+"${feature_args[@]}"}
            if [[ -n "$active_units_file" ]]; then
                if [[ -z "${PQVCS_E5_TEST_ADAPTER_BIN:-}" ]]; then
                    record_cargo_json_units "record active Cargo units (E5 adapter)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-e5-test-adapter
                fi
                record_cargo_json_units "record active Cargo units (E5)" cargo test --locked --no-run --message-format=json-render-diagnostics -p pqvcs-server-admission -p pqvcs-server-concealment -p pqvcs-server-foundation -p pqvcs-server-governance -p pqvcs-server-hosted-lifecycle -p pqvcs-server-hosted-ops -p pqvcs-server-hosted-runtime -p pqvcs-server-identity -p pqvcs-server-ops-core -p pqvcs-server-ops-workflows -p pqvcs-server-proofs-aux -p pqvcs-server-proofs-change -p pqvcs-server-proofs-core -p pqvcs-server-proofs-custody -p pqvcs-server-proofs-witness -p pqvcs-server-qualification ${feature_args[@]+"${feature_args[@]}"}
            fi
            run_binary_conformance_suites
        fi
    elif [[ "$ci_lane" == "ProductionRefusals" ]]; then
        target_evidence_dir="${evidence_dir:-${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}}"
        if [[ -z "$target_evidence_dir" ]]; then echo "--ci-lane ProductionRefusals requires --evidence-dir <dir> or PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR." >&2; exit 2; fi
        test_list_args=()
        if [[ -n "$test_list_json" ]]; then
            [[ -f "$test_list_json" ]] || { echo "Precomputed nextest list not found: $test_list_json" >&2; exit 1; }
            test_list_args=(--test-list-json "$test_list_json")
        fi
        archive_args=()
        if [[ -n "$archive_file" ]]; then
            [[ -f "$archive_file" ]] || { echo "Nextest archive not found: $archive_file" >&2; exit 1; }
            extract_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
            extract_dir="$(mktemp -d "${extract_base%/}/nextest-extract-XXXXXX")"
            trap 'rm -rf "$extract_dir"' EXIT
            archive_args=(--archive-file "$archive_file" --extract-to "$extract_dir")
        fi
        step "feature qualification lane (ProductionRefusals)" run_qualification_adapter --lane ProductionRefusals ${archive_args[@]+"${archive_args[@]}"} ${test_list_args[@]+"${test_list_args[@]}"} --write-evidence "$target_evidence_dir"
        if [[ -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]]; then step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"; fi
    else
        target_evidence_dir="${evidence_dir:-${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}}"
        if [[ -z "$target_evidence_dir" ]]; then
            echo "--ci-lane $ci_lane requires --evidence-dir <dir> or PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR." >&2
            exit 2
        fi
        step "feature qualification lane ($ci_lane)" run_qualification_adapter --lane "$ci_lane" --write-evidence "$target_evidence_dir"
        if [[ -n "$active_units_file" ]]; then
            if [[ -z "${PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN:-}" ]]; then
                record_cargo_json_units "record active Cargo units (qualification adapter)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-feature-qualification-adapter
            fi
            if [[ "$ci_lane" == "NoDefaultBackend" ]]; then
                record_cargo_json_units "record active Cargo units (no default features, lib)" cargo test --locked --no-run --message-format=json-render-diagnostics "${interim_lib[@]}" --lib
                record_cargo_json_units "record active Cargo units (no default features, integration)" cargo test --locked --no-run --message-format=json-render-diagnostics "${interim_tests[@]}" --test integration --test unit_backend --test backend_integration
            elif [[ "$ci_lane" == "FaultInjection" ]]; then
                record_cargo_json_units "record active Cargo units (fault injection)" cargo test --locked --no-run --message-format=json-render-diagnostics -p pqvcs-cli --features fault-injection --test fault_integration
            fi
        fi
    fi
    printf '\033[32mLinux CI lane %s checks passed.\033[0m\n' "$ci_lane"
    exit 0
fi

if [[ -n "$ci_shard" ]]; then
    if ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "cargo-nextest is required for --ci-shard." >&2
        exit 1
    fi
    target_evidence_dir="${evidence_dir:-${PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR:-}}"
    if [[ -z "$target_evidence_dir" ]]; then
        echo "--ci-shard requires --evidence-dir <dir> or PQVCS_FEATURE_QUALIFICATION_EVIDENCE_DIR." >&2
        exit 2
    fi
    extract_dir=""
    if [[ -n "$archive_file" ]]; then
        if [[ ! -f "$archive_file" ]]; then
            echo "Nextest archive not found: $archive_file" >&2
            exit 1
        fi
        extract_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
        extract_dir="$(mktemp -d "${extract_base%/}/nextest-extract-XXXXXX")"
        trap 'rm -rf "$extract_dir"' EXIT
    fi
    if [[ -n "$firewall_graph_json" ]]; then
        if [[ ! -f "$firewall_graph_json" ]]; then
            echo "Precomputed firewall graph not found: $firewall_graph_json" >&2
            exit 1
        fi
        export PQVCS_FIREWALL_PRECOMPUTED_GRAPH="$firewall_graph_json"
    fi
    if [[ -n "$archive_file" && -n "${PQVCS_FIREWALL_PRECOMPUTED_GRAPH:-}" ]]; then
        if [[ ! -f "$PQVCS_FIREWALL_PRECOMPUTED_GRAPH" ]]; then
            echo "Precomputed firewall graph not found: $PQVCS_FIREWALL_PRECOMPUTED_GRAPH" >&2
            exit 1
        fi
        printf '\033[36m==> shard %s/2 using precomputed firewall graph; skipping offline cargo metadata check\033[0m\n' "$ci_shard"
    else
        # Offline AT-C20 firewall tests read the full locked crate graph when no
        # precomputed firewall graph is supplied. Probe offline metadata first
        # so warm shard caches skip fetching.
        if cargo metadata --format-version 1 --locked --all-features --offline >/dev/null 2>&1; then
            printf '\033[36m==> offline cargo metadata cache warm; skipping cargo fetch\033[0m\n'
        else
            step "fetch locked dependencies for offline tests" cargo fetch --locked
        fi
    fi
    test_list_args=()
    if [[ -n "$test_list_json" ]]; then
        if [[ ! -f "$test_list_json" ]]; then
            echo "Precomputed nextest list not found: $test_list_json" >&2
            exit 1
        fi
        test_list_args=(--test-list-json "$test_list_json")
    fi
    shard_weights_file="${ORD_LINUX_SHARD_WEIGHTS_FILE:-.config/linux-shard-weights.json}"
    shard_weights_args=(--shard-weights "$shard_weights_file")
    if [[ -n "$archive_file" ]]; then
        step "feature qualification lane (DefaultWorkspace shard ${ci_shard}/${ci_shard_count})" run_qualification_adapter --lane DefaultWorkspace --archive-file "$archive_file" --extract-to "$extract_dir" ${test_list_args[@]+"${test_list_args[@]}"} --partition "weighted:${ci_shard}/${ci_shard_count}" "${shard_weights_args[@]}" --write-evidence "$target_evidence_dir"
    else
        step "feature qualification lane (DefaultWorkspace shard ${ci_shard}/${ci_shard_count})" run_qualification_adapter --lane DefaultWorkspace ${test_list_args[@]+"${test_list_args[@]}"} --partition "weighted:${ci_shard}/${ci_shard_count}" "${shard_weights_args[@]}" --write-evidence "$target_evidence_dir"
    fi
    if [[ "$ci_shard" == "1" ]]; then
        run_production_refusals=1
        if [[ "$ci_packages" != "workspace" && "$ci_packages" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ ]]; then
            for _refusal_pkg in pqvcs-kernel pqvcs-build-firewall pqvcs-server-governance pqvcs-server-sim; do [[ ",${ci_packages}," == *",${_refusal_pkg},"* ]] || { run_production_refusals=0; break; }; done
        fi
        if [[ "$run_production_refusals" -eq 1 ]]; then
            refusal_archive_args=(); refusals_extract_dir=""
            if [[ -n "$refusals_archive_file" ]]; then
                [[ ! -f "$refusals_archive_file" ]] && { echo "ProductionRefusals nextest archive not found: $refusals_archive_file" >&2; exit 1; }
                refusals_extract_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/nextest-refusals-extract-XXXXXX")"; trap 'rm -rf "${extract_dir:-}" "${refusals_extract_dir:-}"' EXIT
                refusal_archive_args=(--archive-file "$refusals_archive_file" --extract-to "$refusals_extract_dir")
            elif [[ -n "$archive_file" ]]; then refusal_archive_args=(--extracted-archive-dir "$extract_dir"); fi
            step "feature qualification lane (ProductionRefusals)" run_qualification_adapter --lane ProductionRefusals ${refusal_archive_args[@]+"${refusal_archive_args[@]}"} ${test_list_args[@]+"${test_list_args[@]}"} --write-evidence "$target_evidence_dir"
            [[ -n "${EVIDENCE_GATE_ARTIFACTS:-}" ]] && step "evidence-only gate artifact validation" bash scripts/evidence-gate.sh "$EVIDENCE_GATE_ARTIFACTS"
        else printf '\033[36m==> feature qualification lane (ProductionRefusals) (skipped; outside scoped package closure)\033[0m\n'
        fi
    fi
    printf '\033[32mLinux CI shard %s/%s checks passed.\033[0m\n' "$ci_shard" "$ci_shard_count"
    exit 0
fi

if (( ${#worker_tests[@]} )); then
    worker_scoped=0
    worker_run_firewall=1
    worker_run_clippy=1
    worker_clippy_fault=1
    worker_clippy_no_default=1
    worker_existing_files=()
    worker_wildcard_files=()
    worker_clippy_pkg_args=()
    if [[ -n "$worker_changed_files_file" && -f "$worker_changed_files_file" && -r "$worker_changed_files_file" ]]; then
        worker_plan_args=(); [[ "${ORD_WORKER_CHECK_WORKFLOW_SCOPED:-0}" == "1" ]] && worker_plan_args+=(--check-workflow-scoped); [[ "${ORD_WORKER_CARGO_LOCK_INTERNAL_ONLY:-0}" == "1" && -n "${ORD_WORKER_CARGO_LOCK_CRATES:-}" ]] && worker_plan_args+=(--cargo-lock-internal-only --cargo-lock-crates "${ORD_WORKER_CARGO_LOCK_CRATES}")
        if worker_plan_out="$("$python" scripts/ci-scope-graph.py --repo-root . --worker-plan ${worker_plan_args[@]+"${worker_plan_args[@]}"} < "$worker_changed_files_file" 2>/dev/null | tr -d '\r')"; then
            scope_fault=""; scope_no_default=""; worker_fail_closed=1
            plan_run_clippy=""; plan_clippy_fault=""; plan_clippy_no_default=""
            while IFS= read -r plan_line; do
                case "$plan_line" in
                    fault=true|fault=false) scope_fault="${plan_line#fault=}" ;;
                    no_default=true|no_default=false) scope_no_default="${plan_line#no_default=}" ;;
                    FAIL_CLOSED=0|FAIL_CLOSED=1) worker_fail_closed="${plan_line#FAIL_CLOSED=}" ;;
                    RUN_CLIPPY=0|RUN_CLIPPY=1) plan_run_clippy="${plan_line#RUN_CLIPPY=}" ;;
                    CLIPPY_FAULT=0|CLIPPY_FAULT=1) plan_clippy_fault="${plan_line#CLIPPY_FAULT=}" ;;
                    CLIPPY_NO_DEFAULT=0|CLIPPY_NO_DEFAULT=1) plan_clippy_no_default="${plan_line#CLIPPY_NO_DEFAULT=}" ;;
                    CLIPPY_CRATE=*) worker_clippy_pkg_args+=(-p "${plan_line#CLIPPY_CRATE=}") ;;
                    EXISTING=*) worker_existing_files+=("${plan_line#EXISTING=}") ;;
                    WILDCARD=*) worker_wildcard_files+=("${plan_line#WILDCARD=}") ;;
                esac
            done <<< "$worker_plan_out"

            if [[ -n "$scope_fault" && -n "$scope_no_default" && "$worker_fail_closed" -eq 0 ]]; then
                worker_scoped=1
                worker_run_clippy="${plan_run_clippy:-1}"
                if [[ -n "$plan_clippy_fault" ]]; then worker_clippy_fault="$plan_clippy_fault"; elif [[ "$scope_fault" == "true" ]]; then worker_clippy_fault=1; else worker_clippy_fault=0; fi
                worker_clippy_no_default="${plan_clippy_no_default:-1}"
                if [[ "$worker_run_clippy" -eq 0 ]]; then worker_clippy_fault=0; worker_clippy_no_default=0; fi
                if [[ "${ORD_WORKER_NEEDS_DEPS:-1}" == "0" ]]; then worker_run_firewall=0; else worker_run_firewall=1; fi
            fi
        fi
    fi

    worker_skip_naming_guard=0; [[ "${ORD_WORKER_SKIP_NAMING_GUARD:-0}" == "1" ]] && worker_skip_naming_guard=1

    worker_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
    worker_tmp="$(mktemp -d "${worker_tmp_base%/}/ord-worker-static-XXXXXX")"
    worker_bg_pid=""
    cleanup_worker_static() {
        local pid
        for pid in "${worker_bg_pid:-}"; do
            [[ -n "$pid" ]] && kill_pid_tree "$pid"
        done
        worker_bg_pid=""
        if [[ -n "${worker_tmp:-}" ]]; then
            rm -rf "$worker_tmp"
            worker_tmp=""
        fi
    }
    trap cleanup_worker_static EXIT
    trap 'cleanup_worker_static; exit 130' INT
    trap 'cleanup_worker_static; exit 143' TERM

    worker_run_static=1
    worker_run_wildcard=1
    if [[ "$worker_scoped" -eq 1 && ${#worker_existing_files[@]} -eq 0 ]]; then
        printf '\033[36m==> static checks (skipped; no existing changed files)\033[0m\n'
        worker_run_static=0
        worker_run_wildcard=0
    elif [[ "$worker_scoped" -eq 1 && ${#worker_wildcard_files[@]} -eq 0 ]]; then
        worker_run_wildcard=0
    fi

    worker_firewall_bin=""
    worker_metadata_json=""
    if [[ "$worker_run_firewall" -eq 1 ]]; then
        target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        worker_firewall_bin="${target_dir%/}/debug/pqvcs-build-firewall"
        worker_metadata_json="$worker_tmp/cargo-metadata.json"
        run_bg_step --direct "$worker_tmp/metadata" generate_static_cargo_metadata "$worker_metadata_json"
        worker_metadata_rc=0
        flush_bg_step "cargo metadata (shared static graph)" "$worker_tmp/metadata" || worker_metadata_rc=$?
        if [[ "$worker_metadata_rc" -ne 0 ]]; then
            exit "$worker_metadata_rc"
        fi
        step "cargo build (pqvcs-build-firewall)" cargo build --locked -q -p pqvcs-build-firewall
    else
        printf '\033[36m==> locked dependency qualification and build firewall (skipped; no dependency or manifest changes)\033[0m\n'
    fi

    worker_has_bg=0
    if [[ "$worker_run_static" -eq 1 || "$worker_run_firewall" -eq 1 ]]; then
        worker_has_bg=1
        worker_bg_jobs="$(bg_job_limit)"
        (
            export PYTHONDONTWRITEBYTECODE=1
            bg_pool_pids=()
            trap bg_pool_cleanup EXIT INT TERM
            if [[ "$worker_run_static" -eq 1 ]]; then
                worker_static_args=()
                worker_wildcard_args=()
                if [[ "$worker_scoped" -eq 1 ]]; then
                    worker_static_args=("${worker_existing_files[@]}")
                    worker_wildcard_args=("${worker_wildcard_files[@]}")
                fi
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/visibility_ratchet" "$python" scripts/check-visibility-ratchet.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/fmt" "$python" scripts/check_fmt.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                [[ "$worker_run_wildcard" -eq 1 ]] && bg_pool_launch "$worker_bg_jobs" "$worker_tmp/wildcard_reexports" "$python" scripts/check-wildcard-reexports.py ${worker_wildcard_args[@]+"${worker_wildcard_args[@]}"}
                [[ "$worker_skip_naming_guard" -eq 0 ]] && bg_pool_launch "$worker_bg_jobs" "$worker_tmp/legacy_names" "$python" scripts/naming-guard.py --strict-baseline ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/file_size_ratchet" "$python" scripts/check-file-size-ratchet.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/cli_mldsa_cfg" "$python" scripts/check-cli-mldsa-cfg.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/no_path_attrs" "$python" scripts/check-no-path-attrs.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/archive_bin_allowlist" "$python" scripts/check-archive-bin-allowlist.py ${worker_static_args[@]+"${worker_static_args[@]}"}
            fi
            if [[ "$worker_run_firewall" -eq 1 ]]; then
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/firewall" "$worker_firewall_bin" --metadata-path "$worker_metadata_json" .
            fi
            bg_pool_wait_all
            trap - EXIT INT TERM
        ) &
        worker_bg_pid=$!
    fi

    worker_fg_rc=0
    if [[ "$worker_scoped" -eq 1 && "$worker_run_clippy" -eq 0 ]]; then
        printf '\033[36m==> cargo clippy (skipped; no compile-affecting Rust changes)\033[0m\n'
        printf '\033[36m==> cargo clippy (fault-injection) (skipped; no compile-affecting Rust changes)\033[0m\n'
        printf '\033[36m==> cargo clippy (no default features) (skipped; no compile-affecting Rust changes)\033[0m\n'
        printf '\033[36m==> cargo clippy (pqvcs-sign https-transport) (skipped; no compile-affecting Rust changes)\033[0m\n'
    else
        if [[ "$worker_scoped" -eq 1 && ${#worker_clippy_pkg_args[@]} -gt 0 ]]; then
            step_rc "cargo clippy" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked "${worker_clippy_pkg_args[@]}" --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} -- -D warnings || worker_fg_rc=$?
        else
            step_rc "cargo clippy" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked --workspace --lib --bins --tests --examples ${feature_args[@]+"${feature_args[@]}"} -- -D warnings || worker_fg_rc=$?
        fi

        if [[ "$worker_fg_rc" -eq 0 ]]; then
            if [[ "$worker_clippy_fault" -eq 1 ]]; then
                step_rc "cargo clippy (fault-injection)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-cli-wc -p pqvcs-cli-git -p pqvcs-cli --lib --test fault_integration --features fault-injection -- -D warnings || worker_fg_rc=$?
            else
                printf '\033[36m==> cargo clippy (fault-injection) (skipped; outside fault closure)\033[0m\n'
            fi
        fi

        if [[ "$worker_fg_rc" -eq 0 ]]; then
            if [[ "$worker_clippy_no_default" -eq 1 ]]; then
                step_rc "cargo clippy (no default features)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore --no-default-features --lib --bin pqvcs-sign --test integration --test unit_backend --test unit_core -- -D warnings || worker_fg_rc=$?
                [[ "$worker_fg_rc" -eq 0 ]] && { step_rc "cargo clippy (pqvcs-sign https-transport)" env RUSTC_WRAPPER="" CARGO_BUILD_RUSTC_WRAPPER="" cargo clippy --locked -p pqvcs-sign --features https-transport --lib --bin pqvcs-sign --test integration -- -D warnings || worker_fg_rc=$?; }
            else
                printf '\033[36m==> cargo clippy (no default features) (skipped; outside no_default closure)\033[0m\n'
            fi
        fi
    fi

    worker_bg_rc=0
    if [[ "$worker_has_bg" -eq 1 ]]; then
        wait "$worker_bg_pid" || true
        worker_bg_pid=""
        if [[ "$worker_run_static" -eq 1 ]]; then
            flush_bg_step "cargo fmt --check" "$worker_tmp/fmt" || worker_bg_rc=$?
            if [[ "$worker_skip_naming_guard" -eq 0 ]]; then
                flush_bg_step "legacy naming guard" "$worker_tmp/legacy_names" || worker_bg_rc=$?
            else
                printf '\033[36m==> legacy naming guard (skipped; already verified by pre-push)\033[0m\n'
            fi
            flush_bg_step "no #[path] attributes" "$worker_tmp/no_path_attrs" || worker_bg_rc=$?
            flush_bg_step "CLI mldsa-context cfg guard" "$worker_tmp/cli_mldsa_cfg" || worker_bg_rc=$?
            flush_bg_step "archive binary allowlist" "$worker_tmp/archive_bin_allowlist" || worker_bg_rc=$?
            flush_bg_step "file-size ratchet" "$worker_tmp/file_size_ratchet" || worker_bg_rc=$?
            flush_bg_step "visibility ratchet" "$worker_tmp/visibility_ratchet" || worker_bg_rc=$?
            if [[ "$worker_run_wildcard" -eq 1 ]]; then
                flush_bg_step "wildcard re-export check" "$worker_tmp/wildcard_reexports" || worker_bg_rc=$?
            fi
        fi
        if [[ "$worker_run_firewall" -eq 1 ]]; then
            flush_bg_step "locked dependency qualification and build firewall" "$worker_tmp/firewall" || worker_bg_rc=$?
        fi
    fi

    cleanup_worker_static
    trap - EXIT INT TERM
    if [[ "$worker_fg_rc" -ne 0 ]]; then
        exit "$worker_fg_rc"
    fi
    if [[ "$worker_bg_rc" -ne 0 ]]; then
        exit "$worker_bg_rc"
    fi

    step_tests "worker: targeted nextest" "${nextest[@]}" "${worker_tests[@]}"
    # Separate selection so a misspelled worker filter still fails on its own.
    review=$("$python" scripts/automation/review_check.py)
    if [[ -n "$review" ]]; then
        printf '%s\n' "$review"
        step_tests "worker: M4 binding, retry and durability regressions" "${nextest[@]}" \
            -p pqvcs-server-proofs-core -p pqvcs-server-sim --lib --test unit --test integration \
            -E 'test(/^proof_composition::(tests::)?(at18_mutant_|mismatched_subject_pin_)/) | test(/^(at07_witness_quorum|at02_independent_stop_observation)::/)'
    fi
    printf 'Worker checks passed (targeted tests only; full CI still required).\n'
    exit 0
fi
