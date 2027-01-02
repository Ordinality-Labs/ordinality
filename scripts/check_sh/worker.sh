# Local --worker mode handler sourced by scripts/check.sh.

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
                worker_feature_parity_args=()
                if [[ "$worker_scoped" -eq 1 ]]; then
                    worker_static_args=("${worker_existing_files[@]}")
                    worker_wildcard_args=("${worker_wildcard_files[@]}")
                fi
                if [[ -n "$worker_metadata_json" ]]; then
                    worker_feature_parity_args=(--metadata-path "$worker_metadata_json")
                fi
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/visibility_ratchet" "$python" scripts/check-visibility-ratchet.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/fmt" "$python" scripts/check_fmt.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                [[ "$worker_run_wildcard" -eq 1 ]] && bg_pool_launch "$worker_bg_jobs" "$worker_tmp/wildcard_reexports" "$python" scripts/check-wildcard-reexports.py ${worker_wildcard_args[@]+"${worker_wildcard_args[@]}"}
                [[ "$worker_skip_naming_guard" -eq 0 ]] && bg_pool_launch "$worker_bg_jobs" "$worker_tmp/legacy_names" "$python" scripts/naming-guard.py --strict-baseline ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/file_size_ratchet" "$python" scripts/check-file-size-ratchet.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/cli_mldsa_cfg" "$python" scripts/check-cli-mldsa-cfg.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/internal_feature_forwarding" "$python" scripts/check-feature-parity.py --internal-forwarding-only ${worker_feature_parity_args[@]+"${worker_feature_parity_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/no_path_attrs" "$python" scripts/check-no-path-attrs.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/archive_bin_allowlist" "$python" scripts/check-archive-bin-allowlist.py ${worker_static_args[@]+"${worker_static_args[@]}"}
                bg_pool_launch "$worker_bg_jobs" "$worker_tmp/test_target_hygiene" "$python" scripts/check-test-target-hygiene.py ${worker_static_args[@]+"${worker_static_args[@]}"}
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
            flush_bg_step "internal feature forwarding guard" "$worker_tmp/internal_feature_forwarding" || worker_bg_rc=$?
            flush_bg_step "archive binary allowlist" "$worker_tmp/archive_bin_allowlist" || worker_bg_rc=$?
            flush_bg_step "test-target hygiene guard" "$worker_tmp/test_target_hygiene" || worker_bg_rc=$?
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

    if [[ -z "${ORD_TEST_NO_FSYNC+x}" ]]; then
        export ORD_TEST_NO_FSYNC=1
    fi
    worker_has_fault_injection=0
    for _worker_arg in "${worker_tests[@]}"; do
        if [[ "$_worker_arg" == *fault-injection* ]]; then
            worker_has_fault_injection=1
            break
        fi
    done
    if [[ "$worker_has_fault_injection" -eq 1 ]]; then
        step_tests "worker: targeted nextest" env -u ORD_TEST_NO_FSYNC "${nextest[@]}" "${worker_tests[@]}"
    else
        step_tests "worker: targeted nextest" "${nextest[@]}" "${worker_tests[@]}"
    fi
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
