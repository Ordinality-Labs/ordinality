# Helper functions sourced by scripts/check.sh.

step_rc() {
    local name="$1" rc=0
    shift
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@"; then
        return 0
    else
        rc=$?
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        return "$rc"
    fi
}

step() {
    if ! step_rc "$@"; then
        exit 1
    fi
}

record_cargo_json_units_rc() {
    local name="$1" rc=0
    shift
    if [[ -z "$active_units_file" ]]; then
        step_rc "$name" "$@"
        return $?
    fi
    mkdir -p "$(dirname "$active_units_file")"
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@" >> "$active_units_file"; then
        return 0
    else
        rc=$?
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        return "$rc"
    fi
}

record_cargo_json_units() {
    local rc=0
    if ! record_cargo_json_units_rc "$@"; then
        rc=$?
        exit "$rc"
    fi
}

run_recorded_cargo_tests_rc() {
    local label="$1" min_exes="$2" build_args=() build_json_log build_rc=0 test_exes=() exe_line test_args=() test_exe test_rc=0
    shift 2
    while [[ "$#" -gt 0 && "$1" != "::" ]]; do build_args+=("$1"); shift; done
    shift
    if [[ -z "$active_units_file" ]]; then
        step_tests_rc "cargo test ($label)" cargo test --locked "${build_args[@]}" "$@"
        return $?
    fi
    mkdir -p "$(dirname "$active_units_file")"
    build_json_log="$(mktemp)" || return 1
    printf '\033[36m==> build and record active Cargo units (%s)\033[0m\n' "$label"
    cargo test --locked --no-run --message-format=json-render-diagnostics "${build_args[@]}" > "$build_json_log" || build_rc=$?
    cat "$build_json_log" >> "$active_units_file"
    if [[ "$build_rc" -ne 0 ]]; then rm -f "$build_json_log"; printf '\033[31mFAILED: build and record active Cargo units (%s)\033[0m\n' "$label"; return "$build_rc"; fi
    while IFS= read -r exe_line; do [[ -n "$exe_line" ]] && test_exes+=("$exe_line"); done < <("$python" -c 'import json,sys
for r in open(sys.argv[1],encoding="utf-8",errors="replace"):
 r=r.strip()
 if not r.startswith("{"): continue
 try: m=json.loads(r)
 except ValueError: continue
 if isinstance(m,dict) and m.get("reason")=="compiler-artifact" and isinstance(m.get("profile"),dict) and m["profile"].get("test") is True and isinstance(m.get("executable"),str) and m["executable"]: print(m["executable"])' "$build_json_log")
    rm -f "$build_json_log"
    if (( ${#test_exes[@]} < min_exes )); then printf '\033[31mFAILED: %s test binary paths missing from cargo test JSON output (found %d, expected at least %d)\033[0m\n' "$label" "${#test_exes[@]}" "$min_exes"; return 1; fi
    test_args=("$@"); if (( ${#test_args[@]} > 0 )) && [[ "${test_args[0]}" == "--" ]]; then test_args=("${test_args[@]:1}"); fi
    for test_exe in "${test_exes[@]}"; do
        if [[ ! -x "$test_exe" ]]; then printf '\033[31mFAILED: %s compiled test binary is not executable: %s\033[0m\n' "$label" "$test_exe"; return 1; fi
        step_tests_rc "cargo test ($label: $(basename "$test_exe"))" "$test_exe" ${test_args[@]+"${test_args[@]}"} || test_rc=$?
        (( test_rc == 0 )) || return "$test_rc"
    done
}
run_adapter_lib_tests_rc() { local -a p=("$@"); (( ${#p[@]} > 0 )) || p=(pqvcs-e5-test-adapter pqvcs-feature-qualification-adapter); local -a a=(); local c; for c in "${p[@]}"; do a+=(-p "$c"); done; run_recorded_cargo_tests_rc "adapter crates" "${#p[@]}" "${a[@]}" --lib ::; }
run_firewall_provenance_tests_rc() { run_recorded_cargo_tests_rc "pqvcs-build-firewall provenance" 1 -p pqvcs-build-firewall --features provenance --test integration :: -- at_c20_provenance provenance_bounded_reads; }

# Swatinem/rust-cache removes config.json from sparse registry indices.
# Restore it before Cargo runs in CI modes so warm registry caches skip
# crates.io index network stalls.
restore_sparse_registry_config() {
    local cargo_home="${CARGO_HOME:-${HOME:+$HOME/.cargo}}"
    if [[ -z "$cargo_home" ]]; then
        return 0
    fi
    local registry_index_root="$cargo_home/registry/index"
    local index_dir
    if [[ -d "$registry_index_root" ]]; then
        for index_dir in "$registry_index_root"/index.crates.io-*; do
            [[ -d "$index_dir" ]] || continue
            if [[ -d "$index_dir/.cache" && ! -f "$index_dir/config.json" ]]; then
                printf '{"dl":"https://static.crates.io/crates","api":"https://crates.io"}\n' > "$index_dir/config.json"
            fi
        done
    fi
}

bg_job_limit() {
    local cpus=2
    if command -v nproc >/dev/null 2>&1; then
        cpus="$(nproc 2>/dev/null || echo 2)"
    elif command -v getconf >/dev/null 2>&1; then
        cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
    elif command -v sysctl >/dev/null 2>&1; then
        cpus="$(sysctl -n hw.ncpu 2>/dev/null || echo 2)"
    fi
    if [[ ! "$cpus" =~ ^[0-9]+$ ]] || (( cpus < 1 )); then
        cpus=1
    elif (( cpus > 4 )); then
        cpus=4
    fi
    printf '%s\n' "$cpus"
}

kill_pid_tree() {
    local pid="$1"
    if [[ -z "$pid" ]]; then
        return 0
    fi
    kill -STOP "$pid" 2>/dev/null || true
    local children=() child
    if command -v pgrep >/dev/null 2>&1; then
        while IFS= read -r child; do
            if [[ -n "$child" ]]; then
                children+=("$child")
            fi
        done < <(pgrep -P "$pid" 2>/dev/null || true)
    elif command -v pkill >/dev/null 2>&1; then
        pkill -P "$pid" 2>/dev/null || true
    fi
    kill "$pid" 2>/dev/null || true
    kill -CONT "$pid" 2>/dev/null || true
    for child in "${children[@]+"${children[@]}"}"; do
        kill_pid_tree "$child"
    done
    wait "$pid" 2>/dev/null || true
}

bg_pool_pids=()

bg_pool_prune() {
    local still_running=() pid
    for pid in "${bg_pool_pids[@]+"${bg_pool_pids[@]}"}"; do
        if kill -0 "$pid" 2>/dev/null; then
            still_running+=("$pid")
        else
            wait "$pid" 2>/dev/null || true
        fi
    done
    bg_pool_pids=("${still_running[@]+"${still_running[@]}"}")
}

bg_pool_effective_limit() {
    local max_jobs="$1"
    if [[ -n "${BG_POOL_CAP_UNTIL_FILE:-}" && ! -f "$BG_POOL_CAP_UNTIL_FILE" ]]; then
        local cap="${BG_POOL_CAP_JOBS:-1}"
        if [[ "$cap" =~ ^[0-9]+$ ]] && (( cap >= 1 && cap < max_jobs )); then
            printf '%s\n' "$cap"
            return 0
        fi
    fi
    printf '%s\n' "$max_jobs"
}

bg_pool_wait_slot() {
    local max_jobs="$1" effective_limit
    bg_pool_prune
    effective_limit="$(bg_pool_effective_limit "$max_jobs")"
    while (( ${#bg_pool_pids[@]} >= effective_limit )); do
        if [[ -n "${BG_POOL_CAP_UNTIL_FILE:-}" && ! -f "$BG_POOL_CAP_UNTIL_FILE" ]]; then
            sleep 0.05
            bg_pool_prune
            effective_limit="$(bg_pool_effective_limit "$max_jobs")"
            continue
        fi
        if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 3) )); then
            wait -n 2>/dev/null || true
            bg_pool_prune
        else
            wait "${bg_pool_pids[0]}" 2>/dev/null || true
            bg_pool_pids=("${bg_pool_pids[@]:1}")
            bg_pool_prune
        fi
        effective_limit="$(bg_pool_effective_limit "$max_jobs")"
    done
}

bg_pool_launch() {
    local max_jobs="$1" prefix="$2"
    shift 2
    bg_pool_wait_slot "$max_jobs"
    run_bg_step --direct "$prefix" "$@" &
    bg_pool_pids+=("$!")
}

bg_pool_wait_all() {
    local pid
    for pid in "${bg_pool_pids[@]+"${bg_pool_pids[@]}"}"; do
        wait "$pid" 2>/dev/null || true
    done
    bg_pool_pids=()
}

bg_pool_cleanup() {
    local pid
    for pid in "${bg_pool_pids[@]+"${bg_pool_pids[@]}"}"; do
        kill_pid_tree "$pid"
    done
    bg_pool_pids=()
}

run_bg_step() {
    local direct=0
    if [[ "${1:-}" == "--direct" ]]; then direct=1; shift; fi
    local prefix="$1" rc=0 rc_tmp; shift
    if "$@" >"${prefix}.log" 2>&1; then rc=0; else rc=$?; fi
    if (( direct )); then
        printf '%s\n' "$rc" > "${prefix}.rc"
    else
        rc_tmp="${prefix}.rc.tmp.${BASHPID:-$$}"
        printf '%s\n' "$rc" > "$rc_tmp" && mv "$rc_tmp" "${prefix}.rc"
    fi
}

wait_bg_step_rc() {
    local rc_path="$1" owner_pid="${2:-}" timeout_secs="${3:-180}" polls=0 max_polls dep_rc=""
    max_polls=$(( timeout_secs * 20 ))
    while [[ ! -f "$rc_path" ]]; do
        if [[ -n "$owner_pid" ]] && ! kill -0 "$owner_pid" 2>/dev/null; then
            [[ -f "$rc_path" ]] && break
            printf 'background dependency aborted before writing %s\n' "$rc_path" >&2; return 1
        fi
        if (( polls >= max_polls )); then printf 'timed out waiting for %s after %ss\n' "$rc_path" "$timeout_secs" >&2; return 1; fi
        sleep 0.05; polls=$(( polls + 1 ))
    done
    dep_rc="$(cat "$rc_path")"
    if [[ ! "$dep_rc" =~ ^[0-9]+$ || "$dep_rc" -ne 0 ]]; then printf 'background dependency failed (%s exited %s)\n' "$rc_path" "${dep_rc:-unknown}" >&2; return "${dep_rc:-1}"; fi
}
run_after_bg_step() {
    local rc_path="$1" owner_pid="$2"; shift 2
    wait_bg_step_rc "$rc_path" "$owner_pid" || return $?
    "$@"
}

flush_bg_step() {
    local name="$1" prefix="$2" rc=1 line=""
    printf '\033[36m==> %s\033[0m\n' "$name"
    if [[ -s "${prefix}.log" ]]; then while IFS= read -r line; do printf '%s\n' "$line"; done < "${prefix}.log"
        if [[ -n "$line" ]]; then printf '%s' "$line"; fi; fi
    if [[ -f "${prefix}.rc" ]]; then IFS= read -r rc < "${prefix}.rc" || true; [[ "$rc" =~ ^[0-9]+$ ]] || rc=1; fi
    if [[ "$rc" -ne 0 ]]; then printf '\033[31mFAILED: %s\033[0m\n' "$name"; return "$rc"; fi
}

run_cargo_deny() {
    local metadata_path="${1:-}"
    local deny_args=()
    if [[ -n "$metadata_path" ]]; then
        deny_args+=(--metadata-path "$metadata_path")
    fi
    deny_args+=(--locked --all-features check)
    local attempt rc=0
    for attempt in 1 2 3; do
        if cargo deny "${deny_args[@]}"; then
            return 0
        else
            rc=$?
        fi
        if (( attempt < 3 )); then
            printf 'cargo deny check failed (attempt %d/3, exit %d); retrying in %d seconds...\n' \
                "$attempt" "$rc" "$((attempt * 5))" >&2
            sleep "$((attempt * 5))"
        fi
    done
    return "$rc"
}

generate_static_cargo_metadata() {
    local out_path="$1" tmp_path="${1}.tmp.$$"
    if cargo metadata --locked --format-version 1 --all-features --offline > "$tmp_path" 2>/dev/null; then
        mv "$tmp_path" "$out_path"
        return 0
    fi
    rm -f "$tmp_path"
    if cargo metadata --locked --format-version 1 --all-features > "$tmp_path"; then mv "$tmp_path" "$out_path"; return 0; fi
    rm -f "$tmp_path"; return 1
}

run_qualification_adapter() {
    if [[ -n "${PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN:-}" ]]; then
        if [[ ! -x "$PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN" ]]; then
            echo "PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN is not executable: $PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN" >&2
            exit 1
        fi
        "$PQVCS_FEATURE_QUALIFICATION_ADAPTER_BIN" "$@"
    else
        cargo run -q --locked -p pqvcs-feature-qualification-adapter -- "$@"
    fi
}

run_e5_test_adapter() {
    if [[ -n "${PQVCS_E5_TEST_ADAPTER_BIN:-}" ]]; then
        if [[ ! -x "$PQVCS_E5_TEST_ADAPTER_BIN" ]]; then
            echo "PQVCS_E5_TEST_ADAPTER_BIN is not executable: $PQVCS_E5_TEST_ADAPTER_BIN" >&2
            exit 1
        fi
        "$PQVCS_E5_TEST_ADAPTER_BIN" "$@"
    else
        cargo run -q --locked -p pqvcs-e5-test-adapter -- "$@"
    fi
}

# `cargo test --doc --workspace` runs rustdoc even for crates with
# `[lib] doctest = false`, so resolve the doctest-enabled workspace packages
# from Cargo metadata and pass them explicitly.
run_doctests() {
    local metadata pkg doctest_pkg_args=()
    metadata="$(cargo metadata --locked --no-deps --format-version 1)" || return 1
    while IFS= read -r pkg; do
        [[ -n "$pkg" ]] && doctest_pkg_args+=(-p "$pkg")
    done < <("$python" -c '
import json, sys
meta = json.load(sys.stdin)
for pkg in meta["packages"]:
    if any(t.get("doctest") for t in pkg["targets"]):
        print(pkg["name"])
' <<< "$metadata")
    if [[ ${#doctest_pkg_args[@]} -eq 0 ]]; then
        echo "No workspace packages have doctests enabled." >&2
        return 1
    fi
    if [[ -n "$active_units_file" ]]; then
        mkdir -p "$(dirname "$active_units_file")"
        local line
        cargo test --locked --doc --message-format=json-render-diagnostics "${doctest_pkg_args[@]}" ${feature_args[@]+"${feature_args[@]}"} "$@" | {
            while IFS= read -r line || [[ -n "$line" ]]; do
                if [[ "$line" == "{"* ]]; then
                    printf '%s\n' "$line" >&3
                else
                    printf '%s\n' "$line"
                fi
            done
        } 3>> "$active_units_file"
    else
        cargo test --locked --doc "${doctest_pkg_args[@]}" ${feature_args[@]+"${feature_args[@]}"} "$@"
    fi
}

run_wire_table_checks() {
    step "M4 wire table check" "$python" docs/m4/gen_wire_table.py --check
    step "M7 wire table check" "$python" docs/m7/gen_wire_table.py --check
}

run_m8_static_conformance_suites() {
    local suite_path m8_static_suites=()
    while IFS= read -r suite_path; do [[ -n "$suite_path" ]] && m8_static_suites+=("$suite_path"); done < <(LC_ALL=C find docs/m8 -maxdepth 1 -type f -name 'test_*.py' ! -name 'test_qualification_cases.py' | LC_ALL=C sort)
    if [[ ${#m8_static_suites[@]} -eq 0 ]]; then echo "No static conformance suites found in docs/m8." >&2; return 1; fi
    "$python" -m unittest "${m8_static_suites[@]}"
}

run_static_conformance_suites() {
    (
        local conf_tmp_base="${RUNNER_TEMP:-${TMPDIR:-/tmp}}" conf_tmp conf_jobs rc=0 suite
        conf_tmp="$(mktemp -d "${conf_tmp_base%/}/ord-static-conformance-XXXXXX")"
        bg_pool_pids=()
        trap 'bg_pool_cleanup; [[ -n "${conf_tmp:-}" ]] && rm -rf "$conf_tmp"' EXIT INT TERM
        conf_jobs="$(bg_job_limit)"
        bg_pool_launch "$conf_jobs" "$conf_tmp/conformance_m7" "$python" -m unittest discover -s docs/m7 -p 'test_*.py'
        bg_pool_launch "$conf_jobs" "$conf_tmp/conformance_m8_static" run_m8_static_conformance_suites
        for suite in m4 m5 m6; do bg_pool_launch "$conf_jobs" "$conf_tmp/conformance_$suite" "$python" -m unittest discover -s "docs/$suite" -p 'test_*.py'; done
        bg_pool_wait_all

        for suite in m4 m5 m6 m7; do flush_bg_step "conformance suites (docs/$suite)" "$conf_tmp/conformance_$suite" || rc=$?; done
        flush_bg_step "conformance suites (docs/m8 static)" "$conf_tmp/conformance_m8_static" || rc=$?
        exit "$rc"
    )
}

run_m8_binary_conformance_suite() {
    local target_dir ord_bin
    target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
    ord_bin="${ORD_M8_REPLAY_BIN:-}"
    if [[ -z "$ord_bin" ]]; then
        ord_bin="${target_dir%/}/debug/ord"
        if [[ ! -x "$ord_bin" ]]; then
            cargo build --locked -q -p pqvcs-cli --bin ord
        fi
    fi
    env ORD_M8_REPLAY_BIN="$ord_bin" "$python" -m unittest docs/m8/test_qualification_cases.py
}

run_binary_conformance_suites() {
    local target_dir ord_bin
    target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
    ord_bin="${ORD_M8_REPLAY_BIN:-}"
    if [[ -z "$ord_bin" ]]; then
        if [[ -n "$active_units_file" ]]; then
            record_cargo_json_units "cargo build (pqvcs-cli)" cargo build --locked --message-format=json-render-diagnostics -p pqvcs-cli --bin ord
        else
            step "cargo build (pqvcs-cli)" cargo build --locked -q -p pqvcs-cli --bin ord
        fi
        ord_bin="${target_dir%/}/debug/ord"
    fi
    step "conformance suites (docs/m8 binary)" env ORD_M8_REPLAY_BIN="$ord_bin" "$python" -m unittest docs/m8/test_qualification_cases.py
}

resolve_onramp_bash() {
    local os candidate major
    os="$(uname -s)"
    case "$os" in
        Linux)
            printf '%s\n' "bash"
            return 0
            ;;
        Darwin)
            command -v jq >/dev/null 2>&1 || return 1
            for candidate in "${BASH:-}" "$(command -v bash 2>/dev/null || true)" /opt/homebrew/bin/bash /usr/local/bin/bash; do
                [[ -n "$candidate" && -x "$candidate" ]] || continue
                major="$("$candidate" -c 'printf "%s\n" "${BASH_VERSINFO[0]:-0}"' 2>/dev/null || echo 0)"
                if [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 4 )); then
                    printf '%s\n' "$candidate"
                    return 0
                fi
            done
            return 1
            ;;
        *)
            return 1
            ;;
    esac
}

run_onramp_action_tests() {
    local onramp_bash
    if ! onramp_bash="$(resolve_onramp_bash)"; then
        return 0
    fi
    local sign_bin="${PQVCS_SIGN_BIN:-}"
    if [[ -z "$sign_bin" ]]; then
        local target_dir
        target_dir="$(resolve_path "${CARGO_TARGET_DIR:-target}")"
        step "cargo build (pqvcs-sign)" cargo build --locked -q -p pqvcs-sign
        sign_bin="${target_dir%/}/debug/pqvcs-sign"
    fi
    local default_log strict_log default_pid strict_pid default_rc=0 strict_rc=0
    default_log="$(mktemp)" || exit 1
    strict_log="$(mktemp)" || exit 1
    env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh default >"$default_log" 2>&1 &
    default_pid=$!
    env PQVCS_SIGN_BIN="$sign_bin" "$onramp_bash" scripts/onramp-action-test.sh strict >"$strict_log" 2>&1 &
    strict_pid=$!
    wait "$default_pid" || default_rc=$?
    wait "$strict_pid" || strict_rc=$?

    printf '\033[36m==> signing action tests (default profile)\033[0m\n'
    cat "$default_log"
    if [[ "$default_rc" -ne 0 ]]; then
        printf '\033[31mFAILED: signing action tests (default profile)\033[0m\n'
    fi
    printf '\033[36m==> signing action tests (strict profile)\033[0m\n'
    cat "$strict_log"
    if [[ "$strict_rc" -ne 0 ]]; then
        printf '\033[31mFAILED: signing action tests (strict profile)\033[0m\n'
    fi
    rm -f "$default_log" "$strict_log"
    if [[ "$default_rc" -ne 0 || "$strict_rc" -ne 0 ]]; then
        exit 1
    fi
}

# Runs a test command while proving at least one test passed. `cargo test`
# exits zero for a mistyped filter that matches nothing, and older nextest
# configurations could be told to pass empty selections; both failure modes
# must not become silent check-script success. Output still streams live.
step_tests_rc() {
    local name="$1" log rc total line
    shift
    log="$(mktemp)" || return 1
    printf '\033[36m==> %s\033[0m\n' "$name"
    if "$@" 2>&1 | tee "$log"; then
        rc=0
    else
        rc=$?
    fi

    total=0
    # Piped cargo output is normally plain already; strip CSI sequences anyway
    # so a caller-forced color mode cannot hide the passed-test count.
    local esc
    esc="$(printf '\033')"
    while IFS= read -r line; do
        if [[ "$line" =~ ([0-9]+)[[:space:]]+passed ]]; then
            total=$((total + BASH_REMATCH[1]))
        fi
    done < <(sed -E "s/${esc}\[[0-9;?]*[A-Za-z]//g" "$log")
    rm -f "$log"

    if [[ "$rc" -ne 0 ]]; then
        printf '\033[31mFAILED: %s\033[0m\n' "$name"
        return "$rc"
    fi
    if [[ "$total" -eq 0 ]]; then
        printf '\033[31mFAILED: %s (no tests passed; empty filter or skipped run)\033[0m\n' "$name"
        return 1
    fi
    return 0
}

step_tests() {
    local rc=0
    if ! step_tests_rc "$@"; then
        rc=$?
        exit "$rc"
    fi
}

python=python3
if ! command -v python3 >/dev/null 2>&1; then python=python; fi

if [[ -n "${CI:-}" ]]; then
    printf -v m7_offline_runner '%q %q run' "$python" "$PWD/scripts/m7-offline.py"
    if [[ -z "${ORD_M6_OFFLINE_RUNNER:-}" ]]; then
        export ORD_M6_OFFLINE_RUNNER="$m7_offline_runner"
    fi
    if [[ -z "${ORD_M5_OFFLINE_RUNNER:-}" ]]; then
        export ORD_M5_OFFLINE_RUNNER="$m7_offline_runner"
    fi
fi

ci_archive_exclude_args=(
    --exclude pqvcs-e5-test-adapter
    --exclude pqvcs-feature-qualification-adapter
)
ci_archive_target_args=(--tests)
ci_archive_pkg_args=(--workspace "${ci_archive_exclude_args[@]}")
if [[ "$ci_packages" != "workspace" && "$ci_packages" =~ ^[a-z0-9][a-z0-9_-]*(,[a-z0-9][a-z0-9_-]*)*$ ]]; then
    IFS=',' read -r -a _raw_archive_pkgs <<< "$ci_packages"; _scoped_archive_pkg_args=()
    for _pkg in "${_raw_archive_pkgs[@]}"; do [[ "$_pkg" == "pqvcs-e5-test-adapter" || "$_pkg" == "pqvcs-feature-qualification-adapter" ]] || _scoped_archive_pkg_args+=(-p "$_pkg"); done
    (( ${#_scoped_archive_pkg_args[@]} > 0 )) && ci_archive_pkg_args=("${_scoped_archive_pkg_args[@]}")
fi
ci_e5_packages=(
    pqvcs-server-admission
    pqvcs-server-concealment
    pqvcs-server-foundation
    pqvcs-server-governance
    pqvcs-server-hosted-lifecycle
    pqvcs-server-hosted-ops
    pqvcs-server-hosted-runtime
    pqvcs-server-identity
    pqvcs-server-ops-core
    pqvcs-server-ops-workflows
    pqvcs-server-proofs-aux
    pqvcs-server-proofs-change
    pqvcs-server-proofs-core
    pqvcs-server-proofs-custody
    pqvcs-server-proofs-witness
    pqvcs-server-qualification
)
ci_archive_build_pkg_args=("${ci_archive_pkg_args[@]}")
if [[ -n "$ci_build" && "${ci_archive_pkg_args[0]}" != "--workspace" ]]; then
    _seen_build_pkgs=","
    for _arg in "${ci_archive_build_pkg_args[@]}"; do
        [[ "$_arg" == "-p" ]] && continue
        _seen_build_pkgs+="${_arg},"
    done
    if [[ "$ci_build_scope_e5" != "false" ]]; then
        for _e5_pkg in "${ci_e5_packages[@]}"; do
            if [[ "$_seen_build_pkgs" != *",${_e5_pkg},"* ]]; then
                ci_archive_build_pkg_args+=(-p "$_e5_pkg")
                _seen_build_pkgs+="${_e5_pkg},"
            fi
        done
    fi
    if [[ -f scripts/check-archive-bin-allowlist.py && -d crates ]]; then
        _provider_pkgs="$("$python" scripts/check-archive-bin-allowlist.py --print-provider-packages "${ci_archive_build_pkg_args[@]}")"
        while IFS= read -r _provider_pkg; do
            if [[ -n "$_provider_pkg" && "$_seen_build_pkgs" != *",${_provider_pkg},"* ]]; then
                ci_archive_build_pkg_args+=(-p "$_provider_pkg")
                _seen_build_pkgs+="${_provider_pkg},"
            fi
        done <<< "$_provider_pkgs"
    fi
fi

generate_precomputed_test_list() {
    local out_path="$1"
    local tmp_path="${out_path}.tmp.$$"
    mkdir -p "$(dirname "$out_path")"
    if cargo nextest list --locked "${ci_archive_pkg_args[@]}" "${ci_archive_target_args[@]}" ${feature_args[@]+"${feature_args[@]}"} --run-ignored all -E 'default()' --message-format json > "$tmp_path"; then
        mv "$tmp_path" "$out_path"
    else
        rm -f "$tmp_path"
        return 1
    fi
}
