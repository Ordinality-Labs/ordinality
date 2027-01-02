#!/usr/bin/env bash
# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Linux and macOS counterpart of scripts/check.ps1; keep the two
# in step. Usage (from anywhere):
#   scripts/check.sh [--with-debuginfo] [--real-fsync] [--compile-only] [features]
#   scripts/check.sh [--with-debuginfo] [--real-fsync] --worker <nextest args...>
#   scripts/check.sh --ci-build (--archive-file <path> | --binaries-metadata-json <path> --cargo-metadata-json <path>) [--packages <csv|workspace>] [--scope-e5 <true|false>] [--build-ord <true|false>] [--test-list-json <path>] [--firewall-graph-json <path>] [--active-units-file <path>] [features]
#   scripts/check.sh --ci-static [--scope-linux-rust <true|false>] [--scope-fault <true|false>] [--scope-no-default <true|false>] [--active-units-file <path>] [features]
#   scripts/check.sh --ci-doctests [features]
#   scripts/check.sh --ci-lane <NoDefaultBackend|FaultInjection|ProductionRefusals|E5> [--archive-file <path>] [--test-list-json <path>] [--evidence-dir <dir>] [--active-units-file <path>] [features]
#   scripts/check.sh --ci-shard <1-N> [--ci-shard-count <N>] [--packages <csv|workspace>] [--archive-file <path>] [--test-list-json <path>] [--firewall-graph-json <path>] [--evidence-dir <dir>] [features]
#
#   features         extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   --with-debuginfo opt back into line-tables-only debuginfo and unstripped symbols (overrides default debug=0/strip=symbols)
#   --real-fsync     force real OS fsync across all tests (sets ORD_TEST_NO_FSYNC=0)
#   --worker         local static checks plus targeted tests, not full CI
#   --ci-build       build the full workspace nextest archive at --archive-file, optional precomputed list at --test-list-json, optional precomputed firewall graph at --firewall-graph-json, and build the qualification and E5 adapters
#   --ci-static      run Linux CI static checks, hosted-client unit tests, experiment-2 selftest, signing action tests, and cargo-deny
#   --ci-doctests    run workspace doctests (cargo test --doc) for doctest-enabled crates
#   --ci-lane        run a single Linux CI secondary lane (NoDefaultBackend, FaultInjection, ProductionRefusals, or E5)
#   --ci-shard       run a Linux CI shard (1-N) of DefaultWorkspace using duration-weighted sharding (--ci-shard-count / ORD_LINUX_SHARD_COUNT, default 4)
#   --archive-file   path to the nextest .tar.zst archive for --ci-build, --ci-shard, --ci-lane ProductionRefusals, or --ci-lane E5
#   --binaries-metadata-json path to write `cargo nextest list --list-type binaries-only --message-format json` in --ci-build (direct-from-target packaging)
#   --cargo-metadata-json    path to write `cargo metadata --format-version 1` in --ci-build (direct-from-target packaging)
#   --test-list-json path to the precomputed nextest list JSON for --ci-build, --ci-shard, or --ci-lane ProductionRefusals
#   --firewall-graph-json path to the precomputed Cargo.lock-bound firewall graph JSON for --ci-build or --ci-shard
#   --evidence-dir   directory for serialized qualification lane evidence JSON files
#   --scope-e5       whether to build pqvcs-e5-test-adapter and E5 test binaries in --ci-build (default: true; fails closed on omitted/invalid values)
#   --build-ord      whether to build pqvcs-cli's ord binary selectively in --ci-build (default: false; fails closed when set to any value other than false)
#   --scope-linux-rust whether to run Rust static checks in --ci-static (default: true; exits non-zero on omitted/invalid values)
#   --scope-fault    whether to run cargo clippy (fault-injection) in --ci-static (default: true; fails closed on omitted/invalid values)
#   --scope-no-default whether to run cargo clippy (no default features) in --ci-static (default: true; fails closed on omitted/invalid values)
#   --active-units-file optional path to append Cargo JSON artifact messages for target cache pruning (also honors CARGO_ACTIVE_UNITS_FILE)

set -euo pipefail

resolve_path() {
    local p="$1"
    if [[ "$p" == /* ]]; then
        printf '%s\n' "$p"
    else
        printf '%s/%s\n' "$PWD" "$p"
    fi
}

compile_only=
with_debuginfo=
real_fsync=
worker_tests=()
ci_build=
ci_static=
ci_doctests=
ci_lane=
ci_shard=; ci_shard_count="${ORD_LINUX_SHARD_COUNT:-4}"; ci_shard_count_set=0
archive_file=
binaries_metadata_json=
cargo_metadata_json=
test_list_json=
firewall_graph_json=
evidence_dir=
active_units_file=
active_units_file_set=0; refusals_archive_file=""
ci_build_scope_e5="true"; ci_build_scope_e5_set=0
ci_build_ord="false"; ci_build_ord_set=0
ci_packages="workspace"; ci_packages_set=0
ci_static_scope_linux_rust="true"; ci_static_scope_linux_rust_set=0
ci_static_scope_fault="true"; ci_static_scope_fault_set=0
ci_static_scope_no_default="true"; ci_static_scope_no_default_set=0
ci_static_scope_sign_https="true"; ci_static_scope_sign_https_set=0
ci_static_scope_firewall_provenance="true"; ci_static_scope_firewall_provenance_set=0
ci_static_scope_clippy_packages="workspace"; ci_static_scope_clippy_packages_set=0
positional=()

while [[ "${1:-}" = --with-debuginfo || "${1:-}" = --real-fsync ]]; do
    case "$1" in
        --with-debuginfo) with_debuginfo=1 ;;
        --real-fsync) real_fsync=1 ;;
    esac
    shift
done

if [[ "${1:-}" = --worker ]]; then
    shift
    if [[ $# -eq 0 ]] || ! command -v cargo-nextest >/dev/null 2>&1; then
        echo "Worker checks require cargo-nextest and explicit test arguments (e.g. -p pqvcs-cli -E 'test(prop_verify)')." >&2
        exit 2
    fi
    worker_tests=("$@")
    shift "$#"
else
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --worker)
                echo "--worker cannot be combined with other mode flags." >&2
                exit 2
                ;;
            --with-debuginfo)
                with_debuginfo=1
                shift
                ;;
            --real-fsync)
                real_fsync=1
                shift
                ;;
            --compile-only)
                compile_only=1
                shift
                ;;
            --ci-build)
                ci_build=1
                shift
                ;;
            --ci-static)
                ci_static=1
                shift
                ;;
            --ci-doctests)
                ci_doctests=1
                shift
                ;;
            --ci-lane)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--ci-lane requires one of: NoDefaultBackend, FaultInjection, ProductionRefusals, E5." >&2
                    exit 2
                fi
                ci_lane="$2"
                shift 2
                ;;
            --ci-lane=*)
                ci_lane="${1#--ci-lane=}"
                shift
                ;;
            --ci-shard) [[ $# -lt 2 || -z "${2:-}" ]] && { echo "--ci-shard requires a positive shard index." >&2; exit 2; }; ci_shard="$2"; shift 2 ;;
            --ci-shard=*) ci_shard="${1#--ci-shard=}"; shift ;;
            --ci-shard-count) [[ $# -lt 2 || -z "${2:-}" ]] && { echo "--ci-shard-count requires a positive integer." >&2; exit 2; }; ci_shard_count="$2"; ci_shard_count_set=1; shift 2 ;;
            --ci-shard-count=*) ci_shard_count="${1#--ci-shard-count=}"; ci_shard_count_set=1; shift ;;
            --archive-file)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then echo "--archive-file requires a path." >&2; exit 2; fi
                archive_file="$(resolve_path "$2")"; shift 2 ;;
            --archive-file=*)
                val="${1#--archive-file=}"
                if [[ -z "$val" ]]; then echo "--archive-file requires a path." >&2; exit 2; fi
                archive_file="$(resolve_path "$val")"; shift ;;
            --binaries-metadata-json) [[ $# -lt 2 || -z "${2:-}" ]] && { echo "--binaries-metadata-json requires a path." >&2; exit 2; }; binaries_metadata_json="$(resolve_path "$2")"; shift 2 ;;
            --binaries-metadata-json=*) val="${1#--binaries-metadata-json=}"; [[ -z "$val" ]] && { echo "--binaries-metadata-json requires a path." >&2; exit 2; }; binaries_metadata_json="$(resolve_path "$val")"; shift ;;
            --cargo-metadata-json) [[ $# -lt 2 || -z "${2:-}" ]] && { echo "--cargo-metadata-json requires a path." >&2; exit 2; }; cargo_metadata_json="$(resolve_path "$2")"; shift 2 ;;
            --cargo-metadata-json=*) val="${1#--cargo-metadata-json=}"; [[ -z "$val" ]] && { echo "--cargo-metadata-json requires a path." >&2; exit 2; }; cargo_metadata_json="$(resolve_path "$val")"; shift ;;
            --refusals-archive-file) [[ $# -lt 2 || -z "${2:-}" ]] && { echo "--refusals-archive-file requires a path." >&2; exit 2; }; refusals_archive_file="$(resolve_path "$2")"; shift 2 ;;
            --refusals-archive-file=*) val="${1#--refusals-archive-file=}"; [[ -z "$val" ]] && { echo "--refusals-archive-file requires a path." >&2; exit 2; }; refusals_archive_file="$(resolve_path "$val")"; shift ;;
            --test-list-json) [[ $# -lt 2 || -z "${2:-}" ]] && { echo "--test-list-json requires a path." >&2; exit 2; }; test_list_json="$(resolve_path "$2")"; shift 2 ;;
            --test-list-json=*) val="${1#--test-list-json=}"; [[ -z "$val" ]] && { echo "--test-list-json requires a path." >&2; exit 2; }; test_list_json="$(resolve_path "$val")"; shift ;;
            --firewall-graph-json)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--firewall-graph-json requires a path." >&2
                    exit 2
                fi
                firewall_graph_json="$(resolve_path "$2")"
                shift 2
                ;;
            --firewall-graph-json=*)
                val="${1#--firewall-graph-json=}"
                if [[ -z "$val" ]]; then
                    echo "--firewall-graph-json requires a path." >&2
                    exit 2
                fi
                firewall_graph_json="$(resolve_path "$val")"
                shift
                ;;
            --evidence-dir)
                if [[ $# -lt 2 || -z "${2:-}" ]]; then
                    echo "--evidence-dir requires a directory path." >&2
                    exit 2
                fi
                evidence_dir="$(resolve_path "$2")"
                shift 2
                ;;
            --evidence-dir=*)
                val="${1#--evidence-dir=}"
                if [[ -z "$val" ]]; then
                    echo "--evidence-dir requires a directory path." >&2
                    exit 2
                fi
                evidence_dir="$(resolve_path "$val")"
                shift
                ;;
            --scope-e5) [[ $# -lt 2 ]] && { echo "--scope-e5 requires a value argument." >&2; exit 2; }; ci_build_scope_e5_set=1; ci_build_scope_e5="${2:-}"; shift 2 ;;
            --scope-e5=*) ci_build_scope_e5_set=1; ci_build_scope_e5="${1#--scope-e5=}"; shift ;;
            --build-ord) [[ $# -lt 2 ]] && { echo "--build-ord requires a value argument." >&2; exit 2; }; ci_build_ord_set=1; ci_build_ord="${2:-}"; shift 2 ;;
            --build-ord=*) ci_build_ord_set=1; ci_build_ord="${1#--build-ord=}"; shift ;;
            --packages) [[ $# -lt 2 || -z "${2:-}" ]] && { echo "--packages requires a comma-separated crate list or 'workspace'." >&2; exit 2; }; ci_packages_set=1; ci_packages="$2"; shift 2 ;;
            --packages=*) val="${1#--packages=}"; [[ -z "$val" ]] && { echo "--packages requires a comma-separated crate list or 'workspace'." >&2; exit 2; }; ci_packages_set=1; ci_packages="$val"; shift ;;
            --scope-linux-rust) [[ $# -lt 2 ]] && { echo "--scope-linux-rust requires true or false." >&2; exit 2; }; ci_static_scope_linux_rust_set=1; ci_static_scope_linux_rust="${2:-}"; shift 2 ;;
            --scope-linux-rust=*) ci_static_scope_linux_rust_set=1; ci_static_scope_linux_rust="${1#--scope-linux-rust=}"; shift ;;
            --scope-fault) [[ $# -lt 2 ]] && { echo "--scope-fault requires a value argument." >&2; exit 2; }; ci_static_scope_fault_set=1; ci_static_scope_fault="${2:-}"; shift 2 ;;
            --scope-fault=*) ci_static_scope_fault_set=1; ci_static_scope_fault="${1#--scope-fault=}"; shift ;;
            --scope-no-default) [[ $# -lt 2 ]] && { echo "--scope-no-default requires a value argument." >&2; exit 2; }; ci_static_scope_no_default_set=1; ci_static_scope_no_default="${2:-}"; shift 2 ;;
            --scope-no-default=*) ci_static_scope_no_default_set=1; ci_static_scope_no_default="${1#--scope-no-default=}"; shift ;;
            --scope-sign-https) [[ $# -lt 2 ]] && { echo "--scope-sign-https requires a value argument." >&2; exit 2; }; ci_static_scope_sign_https_set=1; ci_static_scope_sign_https="${2:-}"; shift 2 ;;
            --scope-sign-https=*) ci_static_scope_sign_https_set=1; ci_static_scope_sign_https="${1#--scope-sign-https=}"; shift ;;
            --scope-firewall-provenance) [[ $# -lt 2 ]] && { echo "--scope-firewall-provenance requires a value argument." >&2; exit 2; }; ci_static_scope_firewall_provenance_set=1; ci_static_scope_firewall_provenance="${2:-}"; shift 2 ;;
            --scope-firewall-provenance=*) ci_static_scope_firewall_provenance_set=1; ci_static_scope_firewall_provenance="${1#--scope-firewall-provenance=}"; shift ;;
            --scope-clippy-packages) [[ $# -lt 2 ]] && { echo "--scope-clippy-packages requires a value argument." >&2; exit 2; }; ci_static_scope_clippy_packages_set=1; ci_static_scope_clippy_packages="${2:-}"; shift 2 ;;
            --scope-clippy-packages=*) ci_static_scope_clippy_packages_set=1; ci_static_scope_clippy_packages="${1#--scope-clippy-packages=}"; shift ;;
            --active-units-file)
                if [[ $# -lt 2 ]]; then
                    echo "--active-units-file requires a path argument." >&2
                    exit 2
                fi
                active_units_file_set=1
                if [[ -n "${2:-}" ]]; then
                    active_units_file="$(resolve_path "$2")"
                else
                    active_units_file=""
                fi
                shift 2
                ;;
            --active-units-file=*)
                active_units_file_set=1
                val="${1#--active-units-file=}"
                if [[ -n "$val" ]]; then
                    active_units_file="$(resolve_path "$val")"
                else
                    active_units_file=""
                fi
                shift
                ;;
            -*)
                echo "Unknown option: $1" >&2
                exit 2
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done
fi

ci_mode_count=0
[[ -n "$ci_build" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_static" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_doctests" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_lane" ]] && ci_mode_count=$((ci_mode_count + 1))
[[ -n "$ci_shard" ]] && ci_mode_count=$((ci_mode_count + 1))
if [[ "$ci_mode_count" -gt 1 ]]; then
    echo "--ci-build, --ci-static, --ci-doctests, --ci-lane, and --ci-shard cannot be combined." >&2
    exit 2
fi
if [[ -n "$compile_only" && "$ci_mode_count" -gt 0 ]]; then
    echo "--compile-only cannot be combined with --ci-build, --ci-static, --ci-doctests, --ci-lane, or --ci-shard." >&2
    exit 2
fi
if [[ -n "$ci_lane" ]]; then
    case "$ci_lane" in
        NoDefaultBackend|FaultInjection|ProductionRefusals|E5) ;;
        *)
            echo "Invalid --ci-lane value '$ci_lane'; expected NoDefaultBackend, FaultInjection, ProductionRefusals, or E5." >&2
            exit 2
            ;;
    esac
fi
if [[ "$ci_shard_count_set" -eq 1 && -z "$ci_shard" ]]; then
    echo "--ci-shard-count requires --ci-shard." >&2; exit 2
fi
if [[ -n "$ci_shard" ]]; then
    if [[ ! "$ci_shard_count" =~ ^[1-9][0-9]*$ ]]; then echo "Invalid --ci-shard-count / ORD_LINUX_SHARD_COUNT value '$ci_shard_count'; expected positive integer." >&2; exit 2; fi
    if [[ ! "$ci_shard" =~ ^[1-9][0-9]*$ ]] || (( ci_shard < 1 || ci_shard > ci_shard_count )); then
        echo "Invalid --ci-shard value '$ci_shard'; expected integer between 1 and ${ci_shard_count}." >&2; exit 2
    fi
fi
if [[ -n "$archive_file" && -z "$ci_build" && -z "$ci_shard" && "$ci_lane" != "E5" && "$ci_lane" != "ProductionRefusals" ]]; then
    echo "--archive-file requires --ci-build, --ci-shard <1-N>, --ci-lane ProductionRefusals, or --ci-lane E5." >&2
    exit 2
fi
if [[ -n "$test_list_json" && -z "$ci_build" && -z "$ci_shard" && "$ci_lane" != "ProductionRefusals" ]]; then
    echo "--test-list-json requires --ci-build, --ci-shard <1-N>, or --ci-lane ProductionRefusals." >&2
    exit 2
fi
if [[ -n "$firewall_graph_json" && -z "$ci_build" && -z "$ci_shard" ]]; then
    echo "--firewall-graph-json requires --ci-build or --ci-shard <1-N>." >&2
    exit 2
fi
if [[ -n "$binaries_metadata_json" || -n "$cargo_metadata_json" ]]; then
    if [[ -z "$ci_build" ]]; then echo "--binaries-metadata-json and --cargo-metadata-json require --ci-build." >&2; exit 2; fi
    if [[ -z "$binaries_metadata_json" || -z "$cargo_metadata_json" ]]; then echo "--binaries-metadata-json and --cargo-metadata-json must be specified together." >&2; exit 2; fi
    if [[ -n "$archive_file" ]]; then echo "--archive-file cannot be combined with --binaries-metadata-json / --cargo-metadata-json." >&2; exit 2; fi
fi
if [[ -n "$ci_build" && -z "$archive_file" && -z "$binaries_metadata_json" ]]; then
    echo "--ci-build requires --archive-file <path> or --binaries-metadata-json <path> --cargo-metadata-json <path>." >&2
    exit 2
fi
if [[ "$ci_build_scope_e5_set" -eq 1 && -z "$ci_build" ]]; then echo "--scope-e5 requires --ci-build." >&2; exit 2; fi
if [[ "$ci_build_ord_set" -eq 1 && -z "$ci_build" ]]; then echo "--build-ord requires --ci-build." >&2; exit 2; fi
if [[ "$ci_packages_set" -eq 1 && -z "$ci_build" && -z "$ci_shard" ]]; then echo "--packages requires --ci-build or --ci-shard." >&2; exit 2; fi
if [[ ( "$ci_static_scope_linux_rust_set" -eq 1 || "$ci_static_scope_fault_set" -eq 1 || "$ci_static_scope_no_default_set" -eq 1 || "$ci_static_scope_sign_https_set" -eq 1 || "$ci_static_scope_firewall_provenance_set" -eq 1 || "$ci_static_scope_clippy_packages_set" -eq 1 ) && -z "$ci_static" ]]; then
    echo "--scope-linux-rust, --scope-fault, --scope-no-default, --scope-sign-https, --scope-firewall-provenance, and --scope-clippy-packages require --ci-static." >&2
    exit 2
fi
if [[ "$ci_static_scope_linux_rust_set" -eq 1 && "$ci_static_scope_linux_rust" != "true" && "$ci_static_scope_linux_rust" != "false" ]]; then
    echo "Invalid --scope-linux-rust value '$ci_static_scope_linux_rust'; expected true or false." >&2
    exit 2
fi
if [[ -n "$evidence_dir" && -z "$ci_shard" && "$ci_lane" != "NoDefaultBackend" && "$ci_lane" != "FaultInjection" && "$ci_lane" != "ProductionRefusals" ]]; then
    echo "--evidence-dir requires --ci-shard <1-N> or --ci-lane <NoDefaultBackend|FaultInjection|ProductionRefusals>." >&2
    exit 2
fi

if [[ "$active_units_file_set" -eq 0 && -n "${CARGO_ACTIVE_UNITS_FILE:-}" ]]; then
    active_units_file="$(resolve_path "$CARGO_ACTIVE_UNITS_FILE")"
fi

worker_changed_files_file=""
if [[ -n "${ORD_WORKER_CHANGED_FILES_FILE:-}" ]]; then
    worker_changed_files_file="$(resolve_path "$ORD_WORKER_CHANGED_FILES_FILE")"
fi

cd "$(dirname "$0")/.."

nextest=(cargo nextest run --locked)
if [[ -n "$compile_only" ]]; then
    nextest+=(--no-run)
fi
feature_args=()
if [[ ${#positional[@]} -gt 0 && -n "${positional[0]}" ]]; then
    feature_args=(--features "pqvcs-kernel/${positional[0]}")
fi
interim_lib=(-p pqvcs-sign -p pqvcs-keystore -p pqvcs-cli-core -p pqvcs-cli-agent -p pqvcs-cli-engine --no-default-features)
interim_tests=(-p pqvcs-kernel -p pqvcs-sign -p pqvcs-keystore -p pqvcs-cli --no-default-features)
clippy_message_format_args=()
[[ -n "$active_units_file" ]] && clippy_message_format_args=(--message-format=json-render-diagnostics)
if [[ -n "$archive_file" && ( -n "$ci_shard" || "$ci_lane" == "E5" || "$ci_lane" == "ProductionRefusals" ) && ${#feature_args[@]} -gt 0 ]]; then
    echo "Extra features cannot be combined with --archive-file when running a shard, ProductionRefusals, or E5 lane; pass features to --ci-build instead." >&2
    exit 2
fi

if [[ -n "$real_fsync" ]]; then
    export ORD_TEST_NO_FSYNC=0
fi

if [[ -n "$with_debuginfo" ]]; then
    export CARGO_PROFILE_DEV_DEBUG="line-tables-only"
    export CARGO_PROFILE_TEST_DEBUG="line-tables-only"
    export CARGO_PROFILE_DEV_STRIP="none"
    export CARGO_PROFILE_TEST_STRIP="none"
elif [[ -n "${CI:-}" ]]; then
    if [[ -z "${CARGO_PROFILE_DEV_DEBUG:-}" ]]; then
        export CARGO_PROFILE_DEV_DEBUG=0
    fi
    if [[ -z "${CARGO_PROFILE_TEST_DEBUG:-}" ]]; then
        export CARGO_PROFILE_TEST_DEBUG=0
    fi
fi

# shellcheck source=scripts/cargo-env.sh
. "./scripts/cargo-env.sh"

if [[ -n "${CI:-}" ]]; then
    nextest+=(--profile ci)
fi


check_sh_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check_sh"
# shellcheck source=scripts/check_sh/helpers.sh
. "$check_sh_dir/helpers.sh"
if [[ ( "$ci_mode_count" -gt 0 || -n "${CI:-}" ) && ( -z "$ci_shard" || -z "$archive_file" ) ]]; then
    restore_sparse_registry_config
fi
if [[ "$ci_mode_count" -gt 0 ]]; then
# shellcheck source=scripts/check_sh/ci_modes.sh
. "$check_sh_dir/ci_modes.sh"
fi
# shellcheck source=scripts/check_sh/worker.sh
. "$check_sh_dir/worker.sh"
# shellcheck source=scripts/check_sh/local_run.sh
. "$check_sh_dir/local_run.sh"
