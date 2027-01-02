#!/usr/bin/env bash
set -euo pipefail

# Build scoped macOS PR-core test binaries, emit metadata/test-list JSON, and
# slice directly from Cargo target/ into per-shard `.tar.zst` archives plus a
# `./actions/batch-upload-artifacts` manifest file.

: "${MACOS_PR_CORE_PACKAGES:?MACOS_PR_CORE_PACKAGES must be set}"
: "${RUNNER_TEMP:?RUNNER_TEMP must be set}"

scoped_raw="${MACOS_PR_CORE_SCOPED_PACKAGES:-all}"
shard_count="${MACOS_PR_CORE_SHARD_COUNT:-2}"
include_ord_binary="${INCLUDE_ORD_BINARY:-false}"
target_dir="${CARGO_TARGET_DIR:-target}"
zstd_level="${ORD_NEXTEST_ZSTD_LEVEL:-1}"

if [[ ! "$shard_count" =~ ^[1-2]$ ]]; then
  echo "error: MACOS_PR_CORE_SHARD_COUNT must be 1 or 2, got '${shard_count}'" >&2
  exit 1
fi

read -r -a canonical_tokens <<< "$MACOS_PR_CORE_PACKAGES"
allowed_pkgs=()
for tok in "${canonical_tokens[@]}"; do
  if [[ "$tok" != "-p" ]]; then
    allowed_pkgs+=("$tok")
  fi
done

is_allowed_pkg() {
  local needle="$1"
  local candidate
  for candidate in "${allowed_pkgs[@]}"; do
    if [[ "$candidate" == "$needle" ]]; then
      return 0
    fi
  done
  return 1
}

contains_pkg() {
  local needle="$1"
  shift
  local tok
  for tok in "$@"; do
    if [[ "$tok" == "$needle" ]]; then
      return 0
    fi
  done
  return 1
}

active_pkgs=()
scoped_trimmed="$(printf '%s' "$scoped_raw" | tr -d '[:space:]')"
if [[ -z "$scoped_trimmed" ]]; then
  echo "error: MACOS_PR_CORE_SCOPED_PACKAGES must be 'all' or a comma-separated list of PR-core packages" >&2
  exit 1
elif [[ "$scoped_trimmed" == "all" ]]; then
  active_pkgs=("${canonical_tokens[@]}")
else
  IFS=',' read -r -a raw_scoped_list <<< "$scoped_raw"
  seen_pkgs=()
  for raw_pkg in "${raw_scoped_list[@]}"; do
    pkg="$(printf '%s' "$raw_pkg" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    if [[ -z "$pkg" || ! "$pkg" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
      echo "error: invalid package name '${raw_pkg}' in MACOS_PR_CORE_SCOPED_PACKAGES" >&2
      exit 1
    fi
    if ! is_allowed_pkg "$pkg"; then
      echo "error: package '${pkg}' is outside canonical MACOS_PR_CORE_PACKAGES" >&2
      exit 1
    fi
    if ! contains_pkg "$pkg" "${seen_pkgs[@]+"${seen_pkgs[@]}"}"; then
      seen_pkgs+=("$pkg")
      active_pkgs+=(-p "$pkg")
    fi
  done
  if [[ ${#active_pkgs[@]} -eq 0 ]]; then
    echo "error: MACOS_PR_CORE_SCOPED_PACKAGES resolved to an empty package list" >&2
    exit 1
  fi
fi

build_pkgs=("${active_pkgs[@]}")
if [[ "$scoped_trimmed" != "all" ]]; then
  while IFS= read -r provider_pkg; do
    provider_pkg="$(printf '%s' "$provider_pkg" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    if [[ -n "$provider_pkg" ]] && ! contains_pkg "$provider_pkg" "${build_pkgs[@]}"; then
      build_pkgs+=(-p "$provider_pkg")
    fi
  done < <(python3 scripts/check-archive-bin-allowlist.py --print-provider-packages "${active_pkgs[@]}")
fi

target_args=(--tests)
bins_meta_path="${RUNNER_TEMP}/macos-pr-core-binaries-metadata.json"
cargo_meta_path="${RUNNER_TEMP}/macos-pr-core-cargo-metadata.json"
test_list_path="${RUNNER_TEMP}/macos-pr-core-list.json"
shard_manifest_path="${RUNNER_TEMP}/macos-pr-core-shard-manifest.json"
upload_manifest_path="${RUNNER_TEMP}/macos-pr-core-upload-manifest.json"
partition_dir="${RUNNER_TEMP}/partitioned-archives"

run_with_active_units() {
  if [[ -n "${CARGO_ACTIVE_UNITS_FILE:-}" ]]; then
    mkdir -p "$(dirname "$CARGO_ACTIVE_UNITS_FILE")"
    local tee_wrapper="$PWD/scripts/cargo-tee-active-units.sh"
    local real_cargo="${ORD_REAL_CARGO:-${CARGO:-}}"
    if [[ -z "$real_cargo" || "$real_cargo" == "$tee_wrapper" ]]; then
      real_cargo="$(command -v cargo)"
    fi
    env CARGO="$tee_wrapper" ORD_REAL_CARGO="$real_cargo" ORD_ACTIVE_UNITS_FILE="$CARGO_ACTIVE_UNITS_FILE" "$@"
  else
    "$@"
  fi
}

if [[ -n "${CARGO_ACTIVE_UNITS_FILE:-}" ]]; then
  run_with_active_units cargo-nextest nextest list --list-type binaries-only --message-format json --locked "${build_pkgs[@]}" "${target_args[@]}" > "$bins_meta_path"
else
  cargo nextest list --list-type binaries-only --message-format json --locked "${build_pkgs[@]}" "${target_args[@]}" > "$bins_meta_path"
fi

cargo metadata --format-version 1 --locked > "$cargo_meta_path"

if [[ "$include_ord_binary" == "true" && ! -f "${target_dir}/debug/ord" ]]; then
  if [[ -n "${CARGO_ACTIVE_UNITS_FILE:-}" ]]; then
    run_with_active_units cargo build --locked --message-format=json -p pqvcs-cli --bin ord > /dev/null
  else
    cargo build --locked -p pqvcs-cli --bin ord
  fi
fi

cargo nextest list --locked "${active_pkgs[@]}" "${target_args[@]}" --run-ignored all --message-format json > "$test_list_path"

nextest_bin="$(command -v cargo-nextest)"
cp "$nextest_bin" "${RUNNER_TEMP}/cargo-nextest"

partition_args=(
  scripts/partition-nextest-archive.py
  --target-dir "$target_dir"
  --cargo-metadata "$cargo_meta_path"
  --binaries-metadata "$bins_meta_path"
  --macos-weighted
  --ignore-manifest-shard-overhead
  --test-list-json "$test_list_path"
  --weights-file .config/macos-shard-weights.json
  --shard-count "$shard_count"
  --runner-concurrency 3
  --base-config .config/nextest.toml
  --output-dir "$partition_dir"
  --archive-prefix macos-pr-core-archive
  --zstd-level "$zstd_level"
  --manifest-output "$shard_manifest_path"
  --upload-manifest-output "$upload_manifest_path"
  --upload-helper-name macos-pr-core-helpers
  --upload-helper-path "$test_list_path"
  --upload-helper-path "${RUNNER_TEMP}/cargo-nextest"
)

if [[ "$include_ord_binary" == "true" ]]; then
  partition_args+=(--upload-extra-artifact "macos-ord-binary=${target_dir}/debug/ord")
fi

python3 "${partition_args[@]}"
