#!/usr/bin/env bash
# Build the pinned tree in an isolated git worktree on Linux or macOS and emit
# a key=value build record plus lightweight ELF or Mach-O section summaries for
# mismatch diagnostics.
#
# Compare two records from separated environments with:
#   cargo run -q --locked -p pqvcs-build-firewall --no-default-features -- \
#     compare-builds [--checksums-out repro-sha256sums.txt] record-a.txt record-b.txt

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: scripts/repro-record.sh --env-id <id> --work <dir> --out <record-file> [options]

Options:
  --target <triple>           Target triple (default: host from rustc -vV)
  --profile <release|release-dist>
                              Cargo profile (default: release-dist)
  --features <list>           Optional Cargo --features value
  --bin-out-dir <dir>         Optional directory to copy built ord and pqvcs-sign binaries
  --summary-out <file>        Optional ELF/Mach-O summary output for ord
  --sign-summary-out <file>   Optional ELF/Mach-O summary output for pqvcs-sign
EOF
  exit 2
}

env_id=""
work=""
out=""
target=""
profile="release-dist"
features=""
bin_out_dir=""
summary_out=""
sign_summary_out=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-id)
      [[ $# -ge 2 ]] || usage
      env_id="$2"
      shift 2
      ;;
    --work)
      [[ $# -ge 2 ]] || usage
      work="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || usage
      out="$2"
      shift 2
      ;;
    --target)
      [[ $# -ge 2 ]] || usage
      target="$2"
      shift 2
      ;;
    --profile)
      [[ $# -ge 2 ]] || usage
      profile="$2"
      shift 2
      ;;
    --features)
      [[ $# -ge 2 ]] || usage
      features="$2"
      shift 2
      ;;
    --bin-out-dir)
      [[ $# -ge 2 ]] || usage
      bin_out_dir="$2"
      shift 2
      ;;
    --summary-out)
      [[ $# -ge 2 ]] || usage
      summary_out="$2"
      shift 2
      ;;
    --sign-summary-out)
      [[ $# -ge 2 ]] || usage
      sign_summary_out="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage
      ;;
  esac
done

if [[ -z "$env_id" || -z "$work" || -z "$out" ]]; then
  usage
fi

if [[ "$profile" != "release" && "$profile" != "release-dist" ]]; then
  echo "error: --profile must be 'release' or 'release-dist' (got '$profile')" >&2
  exit 2
fi

abs_path() {
  python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1"
}

first_line() {
  local raw="$1"
  local line=""
  IFS= read -r line <<< "$raw" || true
  printf '%s\n' "$line" | tr '\r' ' ' | sed 's/[[:space:]]*$//'
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

write_binary_summary() {
  local bin_path="$1"
  local summary_path="$2"
  local resolved_target="$3"
  mkdir -p "$(dirname "$summary_path")"
  {
    printf 'file_size=%s\n' "$(wc -c < "$bin_path" | tr -d '[:space:]')"
    printf 'file_sha256=%s\n' "$(sha256_file "$bin_path")"
    case "$resolved_target" in
      *-unknown-linux-gnu)
        printf 'format=elf\n'
        if command -v readelf >/dev/null 2>&1; then
          printf '=== readelf -h ===\n'
          readelf -h "$bin_path"
          printf '=== readelf -SW ===\n'
          readelf -SW "$bin_path"
          printf '=== readelf -d ===\n'
          readelf -d "$bin_path"
        fi
        ;;
      *-apple-darwin)
        printf 'format=mach-o\n'
        if command -v otool >/dev/null 2>&1; then
          printf '=== otool -hv ===\n'
          otool -hv "$bin_path"
          printf '=== otool -l ===\n'
          otool -l "$bin_path"
        fi
        if command -v size >/dev/null 2>&1; then
          printf '=== size -m ===\n'
          size -m "$bin_path"
        fi
        ;;
    esac
  } > "$summary_path"
}

out="$(abs_path "$out")"
out_stem="${out%.*}"
if [[ -z "$summary_out" ]]; then
  summary_out="${out_stem}.summary.txt"
else
  summary_out="$(abs_path "$summary_out")"
fi
if [[ -z "$sign_summary_out" ]]; then
  sign_summary_out="${out_stem}.pqvcs-sign.summary.txt"
else
  sign_summary_out="$(abs_path "$sign_summary_out")"
fi

work="$(abs_path "$work")"
work="${work%/}"
if [[ -e "$work" ]]; then
  echo "error: work directory $work already exists" >&2
  exit 1
fi

repo="$(git rev-parse --show-toplevel)"
rustc_vv="$(rustc -vV)"
host_target="$(printf '%s\n' "$rustc_vv" | awk '!found && /^host: / { print $2; found=1 }')"
resolved_target="${target:-$host_target}"

case "$resolved_target" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu|x86_64-apple-darwin|aarch64-apple-darwin)
    ;;
  *)
    echo "error: unsupported POSIX repro target '$resolved_target'" >&2
    exit 2
    ;;
esac

mkdir -p "$(dirname "$work")"
git -C "$repo" worktree add --detach "$work" HEAD >/dev/null
cleanup() {
  git -C "$repo" worktree remove --force "$work" >/dev/null 2>&1 || true
}
trap cleanup EXIT

export LC_ALL=C
export TZ=UTC
epoch="$(git -C "$work" log -1 --format=%ct)"
export SOURCE_DATE_EPOCH="$epoch"

raw_cargo_home="${CARGO_HOME:-$HOME/.cargo}"
cargo_home="$(abs_path "$raw_cargo_home")"
cargo_home="${cargo_home%/}"

c_flags="-ffile-prefix-map=${work}=/src -ffile-prefix-map=${cargo_home}=/cargo -fdebug-prefix-map=${work}=/src -fdebug-prefix-map=${cargo_home}=/cargo"
common_rustflags="--remap-path-prefix=${work}=/src --remap-path-prefix=${cargo_home}=/cargo"

meta_key=""
meta_val=""
linker_version=""
extra_record_lines=()

case "$resolved_target" in
  *-unknown-linux-gnu)
    # Pin system cc/ld for deterministic Linux linking and match recorded linker_version.
    target_env_key="$(printf '%s' "$resolved_target" | tr '[:lower:]-' '[:upper:]_')"
    export "CARGO_TARGET_${target_env_key}_LINKER=cc"
    rust_flags="${common_rustflags} -C link-arg=-Wl,--build-id=none -C link-arg=-Wl,-z,pack-relative-relocs"
    cc_ld_out="$(cc -Wl,--version 2>&1 || true)"
    linker_version="$(printf '%s\n' "$cc_ld_out" | awk '!found && /(GNU ld|LLD|mold|gold)/ { print; found=1 }' | tr '\r\n' ' ' | sed 's/[[:space:]]*$//')"
    if [[ -z "$linker_version" ]] && command -v ld >/dev/null 2>&1; then
      ld_out="$(ld --version 2>&1 || true)"
      linker_version="$(first_line "$ld_out")"
    fi
    if [[ -z "$linker_version" ]]; then
      linker_version="$(first_line "$cc_ld_out")"
    fi
    meta_key="sysroot_version"
    ldd_out="$(ldd --version 2>&1 || true)"
    meta_val="$(first_line "$ldd_out")"
    ;;
  *-apple-darwin)
    export ZERO_AR_DATE=1
    rust_flags="${common_rustflags} -C link-arg=-Wl,-no_uuid"
    ld_v_out="$(ld -v 2>&1 || true)"
    linker_version="$(first_line "$ld_v_out")"
    sdk_ver="$(xcrun --show-sdk-version 2>/dev/null || true)"
    sdk_ver="$(printf '%s' "$sdk_ver" | tr -d '\r\n')"
    sdk_build="$(xcrun --show-sdk-build-version 2>/dev/null || true)"
    sdk_build="$(printf '%s' "$sdk_build" | tr -d '\r\n')"
    meta_key="sdk_version"
    if [[ -n "$sdk_build" ]]; then
      meta_val="${sdk_ver} (${sdk_build})"
    else
      meta_val="${sdk_ver}"
    fi
    extra_record_lines+=("zero_ar_date=1")
    ;;
esac

if [[ -z "$linker_version" || -z "$meta_val" ]]; then
  echo "error: could not determine linker_version or ${meta_key} for ${resolved_target}" >&2
  exit 1
fi

if [[ "$profile" == "release" ]]; then
  export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
else
  export CARGO_PROFILE_RELEASE_DIST_CODEGEN_UNITS=1
fi

export RUSTFLAGS="$rust_flags"
export CFLAGS="$c_flags"
export CXXFLAGS="$c_flags"
export CMAKE_C_FLAGS="$c_flags"
export CMAKE_CXX_FLAGS="$c_flags"
export CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="${work}/target"

rust_flags_record="${rust_flags//${work}/<work>}"
rust_flags_record="${rust_flags_record//${cargo_home}/<cargo-home>}"
c_flags_record="${c_flags//${work}/<work>}"
c_flags_record="${c_flags_record//${cargo_home}/<cargo-home>}"

cargo_args=(build --locked -p pqvcs-cli --bin ord -p pqvcs-sign --bin pqvcs-sign)
if [[ "$profile" == "release" ]]; then
  cargo_args+=(--release)
else
  cargo_args+=(--profile "$profile")
fi
if [[ -n "$target" ]]; then
  rustup target add "$target" >/dev/null
  cargo_args+=(--target "$target")
fi
if [[ -n "$features" ]]; then
  cargo_args+=(--features "$features")
fi

(
  cd "$work"
  cargo "${cargo_args[@]}"
)

if [[ -n "$target" ]]; then
  bin_dir="${work}/target/${target}/${profile}"
else
  bin_dir="${work}/target/${profile}"
fi
ord_bin="${bin_dir}/ord"
sign_bin="${bin_dir}/pqvcs-sign"

if [[ -n "$bin_out_dir" ]]; then
  resolved_bin_out="$(abs_path "$bin_out_dir")"
  mkdir -p "$resolved_bin_out"
  cp -f "$ord_bin" "${resolved_bin_out}/ord"
  cp -f "$sign_bin" "${resolved_bin_out}/pqvcs-sign"
  chmod 755 "${resolved_bin_out}/ord" "${resolved_bin_out}/pqvcs-sign"
fi

rustc_version="$(rustc -Vv | paste -sd ' ; ' - | sed 's/;/ ; /g; s/  */ /g; s/^ //; s/ $//')"
cargo_version="$(cargo -V)"
source_sha="$(git -C "$work" rev-parse HEAD)"
cargo_lock_sha="$(sha256_file "${work}/Cargo.lock")"
ord_sha="$(sha256_file "$ord_bin")"
sign_sha="$(sha256_file "$sign_bin")"

mkdir -p "$(dirname "$out")"
{
  printf 'env_id=%s\n' "$env_id"
  printf 'source_sha256=%s\n' "$source_sha"
  printf 'cargo_lock_sha256=%s\n' "$cargo_lock_sha"
  printf 'rustc_version=%s\n' "$rustc_version"
  printf 'cargo_version=%s\n' "$cargo_version"
  printf 'target=%s\n' "$resolved_target"
  printf 'linker_version=%s\n' "$linker_version"
  printf '%s=%s\n' "$meta_key" "$meta_val"
  printf 'source_date_epoch=%s\n' "$epoch"
  printf 'rustflags=%s\n' "$rust_flags_record"
  printf 'cflags=%s\n' "$c_flags_record"
  for extra in "${extra_record_lines[@]}"; do
    printf '%s\n' "$extra"
  done
  printf 'artifact.ord=%s\n' "$ord_sha"
  printf 'artifact.pqvcs-sign=%s\n' "$sign_sha"
} > "$out"

write_binary_summary "$ord_bin" "$summary_out" "$resolved_target"
write_binary_summary "$sign_bin" "$sign_summary_out" "$resolved_target"

echo "wrote $out"
echo "wrote $summary_out"
echo "wrote $sign_summary_out"
