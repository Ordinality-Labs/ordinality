#!/usr/bin/env bash
# Run GitHub Actions check jobs on this machine in throwaway rootless Podman containers,
# one job each.
#
#   scripts/ci-runner/run.sh                # check jobs until stopped (Ctrl-C or kill)
#   scripts/ci-runner/run.sh --once         # take one job and exit
#   scripts/ci-runner/run.sh --build-only   # build or update the image and exit
#   scripts/ci-runner/run.sh --warm-cache [--if-stale] [--wait-timeout SECS]
#                                           # seed the check caches from remote main
#
# The repository variable ORD_RUNNER=ord-local routes the Linux check job here. One run can
# also be sent here with `gh workflow run check.yml --ref <branch> -f runner=ord-local`.
# Needs: podman, gh logged in with admin on the repository (for the registration token).
set -euo pipefail
once= build_only= warm_cache= if_stale=
wait_timeout_arg=
wait_timeout_set=
usage() {
  echo "usage: $0 [--once] [--build-only | --warm-cache [--if-stale]] [--wait-timeout SECS]" >&2
  exit 2
}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --once) once=1; shift ;;
    --build-only) build_only=1; shift ;;
    --warm-cache) warm_cache=1; shift ;;
    --if-stale) if_stale=1; shift ;;
    --wait-timeout)
      [[ $# -ge 2 ]] || usage
      wait_timeout_arg="$2"
      wait_timeout_set=1
      shift 2
      ;;
    --wait-timeout=*)
      wait_timeout_arg="${1#--wait-timeout=}"
      wait_timeout_set=1
      shift
      ;;
    *) usage ;;
  esac
done
if [[ -n "$if_stale" && -z "$warm_cache" ]]; then
  echo "--if-stale requires --warm-cache" >&2
  exit 2
fi
if [[ -n "$warm_cache" && ( -n "$once$build_only" || "${ORD_CACHE:-1}" = 0 ) ]]; then
  echo "--warm-cache requires caching enabled and no other flags" >&2
  exit 2
fi
if [[ -n "$wait_timeout_set" ]]; then
  warm_wait_timeout="$wait_timeout_arg"
  refresh_wait_timeout="$wait_timeout_arg"
else
  warm_wait_timeout="${ORD_WARM_WAIT_TIMEOUT:-300}"
  refresh_wait_timeout="${ORD_CACHE_REFRESH_WAIT_TIMEOUT:-60}"
fi
refresh_check_interval="${ORD_REFRESH_CHECK_INTERVAL:-5}"
main_poll_interval="${ORD_MAIN_POLL_INTERVAL:-60}"
for timeout_val in "$warm_wait_timeout" "$refresh_wait_timeout"; do
  if [[ ! "$timeout_val" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "wait timeout must be a non-negative number: $timeout_val" >&2
    exit 2
  fi
done
if [[ ! "$main_poll_interval" =~ ^[0-9]+$ ]]; then
  echo "main poll interval must be a non-negative integer: $main_poll_interval" >&2
  exit 2
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="${ORD_REPO:-}"
if [[ -z "$REPO" ]]; then
  origin_url="$(git -C "$HERE/../.." remote get-url origin 2>/dev/null || true)"
  case "$origin_url" in
    https://github.com/*) REPO="${origin_url#https://github.com/}" ;;
    http://github.com/*) REPO="${origin_url#http://github.com/}" ;;
    git@github.com:*) REPO="${origin_url#git@github.com:}" ;;
    ssh://git@github.com/*) REPO="${origin_url#ssh://git@github.com/}" ;;
  esac
  REPO="${REPO%.git}"
fi
if [[ ! "$REPO" =~ ^[^/]+/[^/]+$ ]]; then
  echo "could not determine OWNER/REPO from origin; set ORD_REPO=OWNER/REPO" >&2
  exit 2
fi

TOOLCHAIN_FILE="$HERE/../../rust-toolchain.toml"
# Check jobs get private overlays of the host caches. Their writes stay in each container's
# overlay and are discarded; only --warm-cache mounts the host caches read/write.
volumes=()
rw_volumes=()
runner_env=()
cache_lock=
refresh_lock=
LABELS=ord-local
CPUS="${ORD_RUNNER_CPUS:-6}"
MEMORY="${ORD_RUNNER_MEMORY:-7g}"
if [[ -z "$build_only" && "${ORD_CACHE:-1}" != 0 ]]; then
  CACHE_DIR="${ORD_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/ord-ci}"
  if mkdir -p "$CACHE_DIR"/{cargo-registry,cargo-git,advisory-dbs,sccache} &&
    { exec {cache_lock}>>"$CACHE_DIR/.lock"; } &&
    { exec {refresh_lock}>>"$CACHE_DIR/.refresh-lock"; }; then
    CACHE_DIR="$(cd "$CACHE_DIR" && pwd -P)"
    # Podman's overlay lowerdirs must stay unchanged while a check container uses them.
    # Lock order is always refresh_lock -> cache_lock:
    # - Check containers take shared refresh_lock, then shared cache_lock, then drop refresh_lock.
    # - Cache warmers take exclusive refresh_lock (gating new containers) then bounded exclusive
    #   cache_lock (waiting for active containers to finish) before mounting rw_volumes.
    volumes=(
      --userns=keep-id:uid=1001,gid=1001
      -v "$CACHE_DIR/cargo-registry:/home/runner/.cargo/registry:O"
      -v "$CACHE_DIR/cargo-git:/home/runner/.cargo/git:O"
      -v "$CACHE_DIR/advisory-dbs:/home/runner/.cargo/advisory-dbs:O"
      -v "$CACHE_DIR/sccache:/home/runner/.cache/sccache:O"
    )
    rw_volumes=(
      --userns=keep-id:uid=1001,gid=1001
      -v "$CACHE_DIR/cargo-registry:/home/runner/.cargo/registry:rw"
      -v "$CACHE_DIR/cargo-git:/home/runner/.cargo/git:rw"
      -v "$CACHE_DIR/advisory-dbs:/home/runner/.cargo/advisory-dbs:rw"
      -v "$CACHE_DIR/sccache:/home/runner/.cache/sccache:rw"
    )
    runner_env=(-e SCCACHE_DIR=/home/runner/.cache/sccache)
  elif [[ -n "$warm_cache" ]]; then
    echo "Could not initialize cache at $CACHE_DIR" >&2
    exit 1
  else
    echo "Warning: could not initialize cache at $CACHE_DIR. Running without host caches." >&2
  fi
fi

# The pinned toolchain is baked into the image, so the tag is a hash of every build input:
# a toolchain bump or a change here builds a new image instead of reusing a stale one.
toolchain="$(sed -n 's/^channel *= *"\([^"]*\)".*/\1/p' "$TOOLCHAIN_FILE")"
components="$(sed -n 's/^components *= *\[\(.*\)\].*/\1/p' "$TOOLCHAIN_FILE" | tr -d '"' | tr ',' ' ' | xargs)"
: "${toolchain:?no channel in $TOOLCHAIN_FILE}"
inputs="$(cat "$HERE/Containerfile" "$HERE/entrypoint.sh" "$HERE/warm-cache.sh" "$TOOLCHAIN_FILE" | sha256sum | cut -c1-12)"
IMAGE="${ORD_RUNNER_IMAGE:-localhost/ord-ci-runner:$toolchain-$inputs}"
runner_version="$(sed -n 's/^ARG RUNNER_VERSION=\([^[:space:]]*\).*/\1/p' "$HERE/Containerfile")"
: "${runner_version:?no RUNNER_VERSION in $HERE/Containerfile}"
if [[ -z "$warm_cache" ]] && ! python3 "$HERE/runner_staleness.py" "$runner_version" "$REPO"; then
  echo "$(date -Is) warning: actions-runner release staleness is unknown" >&2
fi

if ! podman image exists "$IMAGE"; then
  podman build -t "$IMAGE" --build-arg RUST_TOOLCHAIN="$toolchain" \
    --build-arg RUST_COMPONENTS="$components" "$HERE"
fi
if [ -n "$build_only" ]; then
  echo "image $IMAGE is ready"
  exit 0
fi
remote_main_sha() {
  git ls-remote "https://github.com/$REPO.git" refs/heads/main 2>/dev/null | awk 'NR==1 {print $1}'
}

cache_is_stale() {
  [[ -n "${CACHE_DIR:-}" ]] || return 1
  local remote_sha warmed_sha
  remote_sha="$(remote_main_sha)" || return 1
  [[ -n "$remote_sha" ]] || return 1
  warmed_sha="$(cat "$CACHE_DIR/.warmed-sha" 2>/dev/null || true)"
  [[ "$remote_sha" != "$warmed_sha" ]]
}

flock_x_bounded() {
  local fd="$1" timeout="$2"
  if [[ "$timeout" =~ ^0+(\.0+)?$ ]]; then
    flock -xn "$fd"
  else
    flock -x -w "$timeout" "$fd"
  fi
}

refresh_in_progress() {
  [[ -n "$refresh_lock" ]] || return 1
  if flock -sn "$refresh_lock"; then
    flock -u "$refresh_lock"
    return 1
  fi
  return 0
}

container_is_idle() {
  local cname="$1" procs
  procs="$(podman top "$cname" comm 2>/dev/null)" || return 1
  grep -Eq '^[[:space:]]*Runner\.Listener[[:space:]]*$' <<< "$procs" &&
    ! grep -Eq '^[[:space:]]*Runner\.Worker[[:space:]]*$' <<< "$procs"
}

warm_host_cache() {
  # Fetch on the host using its own Git credential helper. The container only
  # receives the tracked files from the canonical main tip over stdin.
  local source_dir commit status=0
  source_dir="$(mktemp -d)"
  if git clone --quiet --bare --depth 1 --single-branch --branch main \
      "https://github.com/$REPO.git" "$source_dir/main.git"; then
    commit="$(git -C "$source_dir/main.git" rev-parse refs/heads/main)"
    echo "$(date -Is) Warming $CACHE_DIR from $REPO main at $commit"
    if git -C "$source_dir/main.git" archive "$commit" | podman run --rm -i \
        --cpus "$CPUS" --memory "$MEMORY" -e CARGO_BUILD_JOBS="$CPUS" \
        "${rw_volumes[@]}" "${runner_env[@]}" \
        --entrypoint /usr/local/lib/ord-ci/warm-cache.sh "$IMAGE" "${REPO##*/}"; then
      printf '%s\n' "$commit" > "$CACHE_DIR/.warmed-sha"
    else
      status=$?
    fi
  else
    status=$?
  fi
  rm -rf "$source_dir"
  return "$status"
}

maybe_refresh_cache() {
  [[ -n "$cache_lock" && -n "$refresh_lock" ]] || return 0
  local remote_sha warmed_sha
  remote_sha="$(remote_main_sha)" || return 0
  [[ -n "$remote_sha" ]] || return 0
  warmed_sha="$(cat "$CACHE_DIR/.warmed-sha" 2>/dev/null || true)"
  [[ "$remote_sha" != "$warmed_sha" ]] || return 0
  # Coordinate refreshes via refresh_lock so concurrent runners drain instead of
  # repeatedly skipping updates while shared cache locks overlap.
  if ! flock -xn "$refresh_lock"; then
    echo "$(date -Is) cache refresh already in progress; waiting before next job" >&2
    flock -s "$refresh_lock"
    flock -u "$refresh_lock"
    return 0
  fi
  # Re-check after acquiring refresh_lock in case another runner just warmed it.
  warmed_sha="$(cat "$CACHE_DIR/.warmed-sha" 2>/dev/null || true)"
  if [[ "$remote_sha" != "$warmed_sha" ]]; then
    if flock_x_bounded "$cache_lock" "$refresh_wait_timeout"; then
      warmed_sha="$(cat "$CACHE_DIR/.warmed-sha" 2>/dev/null || true)"
      if [[ "$remote_sha" != "$warmed_sha" ]]; then
        if ! warm_host_cache; then
          echo "$(date -Is) warning: automatic cache refresh failed; continuing with existing cache" >&2
        fi
      fi
      flock -u "$cache_lock"
    else
      echo "$(date -Is) cache refresh timed out after ${refresh_wait_timeout}s waiting for active runners; continuing with existing cache" >&2
    fi
  fi
  flock -u "$refresh_lock"
}

if [[ -n "$warm_cache" ]]; then
  if [[ -n "$if_stale" ]]; then
    remote_sha="$(remote_main_sha)" || true
    warmed_sha="$(cat "$CACHE_DIR/.warmed-sha" 2>/dev/null || true)"
    if [[ -n "$remote_sha" && "$remote_sha" == "$warmed_sha" ]]; then
      echo "$(date -Is) Cache at $CACHE_DIR is already warm at $remote_sha"
      exit 0
    fi
  fi
  if ! flock_x_bounded "$refresh_lock" "$warm_wait_timeout"; then
    echo "Another cache refresh holds $CACHE_DIR/.refresh-lock after waiting ${warm_wait_timeout}s." >&2
    exit 1
  fi
  if ! flock_x_bounded "$cache_lock" "$warm_wait_timeout"; then
    flock -u "$refresh_lock"
    echo "Cache is still in use at $CACHE_DIR after waiting ${warm_wait_timeout}s for active runners to finish." >&2
    exit 1
  fi
  warm_status=0
  if [[ -n "$if_stale" ]]; then
    remote_sha="$(remote_main_sha)" || true
    warmed_sha="$(cat "$CACHE_DIR/.warmed-sha" 2>/dev/null || true)"
    if [[ -n "$remote_sha" && "$remote_sha" == "$warmed_sha" ]]; then
      echo "$(date -Is) Cache at $CACHE_DIR is already warm at $remote_sha"
    else
      warm_host_cache || warm_status=$?
    fi
  else
    warm_host_cache || warm_status=$?
  fi
  flock -u "$cache_lock"
  flock -u "$refresh_lock"
  exit "$warm_status"
fi

active_container=
cleanup_active_container() {
  if [[ -n "$active_container" ]]; then
    podman stop -t 10 "$active_container" >/dev/null 2>&1 || true
  fi
  exit 143
}
trap cleanup_active_container INT TERM

backoff=5
wait_before_retry() {
  echo "$(date -Is) retrying in ${backoff}s" >&2
  sleep "$backoff"
  if [ "$backoff" -lt 60 ]; then
    backoff=$((backoff * 2))
    if [ "$backoff" -gt 60 ]; then
      backoff=60
    fi
  fi
}

while :; do
  maybe_refresh_cache
  if ! visibility="$(gh api "repos/$REPO" --jq .visibility)" || [ "$visibility" != private ]; then
    echo "refusing to register a desktop runner without confirmed private repository visibility: $REPO" >&2
    exit 1
  fi
  fork_workflows="$(gh api "repos/$REPO/actions/permissions/fork-pr-workflows-private-repos" \
    --jq .run_workflows_from_fork_pull_requests)" || fork_workflows=unknown
  if [ "$fork_workflows" = true ]; then
    echo "refusing to register a desktop runner because fork PR workflows are enabled: $REPO" >&2
    exit 1
  elif [ "$fork_workflows" != false ]; then
    echo "warning: could not verify fork PR workflow settings for private repository $REPO; keep them disabled" >&2
  fi
  token_status=0
  token="$(gh api -X POST "repos/$REPO/actions/runners/registration-token" --jq .token)" || token_status=$?
  if [ "$token_status" -ne 0 ]; then
    echo "$(date -Is) could not get a runner registration token" >&2
    if [ -n "$once" ]; then
      exit "$token_status"
    fi
    wait_before_retry
    continue
  fi
  name="$LABELS-$(hostname)-$(date +%s)-$$"
  echo "$(date -Is) runner $name waiting for a job"
  # The token goes in through the environment of this one container, never on a command line
  # that other users could read, and the runner forgets it after registering.
  # GitHub's launcher turns a version-deprecation rejection into exit 0 unless
  # ACTIONS_RUNNER_RETURN_VERSION_DEPRECATED_EXIT_CODE is set, which would skip the backoff below.
  failed=0
  stopped_for_refresh=0
  if [[ -n "$cache_lock" && -n "$refresh_lock" ]]; then
    flock -s "$refresh_lock"
    flock -s "$cache_lock"
    flock -u "$refresh_lock"
  fi
  active_container="$name"
  RUNNER_TOKEN="$token" podman run --rm --name "$name" \
    --cpus "$CPUS" --memory "$MEMORY" \
    -e RUNNER_URL="https://github.com/$REPO" -e RUNNER_TOKEN -e RUNNER_NAME="$name" \
    -e RUNNER_LABELS="$LABELS" -e CARGO_BUILD_JOBS="$CPUS" \
    "${volumes[@]}" "${runner_env[@]}" \
    -e ACTIONS_RUNNER_RETURN_VERSION_DEPRECATED_EXIT_CODE=1 \
    "$IMAGE" &
  container_pid=$!
  last_main_poll="$SECONDS"
  while kill -0 "$container_pid" 2>/dev/null; do
    need_refresh=0
    if refresh_in_progress; then
      need_refresh=1
    elif [[ -n "$cache_lock" && $((SECONDS - last_main_poll)) -ge "$main_poll_interval" ]]; then
      last_main_poll="$SECONDS"
      if cache_is_stale; then
        need_refresh=1
      fi
    fi
    if [[ "$need_refresh" -eq 1 ]] && container_is_idle "$name"; then
      echo "$(date -Is) stopping idle runner $name to refresh cache"
      stopped_for_refresh=1
      podman stop -t 10 "$name" >/dev/null 2>&1 || true
      break
    fi
    sleep "$refresh_check_interval"
  done
  status=0
  wait "$container_pid" || status=$?
  active_container=
  if [[ -n "$cache_lock" ]]; then
    flock -u "$cache_lock"
  fi
  unset token
  if [[ "$stopped_for_refresh" -eq 1 ]]; then
    backoff=5
    continue
  fi
  if [[ "$status" -eq 0 ]]; then
    backoff=5
  else
    failed=1
    echo "$(date -Is) runner $name exited with $status" >&2
    if [ -n "$once" ]; then
      exit "$status"
    fi
  fi
  [ -n "$once" ] && break
  if [ "$failed" -eq 1 ]; then
    wait_before_retry
  fi
done
