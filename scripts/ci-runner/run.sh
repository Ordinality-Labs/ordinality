#!/usr/bin/env bash
# Run GitHub Actions check jobs on this machine in throwaway rootless Podman containers,
# one job each.
#
#   scripts/ci-runner/run.sh                # check jobs until stopped (Ctrl-C or kill)
#   scripts/ci-runner/run.sh --once         # take one job and exit
#   scripts/ci-runner/run.sh --build-only   # build or update the image and exit
#   scripts/ci-runner/run.sh --warm-cache   # seed the check caches from remote main
#
# The repository variable ORD_RUNNER=ord-local routes the Linux check job here. One run can
# also be sent here with `gh workflow run check.yml --ref <branch> -f runner=ord-local`.
# Needs: podman, gh logged in with admin on the repository (for the registration token).
set -euo pipefail
once= build_only= warm_cache=
for arg in "$@"; do
  case "$arg" in
    --once) once=1 ;;
    --build-only) build_only=1 ;;
    --warm-cache) warm_cache=1 ;;
    *) echo "usage: $0 [--once] [--build-only | --warm-cache]" >&2; exit 2 ;;
  esac
done
if [[ -n "$warm_cache" && ( -n "$once$build_only" || "${ORD_CACHE:-1}" = 0 ) ]]; then
  echo "--warm-cache requires caching enabled and no other flags" >&2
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
runner_env=()
LABELS=ord-local
CPUS="${ORD_RUNNER_CPUS:-6}"
MEMORY="${ORD_RUNNER_MEMORY:-7g}"
if [[ -z "$build_only" && "${ORD_CACHE:-1}" != 0 ]]; then
  CACHE_DIR="${ORD_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/ord-ci}"
  if mkdir -p "$CACHE_DIR"/{cargo-registry,cargo-git,advisory-dbs,sccache} &&
    { exec {cache_lock}>>"$CACHE_DIR/.lock"; }; then
    CACHE_DIR="$(cd "$CACHE_DIR" && pwd -P)"
    # Podman's overlay lowerdirs must stay unchanged while a check container uses them.
    if [[ -n "$warm_cache" ]]; then
      if ! flock -xn "$cache_lock"; then
        echo "Cache is in use at $CACHE_DIR. Stop the check runners before warming it." >&2
        exit 1
      fi
      mount_mode=rw
    else
      flock -s "$cache_lock"
      mount_mode=O
    fi
    volumes=(
      --userns=keep-id:uid=1001,gid=1001
      -v "$CACHE_DIR/cargo-registry:/home/runner/.cargo/registry:$mount_mode"
      -v "$CACHE_DIR/cargo-git:/home/runner/.cargo/git:$mount_mode"
      -v "$CACHE_DIR/advisory-dbs:/home/runner/.cargo/advisory-dbs:$mount_mode"
      -v "$CACHE_DIR/sccache:/home/runner/.cache/sccache:$mount_mode"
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
if [[ -n "$warm_cache" ]]; then
  # Fetch on the host using its own Git credential helper. The container only
  # receives the tracked files from the canonical main tip over stdin.
  source_dir="$(mktemp -d)"
  trap 'rm -rf "$source_dir"' EXIT
  git clone --quiet --bare --depth 1 --single-branch --branch main \
    "https://github.com/$REPO.git" "$source_dir/main.git"
  commit="$(git -C "$source_dir/main.git" rev-parse refs/heads/main)"
  echo "Warming $CACHE_DIR from $REPO main at $commit"
  git -C "$source_dir/main.git" archive "$commit" | podman run --rm -i \
    --cpus "$CPUS" --memory "$MEMORY" -e CARGO_BUILD_JOBS="$CPUS" \
    "${volumes[@]}" "${runner_env[@]}" \
    --entrypoint /usr/local/lib/ord-ci/warm-cache.sh "$IMAGE" "${REPO##*/}"
  exit 0
fi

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
  if RUNNER_TOKEN="$token" podman run --rm --name "$name" \
    --cpus "$CPUS" --memory "$MEMORY" \
    -e RUNNER_URL="https://github.com/$REPO" -e RUNNER_TOKEN -e RUNNER_NAME="$name" \
    -e RUNNER_LABELS="$LABELS" -e CARGO_BUILD_JOBS="$CPUS" \
    "${volumes[@]}" "${runner_env[@]}" \
    -e ACTIONS_RUNNER_RETURN_VERSION_DEPRECATED_EXIT_CODE=1 \
    "$IMAGE"; then
    backoff=5
  else
    status=$?
    failed=1
    echo "$(date -Is) runner $name exited with $status" >&2
    if [ -n "$once" ]; then
      exit "$status"
    fi
  fi
  unset token
  [ -n "$once" ] && break
  if [ "$failed" -eq 1 ]; then
    wait_before_retry
  fi
done
