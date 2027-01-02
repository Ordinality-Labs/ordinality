#!/usr/bin/env bash
set -euo pipefail

platform="${1:?usage: ci-gate-platform.sh <windows|macos>}"
is_ok() { [[ "$1" == "skipped" || "$1" == "success" ]]; }

echo "${platform} top-level gate: scope=${SCOPE_RESULT:-}, skip=${SCOPE_SKIP:-}, required=${PLATFORM_REQUIRED:-}, checks=${PLATFORM_CHECKS_RESULT:-}"
[[ "${SCOPE_RESULT:-}" == "success" ]] || { echo "Scope classification failed, was cancelled, or did not complete."; exit 1; }

if [[ "${SCOPE_SKIP:-}" == "true" ]]; then
  if is_ok "${PLATFORM_CHECKS_RESULT:-skipped}"; then
    echo "${platform} checks were skipped for draft pull request."
    exit 0
  fi
  echo "Draft pull request had unexpected ${platform} job result (${PLATFORM_CHECKS_RESULT:-})."
  exit 1
fi

if [[ "${PLATFORM_REQUIRED:-false}" == "true" ]]; then
  if [[ "${PLATFORM_CHECKS_RESULT:-}" == "success" ]]; then
    echo "${platform} checks passed."
    exit 0
  fi
  echo "${platform}_checks failed, was cancelled, or was unexpectedly skipped (result=${PLATFORM_CHECKS_RESULT:-})."
  exit 1
fi

if is_ok "${PLATFORM_CHECKS_RESULT:-skipped}"; then
  echo "${platform} checks were skipped because this run did not require ${platform} checks."
  exit 0
fi

echo "${platform}_checks failed or was cancelled (result=${PLATFORM_CHECKS_RESULT:-})."
exit 1
