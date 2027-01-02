#!/usr/bin/env bash
set -euo pipefail

[[ -z "${SCOPE_MACOS_FAULT+x}" ]] && { [[ "${SCOPE_MACOS_RUST:-false}" == "true" ]] && SCOPE_MACOS_FAULT="${SCOPE_FAULT:-false}" || SCOPE_MACOS_FAULT="false"; }
[[ -z "${SCOPE_MACOS_NO_DEFAULT+x}" ]] && { [[ "${SCOPE_MACOS_RUST:-false}" == "true" ]] && SCOPE_MACOS_NO_DEFAULT="${SCOPE_NO_DEFAULT:-false}" || SCOPE_MACOS_NO_DEFAULT="false"; }
[[ -z "${SCOPE_MACOS_PR_CORE+x}" ]] && SCOPE_MACOS_PR_CORE="${SCOPE_MACOS_RUST:-false}"
[[ -z "${SCOPE_MACOS_CLIPPY+x}" ]] && SCOPE_MACOS_CLIPPY="${SCOPE_MACOS_RUST:-false}"

is_ok() { [[ "$1" == "skipped" || "$1" == "success" ]]; }
all_ok() { for r in "$@"; do is_ok "$r" || return 1; done; }
req_ok() { [[ "$1" == "true" ]] && [[ "$2" == "success" ]] || { [[ "$1" != "true" ]] && is_ok "$2"; }; }
chk_bool() { for p in "$@"; do local k="${p%%:*}" v="${p#*:}"; [[ "$v" == "true" || "$v" == "false" ]] || { echo "Invalid macOS scope flag $k='$v'."; exit 1; }; done; }
chk_job() { local req="$1" j="$2" r="$3"; if [[ "$req" == "true" ]]; then [[ "$r" == "success" ]] || { echo "$j failed, was cancelled, or was unexpectedly skipped (result=$r)."; failed=1; }; else is_ok "$r" || { echo "$j failed or was cancelled (result=$r)."; failed=1; }; fi; }

echo "scope result: ${SCOPE_RESULT:-success} (skip=${SCOPE_SKIP:-false}, macos_rust=${SCOPE_MACOS_RUST:-}, macos_pr_core=$SCOPE_MACOS_PR_CORE, macos_clippy=$SCOPE_MACOS_CLIPPY, macos_specific=${SCOPE_MACOS_SPECIFIC:-}, cache_pruning=${SCOPE_CACHE_PRUNING:-}, fault=${SCOPE_FAULT:-}, no_default=${SCOPE_NO_DEFAULT:-}, macos_fault=$SCOPE_MACOS_FAULT, macos_no_default=$SCOPE_MACOS_NO_DEFAULT, lanes=${MACOS_SECONDARY_LANES:-}, event=${EVENT_NAME:-}, full_ci=${FULL_CI:-})"

for p in \
  "macos_build:${MACOS_BUILD_RESULT:-skipped}" \
  "macos_clippy:${MACOS_CLIPPY_RESULT:-skipped}" \
  "macos_pr_core_build:${MACOS_PR_CORE_BUILD_RESULT:-skipped}" \
  "macos_pr_core_shard:${MACOS_PR_CORE_SHARD_RESULT:-skipped}" \
  "macos_shard:${MACOS_SHARD_RESULT:-skipped}" \
  "macos_secondary:${MACOS_SECONDARY_RESULT:-skipped}" \
  "macos_ord_tui:${MACOS_ORD_TUI_RESULT:-skipped}" \
  "macos_vscode_extension:${MACOS_VSCODE_EXTENSION_RESULT:-skipped}"; do
  echo "${p%%:*} result: ${p#*:}"
done

[[ "${SCOPE_RESULT:-success}" == "success" ]] || { echo "Scope classification failed, was cancelled, or did not complete."; exit 1; }

need_ord_tui=false; [[ "${SCOPE_ORD_TUI:-}" == "true" ]] && need_ord_tui=true
ord_tui_ok=false; req_ok "$need_ord_tui" "${MACOS_ORD_TUI_RESULT:-skipped}" && ord_tui_ok=true
need_vscode_extension=false; [[ "${SCOPE_VSCODE_EXTENSION:-}" == "true" ]] && need_vscode_extension=true
vscode_extension_ok=false; req_ok "$need_vscode_extension" "${MACOS_VSCODE_EXTENSION_RESULT:-skipped}" && vscode_extension_ok=true
std_pr=false; [[ "${EVENT_NAME:-}" == "pull_request" && "${FULL_CI:-}" != "true" && "${SCOPE_MACOS_SPECIFIC:-}" != "true" ]] && std_pr=true

if [[ "${SCOPE_SKIP:-false}" == "true" ]]; then
  if all_ok "${MACOS_BUILD_RESULT:-skipped}" "${MACOS_CLIPPY_RESULT:-skipped}" "${MACOS_PR_CORE_BUILD_RESULT:-skipped}" "${MACOS_PR_CORE_SHARD_RESULT:-skipped}" "${MACOS_SHARD_RESULT:-skipped}" "${MACOS_SECONDARY_RESULT:-skipped}" "${MACOS_ORD_TUI_RESULT:-skipped}" "${MACOS_VSCODE_EXTENSION_RESULT:-skipped}"; then
    echo "macOS checks were skipped for draft pull request."
    exit 0
  fi
  echo "Draft pull request had unexpected macOS job result."
  exit 1
elif [[ "${SCOPE_MACOS_RUST:-}" != "true" ]]; then
  chk_bool "macos_fault:$SCOPE_MACOS_FAULT" "macos_no_default:$SCOPE_MACOS_NO_DEFAULT"
  req_sec=false; [[ ( "$SCOPE_MACOS_FAULT" == "true" || "$SCOPE_MACOS_NO_DEFAULT" == "true" ) && "$std_pr" != "true" ]] && req_sec=true
  macos_secondary_ok=false; req_ok "$req_sec" "${MACOS_SECONDARY_RESULT:-skipped}" && macos_secondary_ok=true
  if all_ok "${MACOS_BUILD_RESULT:-skipped}" "${MACOS_CLIPPY_RESULT:-skipped}" "${MACOS_PR_CORE_BUILD_RESULT:-skipped}" "${MACOS_PR_CORE_SHARD_RESULT:-skipped}" "${MACOS_SHARD_RESULT:-skipped}" && [[ "$macos_secondary_ok" == "true" && "$ord_tui_ok" == "true" && "$vscode_extension_ok" == "true" ]]; then
    echo "macOS Rust checks were skipped because this run did not require macOS Rust checks."
    exit 0
  fi
  echo "macOS job had unexpected result when macOS Rust checks were not required (build=${MACOS_BUILD_RESULT:-}, clippy=${MACOS_CLIPPY_RESULT:-}, pr_core_build=${MACOS_PR_CORE_BUILD_RESULT:-}, pr_core_shard=${MACOS_PR_CORE_SHARD_RESULT:-}, shard=${MACOS_SHARD_RESULT:-}, secondary=${MACOS_SECONDARY_RESULT:-}, ord_tui=${MACOS_ORD_TUI_RESULT:-}, vscode_extension=${MACOS_VSCODE_EXTENSION_RESULT:-}, macos_fault=$SCOPE_MACOS_FAULT, macos_no_default=$SCOPE_MACOS_NO_DEFAULT)."
  exit 1
fi

if [[ "$std_pr" == "true" ]]; then
  chk_bool "macos_pr_core:$SCOPE_MACOS_PR_CORE" "macos_clippy:$SCOPE_MACOS_CLIPPY"
  macos_clippy_ok=false; req_ok "$SCOPE_MACOS_CLIPPY" "${MACOS_CLIPPY_RESULT:-skipped}" && macos_clippy_ok=true
  macos_pr_core_ok=false; req_ok "$SCOPE_MACOS_PR_CORE" "${MACOS_PR_CORE_BUILD_RESULT:-skipped}" && req_ok "$SCOPE_MACOS_PR_CORE" "${MACOS_PR_CORE_SHARD_RESULT:-skipped}" && macos_pr_core_ok=true
  if all_ok "${MACOS_BUILD_RESULT:-skipped}" "${MACOS_SHARD_RESULT:-skipped}" "${MACOS_SECONDARY_RESULT:-skipped}" && [[ "$macos_clippy_ok" == "true" && "$macos_pr_core_ok" == "true" && "$ord_tui_ok" == "true" && "$vscode_extension_ok" == "true" ]]; then
    echo "macOS scoped PR checks passed; unaffected or full-suite lanes skipped on standard pull request."
    exit 0
  fi
  echo "Standard pull request had unexpected macOS job result (clippy=${MACOS_CLIPPY_RESULT:-} [req=$SCOPE_MACOS_CLIPPY], pr_core_build=${MACOS_PR_CORE_BUILD_RESULT:-}, pr_core_shard=${MACOS_PR_CORE_SHARD_RESULT:-} [req=$SCOPE_MACOS_PR_CORE], build=${MACOS_BUILD_RESULT:-}, shard=${MACOS_SHARD_RESULT:-}, secondary=${MACOS_SECONDARY_RESULT:-}, ord_tui=${MACOS_ORD_TUI_RESULT:-}, vscode_extension=${MACOS_VSCODE_EXTENSION_RESULT:-})."
  exit 1
fi

chk_bool "fault:${SCOPE_FAULT:-}" "no_default:${SCOPE_NO_DEFAULT:-}" "macos_fault:$SCOPE_MACOS_FAULT" "macos_no_default:$SCOPE_MACOS_NO_DEFAULT" "macos_pr_core:$SCOPE_MACOS_PR_CORE" "macos_clippy:$SCOPE_MACOS_CLIPPY"
failed=0
chk_job true macos_build "${MACOS_BUILD_RESULT:-skipped}"
chk_job true macos_clippy "${MACOS_CLIPPY_RESULT:-skipped}"
chk_job true macos_shard "${MACOS_SHARD_RESULT:-skipped}"
chk_job false macos_pr_core_build "${MACOS_PR_CORE_BUILD_RESULT:-skipped}"
chk_job false macos_pr_core_shard "${MACOS_PR_CORE_SHARD_RESULT:-skipped}"
req_sec=false; [[ "$SCOPE_MACOS_FAULT" == "true" || "$SCOPE_MACOS_NO_DEFAULT" == "true" ]] && req_sec=true
chk_job "$req_sec" macos_secondary "${MACOS_SECONDARY_RESULT:-skipped}"
[[ "$ord_tui_ok" == "true" ]] || { echo "macos_ord_tui failed, was cancelled, or did not complete (result=${MACOS_ORD_TUI_RESULT:-}, required=$need_ord_tui)."; failed=1; }
[[ "$vscode_extension_ok" == "true" ]] || { echo "macos_vscode_extension failed, was cancelled, or did not complete (result=${MACOS_VSCODE_EXTENSION_RESULT:-}, required=$need_vscode_extension)."; failed=1; }
exit "$failed"
