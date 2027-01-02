#!/usr/bin/env bash
set -euo pipefail

[[ -z "${SCOPE_WINDOWS_FAULT+x}" ]] && { [[ "${SCOPE_WINDOWS_RUST:-false}" == "true" ]] && SCOPE_WINDOWS_FAULT="${SCOPE_FAULT:-false}" || SCOPE_WINDOWS_FAULT="false"; }
[[ -z "${SCOPE_WINDOWS_NO_DEFAULT+x}" ]] && { [[ "${SCOPE_WINDOWS_RUST:-false}" == "true" ]] && SCOPE_WINDOWS_NO_DEFAULT="${SCOPE_NO_DEFAULT:-false}" || SCOPE_WINDOWS_NO_DEFAULT="false"; }
[[ -z "${SCOPE_WINDOWS_PR_CORE+x}" ]] && SCOPE_WINDOWS_PR_CORE="${SCOPE_WINDOWS_RUST:-false}"
[[ -z "${SCOPE_WINDOWS_STATIC+x}" ]] && SCOPE_WINDOWS_STATIC="${SCOPE_WINDOWS_RUST:-false}"

is_ok() { [[ "$1" == "skipped" || "$1" == "success" ]]; }
all_ok() { for r in "$@"; do is_ok "$r" || return 1; done; }
req_ok() { [[ "$1" == "true" ]] && [[ "$2" == "success" ]] || { [[ "$1" != "true" ]] && is_ok "$2"; }; }
chk_bool() { for p in "$@"; do local k="${p%%:*}" v="${p#*:}"; [[ "$v" == "true" || "$v" == "false" ]] || { echo "Invalid Windows scope flag $k='$v'."; exit 1; }; done; }
chk_job() { local req="$1" j="$2" r="$3"; if [[ "$req" == "true" ]]; then [[ "$r" == "success" ]] || { echo "$j failed, was cancelled, or was unexpectedly skipped (result=$r)."; failed=1; }; else is_ok "$r" || { echo "$j failed or was cancelled (result=$r)."; failed=1; }; fi; }

echo "scope result: ${SCOPE_RESULT:-success} (skip=${SCOPE_SKIP:-false}, windows_rust=${SCOPE_WINDOWS_RUST:-}, windows_pr_core=$SCOPE_WINDOWS_PR_CORE, windows_static=$SCOPE_WINDOWS_STATIC, binary_replay=${SCOPE_BINARY_REPLAY:-}, static_scripts=${SCOPE_STATIC_SCRIPTS:-}, sentry_sidecar=${SCOPE_SENTRY_SIDECAR:-}, tier=${SCOPE_TIER:-}, event=${EVENT_NAME:-}, full_ci=${FULL_CI:-}, cache_pruning=${SCOPE_CACHE_PRUNING:-}, fault=${SCOPE_FAULT:-}, no_default=${SCOPE_NO_DEFAULT:-}, windows_fault=$SCOPE_WINDOWS_FAULT, windows_no_default=$SCOPE_WINDOWS_NO_DEFAULT, e5=${SCOPE_E5:-}, doctest=${SCOPE_DOCTEST:-}, lanes=${WINDOWS_SECONDARY_LANES:-})"

for p in \
  "windows_build:${WINDOWS_BUILD_RESULT:-skipped}" \
  "windows_static:${WINDOWS_STATIC_RESULT:-skipped}" \
  "windows_e5:${WINDOWS_E5_RESULT:-skipped}" \
  "windows_pr_core_build:${WINDOWS_PR_CORE_BUILD_RESULT:-skipped}" \
  "windows_pr_core_shard:${WINDOWS_PR_CORE_SHARD_RESULT:-skipped}" \
  "windows_secondary_fault_build:${WINDOWS_SECONDARY_FAULT_BUILD_RESULT:-skipped}" \
  "windows_secondary_fault_shard:${WINDOWS_SECONDARY_FAULT_SHARD_RESULT:-skipped}" \
  "windows_secondary_no_default_build:${WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT:-skipped}" \
  "windows_secondary_no_default_shard:${WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT:-skipped}" \
  "windows_shard:${WINDOWS_SHARD_RESULT:-skipped}" \
  "windows_sentry_sidecar:${WINDOWS_SENTRY_SIDECAR_RESULT:-skipped}" \
  "windows_ord_tui:${WINDOWS_ORD_TUI_RESULT:-skipped}" \
  "windows_vscode_extension:${WINDOWS_VSCODE_EXTENSION_RESULT:-skipped}"; do
  echo "${p%%:*} result: ${p#*:}"
done

[[ "${SCOPE_RESULT:-success}" == "success" ]] || { echo "Scope classification failed, was cancelled, or did not complete."; exit 1; }

need_sentry_sidecar=false; [[ "${SCOPE_SENTRY_SIDECAR:-}" == "true" ]] && need_sentry_sidecar=true
sentry_sidecar_ok=false; req_ok "$need_sentry_sidecar" "${WINDOWS_SENTRY_SIDECAR_RESULT:-skipped}" && sentry_sidecar_ok=true
need_ord_tui=false; [[ "${SCOPE_ORD_TUI:-}" == "true" ]] && need_ord_tui=true
ord_tui_ok=false; req_ok "$need_ord_tui" "${WINDOWS_ORD_TUI_RESULT:-skipped}" && ord_tui_ok=true
need_vscode_extension=false; [[ "${SCOPE_VSCODE_EXTENSION:-}" == "true" ]] && need_vscode_extension=true
vscode_extension_ok=false; req_ok "$need_vscode_extension" "${WINDOWS_VSCODE_EXTENSION_RESULT:-skipped}" && vscode_extension_ok=true
std_pr=false; [[ "${EVENT_NAME:-}" == "pull_request" && "${FULL_CI:-}" != "true" ]] && std_pr=true

if [[ "${SCOPE_SKIP:-false}" == "true" ]]; then
  if all_ok "${WINDOWS_BUILD_RESULT:-skipped}" "${WINDOWS_STATIC_RESULT:-skipped}" "${WINDOWS_E5_RESULT:-skipped}" "${WINDOWS_PR_CORE_BUILD_RESULT:-skipped}" "${WINDOWS_PR_CORE_SHARD_RESULT:-skipped}" "${WINDOWS_SECONDARY_FAULT_BUILD_RESULT:-skipped}" "${WINDOWS_SECONDARY_FAULT_SHARD_RESULT:-skipped}" "${WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT:-skipped}" "${WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT:-skipped}" "${WINDOWS_SHARD_RESULT:-skipped}" "${WINDOWS_SENTRY_SIDECAR_RESULT:-skipped}" "${WINDOWS_ORD_TUI_RESULT:-skipped}" "${WINDOWS_VSCODE_EXTENSION_RESULT:-skipped}"; then
    echo "Windows checks were skipped for draft pull request."
    exit 0
  fi
  echo "Draft pull request had unexpected Windows job result."
  exit 1
elif [[ "${SCOPE_WINDOWS_RUST:-}" != "true" ]]; then
  chk_bool "windows_fault:$SCOPE_WINDOWS_FAULT" "windows_no_default:$SCOPE_WINDOWS_NO_DEFAULT"
  windows_e5_ok=false; req_ok "${SCOPE_BINARY_REPLAY:-false}" "${WINDOWS_E5_RESULT:-skipped}" && windows_e5_ok=true
  req_flt=false; [[ "$SCOPE_WINDOWS_FAULT" == "true" && "$std_pr" != "true" ]] && req_flt=true
  windows_secondary_fault_ok=false; req_ok "$req_flt" "${WINDOWS_SECONDARY_FAULT_BUILD_RESULT:-skipped}" && req_ok "$req_flt" "${WINDOWS_SECONDARY_FAULT_SHARD_RESULT:-skipped}" && windows_secondary_fault_ok=true
  req_nd=false; [[ "$SCOPE_WINDOWS_NO_DEFAULT" == "true" && "$std_pr" != "true" ]] && req_nd=true
  windows_secondary_no_default_ok=false; req_ok "$req_nd" "${WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT:-skipped}" && req_ok "$req_nd" "${WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT:-skipped}" && windows_secondary_no_default_ok=true
  if all_ok "${WINDOWS_BUILD_RESULT:-skipped}" "${WINDOWS_STATIC_RESULT:-skipped}" "${WINDOWS_PR_CORE_BUILD_RESULT:-skipped}" "${WINDOWS_PR_CORE_SHARD_RESULT:-skipped}" "${WINDOWS_SHARD_RESULT:-skipped}" && [[ "$windows_e5_ok" == "true" && "$windows_secondary_fault_ok" == "true" && "$windows_secondary_no_default_ok" == "true" && "$sentry_sidecar_ok" == "true" && "$ord_tui_ok" == "true" && "$vscode_extension_ok" == "true" ]]; then
    echo "Windows Rust checks were skipped because this run did not require Windows Rust checks."
    exit 0
  fi
  [[ "$windows_e5_ok" == "true" ]] || echo "windows_e5 failed, was cancelled, or was unexpectedly skipped (result=${WINDOWS_E5_RESULT:-}, binary_replay=${SCOPE_BINARY_REPLAY:-})."
  [[ "$windows_secondary_fault_ok" == "true" ]] || echo "windows_secondary_fault failed, was cancelled, or was unexpectedly skipped (build=${WINDOWS_SECONDARY_FAULT_BUILD_RESULT:-}, shard=${WINDOWS_SECONDARY_FAULT_SHARD_RESULT:-}, windows_fault=$SCOPE_WINDOWS_FAULT)."
  [[ "$windows_secondary_no_default_ok" == "true" ]] || echo "windows_secondary_no_default failed, was cancelled, or was unexpectedly skipped (build=${WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT:-}, shard=${WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT:-}, windows_no_default=$SCOPE_WINDOWS_NO_DEFAULT)."
  [[ "$sentry_sidecar_ok" == "true" ]] || echo "windows_sentry_sidecar failed, was cancelled, or did not complete (result=${WINDOWS_SENTRY_SIDECAR_RESULT:-}, required=$need_sentry_sidecar)."
  echo "Windows job had unexpected result when Windows Rust checks were not required (build=${WINDOWS_BUILD_RESULT:-}, static=${WINDOWS_STATIC_RESULT:-}, e5=${WINDOWS_E5_RESULT:-}, pr_core_build=${WINDOWS_PR_CORE_BUILD_RESULT:-}, pr_core_shard=${WINDOWS_PR_CORE_SHARD_RESULT:-}, secondary_fault_build=${WINDOWS_SECONDARY_FAULT_BUILD_RESULT:-}, secondary_fault_shard=${WINDOWS_SECONDARY_FAULT_SHARD_RESULT:-}, secondary_no_default_build=${WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT:-}, secondary_no_default_shard=${WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT:-}, shard=${WINDOWS_SHARD_RESULT:-}, sentry_sidecar=${WINDOWS_SENTRY_SIDECAR_RESULT:-})."
  exit 1
fi

chk_bool "fault:${SCOPE_FAULT:-}" "no_default:${SCOPE_NO_DEFAULT:-}" "windows_fault:$SCOPE_WINDOWS_FAULT" "windows_no_default:$SCOPE_WINDOWS_NO_DEFAULT" "windows_pr_core:$SCOPE_WINDOWS_PR_CORE" "windows_static:$SCOPE_WINDOWS_STATIC" "e5:${SCOPE_E5:-}" "doctest:${SCOPE_DOCTEST:-}"
failed=0
req_e5=false; [[ "${SCOPE_E5:-}" == "true" || "${SCOPE_BINARY_REPLAY:-}" == "true" ]] && req_e5=true
chk_job "$req_e5" windows_e5 "${WINDOWS_E5_RESULT:-skipped}"
req_flt=false; [[ "$SCOPE_WINDOWS_FAULT" == "true" && "$std_pr" != "true" ]] && req_flt=true
chk_job "$req_flt" windows_secondary_fault_build "${WINDOWS_SECONDARY_FAULT_BUILD_RESULT:-skipped}"
chk_job "$req_flt" windows_secondary_fault_shard "${WINDOWS_SECONDARY_FAULT_SHARD_RESULT:-skipped}"
req_nd=false; [[ "$SCOPE_WINDOWS_NO_DEFAULT" == "true" && "$std_pr" != "true" ]] && req_nd=true
chk_job "$req_nd" windows_secondary_no_default_build "${WINDOWS_SECONDARY_NO_DEFAULT_BUILD_RESULT:-skipped}"
chk_job "$req_nd" windows_secondary_no_default_shard "${WINDOWS_SECONDARY_NO_DEFAULT_SHARD_RESULT:-skipped}"
req_full=true; [[ "$std_pr" == "true" ]] && req_full=false
chk_job "$req_full" windows_build "${WINDOWS_BUILD_RESULT:-skipped}"
req_static=true; [[ "$std_pr" == "true" && "$SCOPE_WINDOWS_STATIC" != "true" ]] && req_static=false
chk_job "$req_static" windows_static "${WINDOWS_STATIC_RESULT:-skipped}"
req_pr_core=false; [[ "$std_pr" == "true" && "$SCOPE_WINDOWS_PR_CORE" == "true" ]] && req_pr_core=true
chk_job "$req_pr_core" windows_pr_core_build "${WINDOWS_PR_CORE_BUILD_RESULT:-skipped}"
chk_job "$req_pr_core" windows_pr_core_shard "${WINDOWS_PR_CORE_SHARD_RESULT:-skipped}"
chk_job "$req_full" windows_shard "${WINDOWS_SHARD_RESULT:-skipped}"
[[ "$sentry_sidecar_ok" == "true" ]] || { echo "windows_sentry_sidecar failed, was cancelled, or did not complete (result=${WINDOWS_SENTRY_SIDECAR_RESULT:-}, required=$need_sentry_sidecar)."; failed=1; }
[[ "$ord_tui_ok" == "true" ]] || { echo "windows_ord_tui failed, was cancelled, or did not complete (result=${WINDOWS_ORD_TUI_RESULT:-}, required=$need_ord_tui)."; failed=1; }
[[ "$vscode_extension_ok" == "true" ]] || { echo "windows_vscode_extension failed, was cancelled, or did not complete (result=${WINDOWS_VSCODE_EXTENSION_RESULT:-}, required=$need_vscode_extension)."; failed=1; }
exit "$failed"
