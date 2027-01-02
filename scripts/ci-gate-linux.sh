#!/usr/bin/env bash
set -euo pipefail

FULL_CI="${FULL_CI:-false}"
[[ -z "${SCOPE_LINUX_FAULT+x}" ]] && { [[ "${SCOPE_LINUX_RUST:-false}" == "true" ]] && SCOPE_LINUX_FAULT="${SCOPE_FAULT:-false}" || SCOPE_LINUX_FAULT="false"; }
[[ -z "${SCOPE_LINUX_NO_DEFAULT+x}" ]] && { [[ "${SCOPE_LINUX_RUST:-false}" == "true" ]] && SCOPE_LINUX_NO_DEFAULT="${SCOPE_NO_DEFAULT:-false}" || SCOPE_LINUX_NO_DEFAULT="false"; }
SCOPE_LINUX_RUST_STATIC="${SCOPE_LINUX_RUST_STATIC:-false}"
SCOPE_LINUX_TEST_PACKAGES="${SCOPE_LINUX_TEST_PACKAGES:-workspace}"
[[ -z "${SCOPE_CLI_SMOKE+x}" ]] && SCOPE_CLI_SMOKE="${SCOPE_LINUX_RUST:-false}"
SCOPE_ACTION_COLD="${SCOPE_ACTION_COLD:-false}"
SCOPE_VERIFY_PROVENANCE_ACTION="${SCOPE_VERIFY_PROVENANCE_ACTION:-false}"
SCOPE_ORD_TUI="${SCOPE_ORD_TUI:-false}"
SCOPE_ORD_MCP="${SCOPE_ORD_MCP:-false}"
SCOPE_VSCODE_EXTENSION="${SCOPE_VSCODE_EXTENSION:-false}"
SCOPE_SITE="${SCOPE_SITE:-false}"
SCOPE_NEOVIM_PLUGIN="${SCOPE_NEOVIM_PLUGIN:-false}"

LINUX_ORD_TUI_RESULT="${LINUX_ORD_TUI_RESULT:-skipped}"
LINUX_ORD_MCP_RESULT="${LINUX_ORD_MCP_RESULT:-skipped}"
LINUX_VSCODE_EXTENSION_RESULT="${LINUX_VSCODE_EXTENSION_RESULT:-skipped}"
LINUX_SITE_RESULT="${LINUX_SITE_RESULT:-skipped}"
LINUX_NEOVIM_PLUGIN_RESULT="${LINUX_NEOVIM_PLUGIN_RESULT:-skipped}"
LINUX_SIGN_ACTION_RESULT="${LINUX_SIGN_ACTION_RESULT:-skipped}"
LINUX_SIGN_ACTION_COLD_RESULT="${LINUX_SIGN_ACTION_COLD_RESULT:-$LINUX_SIGN_ACTION_RESULT}"
LINUX_VERIFY_PROOF_ACTION_RESULT="${LINUX_VERIFY_PROOF_ACTION_RESULT:-skipped}"
LINUX_VERIFY_PROOF_ACTION_COLD_RESULT="${LINUX_VERIFY_PROOF_ACTION_COLD_RESULT:-$LINUX_VERIFY_PROOF_ACTION_RESULT}"
LINUX_VERIFY_PROVENANCE_ACTION_RESULT="${LINUX_VERIFY_PROVENANCE_ACTION_RESULT:-skipped}"
LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT="${LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT:-$LINUX_VERIFY_PROVENANCE_ACTION_RESULT}"
LINUX_APPLIANCE_CONTAINER_RESULT="${LINUX_APPLIANCE_CONTAINER_RESULT:-skipped}"
LINUX_SENTRY_SIDECAR_RESULT="${LINUX_SENTRY_SIDECAR_RESULT:-skipped}"

is_ok() { [[ "$1" == "skipped" || "$1" == "success" ]]; }
all_ok() { for r in "$@"; do is_ok "$r" || return 1; done; }
req_ok() { [[ "$1" == "true" ]] && [[ "$2" == "success" ]] || { [[ "$1" != "true" ]] && is_ok "$2"; }; }
act_ok() { if [[ "$1" == "true" ]]; then [[ "$2" == "success" && ( "$3" == "success" || ( "$need_action_cold" != "true" && "$3" == "skipped" ) ) ]]; else is_ok "$2" && is_ok "$3"; fi; }
chk_bool() { for p in "$@"; do local k="${p%%:*}" v="${p#*:}"; [[ "$v" == "true" || "$v" == "false" ]] || { echo "Invalid Linux scope flag $k='$v'."; exit 1; }; done; }
chk_job() { local req="$1" j="$2" r="$3"; if [[ "$req" == "true" ]]; then [[ "$r" == "success" ]] || { echo "$j failed, was cancelled, or was unexpectedly skipped (result=$r)."; failed=1; }; else is_ok "$r" || { echo "$j failed or was cancelled (result=$r)."; failed=1; }; fi; }
chk_req() { [[ "$1" == "true" ]] || { echo "$2 failed, was cancelled, or did not complete (result=$3, required=$4)."; failed=1; }; }

echo "scope result: ${SCOPE_RESULT:-} (skip=${SCOPE_SKIP:-}, linux_rust=${SCOPE_LINUX_RUST:-}, linux_rust_static=$SCOPE_LINUX_RUST_STATIC, cli_smoke=$SCOPE_CLI_SMOKE, static_scripts=${SCOPE_STATIC_SCRIPTS:-}, conformance_static=${SCOPE_CONFORMANCE_STATIC:-}, docs_static=${SCOPE_DOCS_STATIC:-}, prototype_browser=${SCOPE_PROTOTYPE_BROWSER:-}, binary_replay=${SCOPE_BINARY_REPLAY:-}, actions=${SCOPE_ACTIONS:-}, automation=${SCOPE_AUTOMATION:-}, m8_lab=${SCOPE_M8_LAB:-}, cache_pruning=${SCOPE_CACHE_PRUNING:-}, sign_action=${SCOPE_SIGN_ACTION:-}, verify_proof_action=${SCOPE_VERIFY_PROOF_ACTION:-}, verify_provenance_action=$SCOPE_VERIFY_PROVENANCE_ACTION, action_cold=$SCOPE_ACTION_COLD, sentry_sidecar=${SCOPE_SENTRY_SIDECAR:-}, ord_tui=$SCOPE_ORD_TUI, ord_mcp=$SCOPE_ORD_MCP, vscode_extension=$SCOPE_VSCODE_EXTENSION, neovim_plugin=$SCOPE_NEOVIM_PLUGIN, pulumi=${SCOPE_PULUMI:-}, site=$SCOPE_SITE, appliance_container=${SCOPE_APPLIANCE_CONTAINER:-}, fault=${SCOPE_FAULT:-}, no_default=${SCOPE_NO_DEFAULT:-}, e5=${SCOPE_E5:-}, doctest=${SCOPE_DOCTEST:-}, lanes=${LINUX_SECONDARY_LANES:-})"

use_grouped_actions=false
[[ -n "${LINUX_ACTION_TESTS_RESULT+x}" ]] && use_grouped_actions=true
use_grouped_satellites=false
[[ -n "${LINUX_SATELLITES_RESULT+x}" ]] && use_grouped_satellites=true

for p in \
  "linux_automation:${LINUX_AUTOMATION_RESULT:-skipped}" \
  "linux_conformance_static:${LINUX_CONFORMANCE_STATIC_RESULT:-skipped}" \
  "linux_docs_static:${LINUX_DOCS_STATIC_RESULT:-skipped}" \
  "linux_prototype_browser:${LINUX_PROTOTYPE_BROWSER_RESULT:-skipped}" \
  "linux_pulumi:${LINUX_PULUMI_RESULT:-skipped}" \
  "linux_site:$LINUX_SITE_RESULT" \
  "linux_build:${LINUX_BUILD_RESULT:-skipped}" \
  "linux_static:${LINUX_STATIC_RESULT:-skipped}" \
  "linux_secondary:${LINUX_SECONDARY_RESULT:-skipped}" \
  "linux_shard:${LINUX_SHARD_RESULT:-skipped}" \
  "linux_e5:${LINUX_E5_RESULT:-skipped}" \
  "linux_cli_smoke:${LINUX_CLI_SMOKE_RESULT:-skipped}" \
  "linux_neovim_plugin:$LINUX_NEOVIM_PLUGIN_RESULT" \
  "prune_target_caches_dry_run:${PRUNE_TARGET_CACHES_DRY_RUN_RESULT:-skipped}"; do
  echo "${p%%:*} result: ${p#*:}"
done

if [[ "$use_grouped_actions" == "true" ]]; then
  echo "linux_action_tests result: $LINUX_ACTION_TESTS_RESULT"
else
  for p in \
    "linux_sign_action:$LINUX_SIGN_ACTION_RESULT" \
    "linux_sign_action_cold:$LINUX_SIGN_ACTION_COLD_RESULT" \
    "linux_verify_proof_action:$LINUX_VERIFY_PROOF_ACTION_RESULT" \
    "linux_verify_proof_action_cold:$LINUX_VERIFY_PROOF_ACTION_COLD_RESULT" \
    "linux_verify_provenance_action:$LINUX_VERIFY_PROVENANCE_ACTION_RESULT" \
    "linux_verify_provenance_action_cold:$LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT"; do
    echo "${p%%:*} result: ${p#*:}"
  done
fi

if [[ "$use_grouped_satellites" == "true" ]]; then
  echo "linux_satellites result: $LINUX_SATELLITES_RESULT"
else
  for p in \
    "linux_appliance_container:$LINUX_APPLIANCE_CONTAINER_RESULT" \
    "linux_sentry_sidecar:$LINUX_SENTRY_SIDECAR_RESULT" \
    "linux_ord_tui:$LINUX_ORD_TUI_RESULT" \
    "linux_ord_mcp:$LINUX_ORD_MCP_RESULT" \
    "linux_vscode_extension:$LINUX_VSCODE_EXTENSION_RESULT"; do
    echo "${p%%:*} result: ${p#*:}"
  done
fi

[[ "${SCOPE_RESULT:-}" == "success" ]] || { echo "Scope classification failed, was cancelled, or did not complete."; exit 1; }
if [[ "${EVENT_NAME:-}" == "pull_request" && "${SCOPE_SKIP:-}" != "true" && "${SCOPE_CACHE_PRUNING:-}" == "true" && "${PRUNE_TARGET_CACHES_DRY_RUN_RESULT:-}" != "success" ]]; then
  echo "prune_target_caches_dry_run failed, was cancelled, or did not complete (result=${PRUNE_TARGET_CACHES_DRY_RUN_RESULT:-})."
  exit 1
fi

need_linux_automation=false
if [[ "${SCOPE_AUTOMATION:-}" == "true" || "${SCOPE_M8_LAB:-}" == "true" ]]; then
  need_linux_automation=true
fi
linux_automation_ok=false; req_ok "$need_linux_automation" "${LINUX_AUTOMATION_RESULT:-skipped}" && linux_automation_ok=true

need_action_cold=false; [[ "$SCOPE_ACTION_COLD" == "true" || "${EVENT_NAME:-}" == "workflow_dispatch" || "$FULL_CI" == "true" ]] && need_action_cold=true
need_sign_action=false; [[ "${SCOPE_SIGN_ACTION:-}" == "true" ]] && need_sign_action=true
need_verify_proof_action=false; [[ "${SCOPE_VERIFY_PROOF_ACTION:-}" == "true" ]] && need_verify_proof_action=true
need_verify_provenance_action=false; [[ "$SCOPE_VERIFY_PROVENANCE_ACTION" == "true" ]] && need_verify_provenance_action=true
need_action_tests=false; [[ "$need_sign_action" == "true" || "$need_verify_proof_action" == "true" || "$need_verify_provenance_action" == "true" ]] && need_action_tests=true

if [[ "$use_grouped_actions" == "true" ]]; then
  action_tests_ok=false; req_ok "$need_action_tests" "$LINUX_ACTION_TESTS_RESULT" && action_tests_ok=true
  sign_action_ok="$action_tests_ok"
  verify_proof_action_ok="$action_tests_ok"
  verify_provenance_action_ok="$action_tests_ok"
else
  sign_action_ok=false; act_ok "$need_sign_action" "$LINUX_SIGN_ACTION_RESULT" "$LINUX_SIGN_ACTION_COLD_RESULT" && sign_action_ok=true
  verify_proof_action_ok=false; act_ok "$need_verify_proof_action" "$LINUX_VERIFY_PROOF_ACTION_RESULT" "$LINUX_VERIFY_PROOF_ACTION_COLD_RESULT" && verify_proof_action_ok=true
  verify_provenance_action_ok=false; act_ok "$need_verify_provenance_action" "$LINUX_VERIFY_PROVENANCE_ACTION_RESULT" "$LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT" && verify_provenance_action_ok=true
  action_tests_ok=false; [[ "$sign_action_ok" == "true" && "$verify_proof_action_ok" == "true" && "$verify_provenance_action_ok" == "true" ]] && action_tests_ok=true
fi

need_prototype_browser=false; [[ "${SCOPE_PROTOTYPE_BROWSER:-}" == "true" ]] && need_prototype_browser=true
prototype_browser_ok=false; req_ok "$need_prototype_browser" "${LINUX_PROTOTYPE_BROWSER_RESULT:-skipped}" && prototype_browser_ok=true
need_linux_pulumi=false; [[ "${SCOPE_PULUMI:-}" == "true" ]] && need_linux_pulumi=true
linux_pulumi_ok=false; req_ok "$need_linux_pulumi" "${LINUX_PULUMI_RESULT:-skipped}" && linux_pulumi_ok=true
need_linux_site=false; [[ "$SCOPE_SITE" == "true" ]] && need_linux_site=true
linux_site_ok=false; req_ok "$need_linux_site" "$LINUX_SITE_RESULT" && linux_site_ok=true
need_neovim_plugin=false; [[ "$SCOPE_NEOVIM_PLUGIN" == "true" ]] && need_neovim_plugin=true
neovim_plugin_ok=false; req_ok "$need_neovim_plugin" "$LINUX_NEOVIM_PLUGIN_RESULT" && neovim_plugin_ok=true

need_linux_appliance_container=false; [[ "${SCOPE_APPLIANCE_CONTAINER:-}" == "true" ]] && need_linux_appliance_container=true
need_sentry_sidecar=false; [[ "${SCOPE_SENTRY_SIDECAR:-}" == "true" ]] && need_sentry_sidecar=true
need_ord_tui=false; [[ "$SCOPE_ORD_TUI" == "true" ]] && need_ord_tui=true
need_ord_mcp=false; [[ "$SCOPE_ORD_MCP" == "true" ]] && need_ord_mcp=true
need_vscode_extension=false; [[ "$SCOPE_VSCODE_EXTENSION" == "true" ]] && need_vscode_extension=true
need_satellites=false; [[ "$need_linux_appliance_container" == "true" || "$need_sentry_sidecar" == "true" || "$need_ord_tui" == "true" || "$need_ord_mcp" == "true" || "$need_vscode_extension" == "true" ]] && need_satellites=true

if [[ "$use_grouped_satellites" == "true" ]]; then
  satellites_ok=false; req_ok "$need_satellites" "$LINUX_SATELLITES_RESULT" && satellites_ok=true
  linux_appliance_container_ok="$satellites_ok"
  sentry_sidecar_ok="$satellites_ok"
  ord_tui_ok="$satellites_ok"
  ord_mcp_ok="$satellites_ok"
  vscode_extension_ok="$satellites_ok"
else
  linux_appliance_container_ok=false; req_ok "$need_linux_appliance_container" "$LINUX_APPLIANCE_CONTAINER_RESULT" && linux_appliance_container_ok=true
  sentry_sidecar_ok=false; req_ok "$need_sentry_sidecar" "$LINUX_SENTRY_SIDECAR_RESULT" && sentry_sidecar_ok=true
  ord_tui_ok=false; req_ok "$need_ord_tui" "$LINUX_ORD_TUI_RESULT" && ord_tui_ok=true
  ord_mcp_ok=false; req_ok "$need_ord_mcp" "$LINUX_ORD_MCP_RESULT" && ord_mcp_ok=true
  vscode_extension_ok=false; req_ok "$need_vscode_extension" "$LINUX_VSCODE_EXTENSION_RESULT" && vscode_extension_ok=true
  satellites_ok=false; [[ "$linux_appliance_container_ok" == "true" && "$sentry_sidecar_ok" == "true" && "$ord_tui_ok" == "true" && "$ord_mcp_ok" == "true" && "$vscode_extension_ok" == "true" ]] && satellites_ok=true
fi

emit_verify() {
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    echo "verify=$1" >> "$GITHUB_OUTPUT"
  fi
}

if [[ "${SCOPE_SKIP:-}" == "true" ]]; then
  if all_ok "${LINUX_AUTOMATION_RESULT:-skipped}" "${LINUX_CONFORMANCE_STATIC_RESULT:-skipped}" "${LINUX_DOCS_STATIC_RESULT:-skipped}" "${LINUX_PROTOTYPE_BROWSER_RESULT:-skipped}" "${LINUX_PULUMI_RESULT:-skipped}" "$LINUX_SITE_RESULT" "${LINUX_BUILD_RESULT:-skipped}" "${LINUX_STATIC_RESULT:-skipped}" "${LINUX_SECONDARY_RESULT:-skipped}" "${LINUX_SHARD_RESULT:-skipped}" "${LINUX_E5_RESULT:-skipped}" "${LINUX_CLI_SMOKE_RESULT:-skipped}" "$LINUX_NEOVIM_PLUGIN_RESULT" \
    && { [[ "$use_grouped_actions" == "true" ]] && is_ok "$LINUX_ACTION_TESTS_RESULT" || all_ok "$LINUX_SIGN_ACTION_RESULT" "$LINUX_SIGN_ACTION_COLD_RESULT" "$LINUX_VERIFY_PROOF_ACTION_RESULT" "$LINUX_VERIFY_PROOF_ACTION_COLD_RESULT" "$LINUX_VERIFY_PROVENANCE_ACTION_RESULT" "$LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT"; } \
    && { [[ "$use_grouped_satellites" == "true" ]] && is_ok "$LINUX_SATELLITES_RESULT" || all_ok "$LINUX_APPLIANCE_CONTAINER_RESULT" "$LINUX_SENTRY_SIDECAR_RESULT" "$LINUX_ORD_TUI_RESULT" "$LINUX_ORD_MCP_RESULT" "$LINUX_VSCODE_EXTENSION_RESULT"; }; then
    echo "Linux checks were skipped for draft pull request."
    emit_verify false
    exit 0
  fi
  echo "Draft pull request had unexpected Linux job result."
  exit 1
elif [[ "${SCOPE_LINUX_RUST:-}" != "true" ]]; then
  chk_bool "linux_fault:$SCOPE_LINUX_FAULT" "linux_no_default:$SCOPE_LINUX_NO_DEFAULT"
  req_st=false; [[ "${SCOPE_STATIC_SCRIPTS:-}" == "true" || "$SCOPE_LINUX_RUST_STATIC" == "true" ]] && req_st=true
  linux_static_ok=false; req_ok "$req_st" "${LINUX_STATIC_RESULT:-skipped}" && linux_static_ok=true
  req_sec=false; [[ "$SCOPE_LINUX_FAULT" == "true" || "$SCOPE_LINUX_NO_DEFAULT" == "true" ]] && req_sec=true
  linux_secondary_ok=false; req_ok "$req_sec" "${LINUX_SECONDARY_RESULT:-skipped}" && linux_secondary_ok=true
  linux_conformance_static_ok=false; req_ok "${SCOPE_CONFORMANCE_STATIC:-false}" "${LINUX_CONFORMANCE_STATIC_RESULT:-skipped}" && linux_conformance_static_ok=true
  linux_docs_static_ok=false; req_ok "${SCOPE_DOCS_STATIC:-false}" "${LINUX_DOCS_STATIC_RESULT:-skipped}" && linux_docs_static_ok=true
  linux_e5_ok=false; req_ok "${SCOPE_BINARY_REPLAY:-false}" "${LINUX_E5_RESULT:-skipped}" && linux_e5_ok=true
  linux_cli_smoke_ok=false; req_ok "$SCOPE_CLI_SMOKE" "${LINUX_CLI_SMOKE_RESULT:-skipped}" && linux_cli_smoke_ok=true
  if [[ "$linux_automation_ok" == "true" && "$linux_conformance_static_ok" == "true" && "$linux_docs_static_ok" == "true" && "$prototype_browser_ok" == "true" && "$linux_pulumi_ok" == "true" && "$linux_site_ok" == "true" && "$linux_static_ok" == "true" && "$linux_secondary_ok" == "true" && "$linux_e5_ok" == "true" && "$linux_cli_smoke_ok" == "true" && "$action_tests_ok" == "true" && "$satellites_ok" == "true" && "$neovim_plugin_ok" == "true" ]] && all_ok "${LINUX_BUILD_RESULT:-skipped}" "${LINUX_SHARD_RESULT:-skipped}"; then
    echo "Linux Rust checks were skipped because this run did not require Linux Rust checks."
    emit_verify false
    exit 0
  fi
  failed=0
  [[ "$linux_e5_ok" == "true" ]] || echo "linux_e5 failed, was cancelled, or was unexpectedly skipped (result=${LINUX_E5_RESULT:-}, binary_replay=${SCOPE_BINARY_REPLAY:-})."
  [[ "$linux_cli_smoke_ok" == "true" ]] || echo "linux_cli_smoke failed, was cancelled, or was unexpectedly skipped (result=${LINUX_CLI_SMOKE_RESULT:-}, cli_smoke=$SCOPE_CLI_SMOKE)."
  chk_req "$linux_automation_ok" linux_automation "${LINUX_AUTOMATION_RESULT:-}" "$need_linux_automation"
  [[ "$linux_conformance_static_ok" == "true" ]] || echo "linux_conformance_static failed, was cancelled, or was unexpectedly skipped (result=${LINUX_CONFORMANCE_STATIC_RESULT:-}, conformance_static=${SCOPE_CONFORMANCE_STATIC:-})."
  [[ "$linux_docs_static_ok" == "true" ]] || echo "linux_docs_static failed, was cancelled, or was unexpectedly skipped (result=${LINUX_DOCS_STATIC_RESULT:-}, docs_static=${SCOPE_DOCS_STATIC:-})."
  chk_req "$prototype_browser_ok" linux_prototype_browser "${LINUX_PROTOTYPE_BROWSER_RESULT:-}" "$need_prototype_browser"
  chk_req "$linux_pulumi_ok" linux_pulumi "${LINUX_PULUMI_RESULT:-}" "$need_linux_pulumi"
  chk_req "$linux_site_ok" linux_site "$LINUX_SITE_RESULT" "$need_linux_site"
  [[ "$linux_static_ok" == "true" ]] || echo "linux_static failed, was cancelled, or was unexpectedly skipped (result=${LINUX_STATIC_RESULT:-}, static_scripts=${SCOPE_STATIC_SCRIPTS:-}, linux_rust_static=$SCOPE_LINUX_RUST_STATIC)."
  [[ "$linux_secondary_ok" == "true" ]] || echo "linux_secondary failed, was cancelled, or was unexpectedly skipped (result=${LINUX_SECONDARY_RESULT:-}, linux_fault=$SCOPE_LINUX_FAULT, linux_no_default=$SCOPE_LINUX_NO_DEFAULT)."
  if [[ "$use_grouped_actions" == "true" ]]; then
    chk_req "$action_tests_ok" linux_action_tests "$LINUX_ACTION_TESTS_RESULT" "$need_action_tests"
  else
    chk_req "$sign_action_ok" linux_sign_action "$LINUX_SIGN_ACTION_RESULT" "$need_sign_action"
    [[ "$verify_proof_action_ok" == "true" ]] || echo "linux_verify_proof_action failed, was cancelled, or did not complete (result=$LINUX_VERIFY_PROOF_ACTION_RESULT, cold=$LINUX_VERIFY_PROOF_ACTION_COLD_RESULT, required=$need_verify_proof_action)."
    [[ "$verify_provenance_action_ok" == "true" ]] || echo "linux_verify_provenance_action failed, was cancelled, or did not complete (result=$LINUX_VERIFY_PROVENANCE_ACTION_RESULT, cold=$LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT, required=$need_verify_provenance_action)."
  fi
  if [[ "$use_grouped_satellites" == "true" ]]; then
    chk_req "$satellites_ok" linux_satellites "$LINUX_SATELLITES_RESULT" "$need_satellites"
  else
    chk_req "$linux_appliance_container_ok" linux_appliance_container "$LINUX_APPLIANCE_CONTAINER_RESULT" "$need_linux_appliance_container"
    chk_req "$sentry_sidecar_ok" linux_sentry_sidecar "$LINUX_SENTRY_SIDECAR_RESULT" "$need_sentry_sidecar"
    chk_req "$ord_tui_ok" linux_ord_tui "$LINUX_ORD_TUI_RESULT" "$need_ord_tui"
    chk_req "$ord_mcp_ok" linux_ord_mcp "$LINUX_ORD_MCP_RESULT" "$need_ord_mcp"
    chk_req "$vscode_extension_ok" linux_vscode_extension "$LINUX_VSCODE_EXTENSION_RESULT" "$need_vscode_extension"
  fi
  chk_req "$neovim_plugin_ok" linux_neovim_plugin "$LINUX_NEOVIM_PLUGIN_RESULT" "$need_neovim_plugin"
  exit 1
fi

chk_bool "fault:${SCOPE_FAULT:-}" "no_default:${SCOPE_NO_DEFAULT:-}" "linux_fault:$SCOPE_LINUX_FAULT" "linux_no_default:$SCOPE_LINUX_NO_DEFAULT" "cli_smoke:$SCOPE_CLI_SMOKE" "e5:${SCOPE_E5:-}" "doctest:${SCOPE_DOCTEST:-}"
failed=0
chk_req "$linux_automation_ok" linux_automation "${LINUX_AUTOMATION_RESULT:-}" "$need_linux_automation"
for pair in "linux_build:${LINUX_BUILD_RESULT:-}" "linux_static:${LINUX_STATIC_RESULT:-}" "linux_shard:${LINUX_SHARD_RESULT:-}"; do
  job="${pair%%:*}"; result="${pair#*:}"
  [[ "$result" == "success" ]] || { echo "$job failed, was cancelled, or did not complete (result=$result)."; failed=1; }
done
if [[ "$SCOPE_CLI_SMOKE" == "true" || "${EVENT_NAME:-}" != "pull_request" || "$FULL_CI" == "true" ]]; then
  [[ "${LINUX_CLI_SMOKE_RESULT:-}" == "success" ]] || { echo "linux_cli_smoke failed, was cancelled, or did not complete (result=${LINUX_CLI_SMOKE_RESULT:-})."; failed=1; }
else
  is_ok "${LINUX_CLI_SMOKE_RESULT:-skipped}" || { echo "linux_cli_smoke failed or was cancelled (result=${LINUX_CLI_SMOKE_RESULT:-})."; failed=1; }
fi
is_ok "${LINUX_CONFORMANCE_STATIC_RESULT:-skipped}" || { echo "linux_conformance_static failed or was cancelled (result=${LINUX_CONFORMANCE_STATIC_RESULT:-})."; failed=1; }
is_ok "${LINUX_DOCS_STATIC_RESULT:-skipped}" || { echo "linux_docs_static failed or was cancelled (result=${LINUX_DOCS_STATIC_RESULT:-})."; failed=1; }
chk_req "$linux_pulumi_ok" linux_pulumi "${LINUX_PULUMI_RESULT:-}" "$need_linux_pulumi"
chk_req "$linux_site_ok" linux_site "$LINUX_SITE_RESULT" "$need_linux_site"
if [[ "$use_grouped_actions" == "true" ]]; then
  chk_req "$action_tests_ok" linux_action_tests "$LINUX_ACTION_TESTS_RESULT" "$need_action_tests"
else
  chk_req "$sign_action_ok" linux_sign_action "$LINUX_SIGN_ACTION_RESULT" "$need_sign_action"
  [[ "$verify_proof_action_ok" == "true" ]] || { echo "linux_verify_proof_action failed, was cancelled, or did not complete (result=$LINUX_VERIFY_PROOF_ACTION_RESULT, cold=$LINUX_VERIFY_PROOF_ACTION_COLD_RESULT, required=$need_verify_proof_action)."; failed=1; }
  [[ "$verify_provenance_action_ok" == "true" ]] || { echo "linux_verify_provenance_action failed, was cancelled, or did not complete (result=$LINUX_VERIFY_PROVENANCE_ACTION_RESULT, cold=$LINUX_VERIFY_PROVENANCE_ACTION_COLD_RESULT, required=$need_verify_provenance_action)."; failed=1; }
fi
chk_req "$prototype_browser_ok" linux_prototype_browser "${LINUX_PROTOTYPE_BROWSER_RESULT:-}" "$need_prototype_browser"
if [[ "$use_grouped_satellites" == "true" ]]; then
  chk_req "$satellites_ok" linux_satellites "$LINUX_SATELLITES_RESULT" "$need_satellites"
else
  chk_req "$linux_appliance_container_ok" linux_appliance_container "$LINUX_APPLIANCE_CONTAINER_RESULT" "$need_linux_appliance_container"
  chk_req "$sentry_sidecar_ok" linux_sentry_sidecar "$LINUX_SENTRY_SIDECAR_RESULT" "$need_sentry_sidecar"
  chk_req "$ord_tui_ok" linux_ord_tui "$LINUX_ORD_TUI_RESULT" "$need_ord_tui"
  chk_req "$ord_mcp_ok" linux_ord_mcp "$LINUX_ORD_MCP_RESULT" "$need_ord_mcp"
  chk_req "$vscode_extension_ok" linux_vscode_extension "$LINUX_VSCODE_EXTENSION_RESULT" "$need_vscode_extension"
fi
chk_req "$neovim_plugin_ok" linux_neovim_plugin "$LINUX_NEOVIM_PLUGIN_RESULT" "$need_neovim_plugin"
req_sec=false; [[ "$SCOPE_LINUX_FAULT" == "true" || "$SCOPE_LINUX_NO_DEFAULT" == "true" ]] && req_sec=true
chk_job "$req_sec" linux_secondary "${LINUX_SECONDARY_RESULT:-skipped}"
req_e5=false; [[ "${SCOPE_E5:-}" == "true" || "${SCOPE_BINARY_REPLAY:-}" == "true" ]] && req_e5=true
chk_job "$req_e5" linux_e5 "${LINUX_E5_RESULT:-skipped}"
[[ "$failed" -ne 0 ]] && exit "$failed"
if [[ "$SCOPE_LINUX_TEST_PACKAGES" == "workspace" && "$SCOPE_LINUX_FAULT" == "true" && "$SCOPE_LINUX_NO_DEFAULT" == "true" ]]; then
  emit_verify true
else
  echo "Skipping four-lane feature-qualification merge verification because linux_test_packages=$SCOPE_LINUX_TEST_PACKAGES, linux_fault=$SCOPE_LINUX_FAULT, and linux_no_default=$SCOPE_LINUX_NO_DEFAULT do not cover the full four-lane workspace."
  emit_verify false
fi
