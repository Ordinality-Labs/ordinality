#!/usr/bin/env python3
"""Compute secondary CI lane scope from Cargo workspace manifests.

Reads newline-delimited changed repo-relative paths from stdin and emits
boolean flags (`fault`, `no_default`, `e5`, `doctest`, `sign_action`,
`verify_proof_action`, `verify_provenance_action`, `ord_tui`, `ord_mcp`,
`vscode_extension`, `neovim_plugin`, `appliance_container`). With `--worker-plan`, also emits
worker scoping entries (`FAIL_CLOSED`, `RUN_CLIPPY`, `CLIPPY_*`, `CRATE`,
`EXISTING`, `WILDCARD`). Exits non-zero on manifest/graph errors so
`scripts/ci-scope.sh` fails closed.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

try:
    from scripts.ci_scope_graph_cache import (
        CI_SCOPE_GRAPH_CACHE_ENV, GRAPH_CACHE_VERSION, MACOS_PR_CORE_MAX_SHARDS, WINDOWS_PR_CORE_MAX_SHARDS,
        LinuxTestPlan, PrCoreTestPlan, WorkspaceGraph, _extract_workspace_deps, _has_doctests, _load_toml,
        compute_linux_shard_count, compute_macos_pr_core_shard_count, compute_windows_pr_core_shard_count,
        compute_workspace_manifest_fingerprint, format_shard_matrix, load_workspace_graph_from_cache, serialize_workspace_graph,
    )
    from scripts import ci_scope_fixture_patterns as _fixture_patterns
except ModuleNotFoundError:
    from ci_scope_graph_cache import (
        CI_SCOPE_GRAPH_CACHE_ENV, GRAPH_CACHE_VERSION, MACOS_PR_CORE_MAX_SHARDS, WINDOWS_PR_CORE_MAX_SHARDS,
        LinuxTestPlan, PrCoreTestPlan, WorkspaceGraph, _extract_workspace_deps, _has_doctests, _load_toml,
        compute_linux_shard_count, compute_macos_pr_core_shard_count, compute_windows_pr_core_shard_count,
        compute_workspace_manifest_fingerprint, format_shard_matrix, load_workspace_graph_from_cache, serialize_workspace_graph,
    )
    import ci_scope_fixture_patterns as _fixture_patterns

COMPILE_EMBEDDED_FIXTURE_PATTERNS = _fixture_patterns.COMPILE_EMBEDDED_FIXTURE_PATTERNS
CRATE_FIXTURE_EXCLUDE_PATTERNS = _fixture_patterns.CRATE_FIXTURE_EXCLUDE_PATTERNS
CRATE_FIXTURE_PATTERNS = _fixture_patterns.CRATE_FIXTURE_PATTERNS
CROSS_CRATE_VECTOR_PATTERNS = _fixture_patterns.CROSS_CRATE_VECTOR_PATTERNS
SINGLE_CRATE_FIXTURE_PATTERNS = _fixture_patterns.SINGLE_CRATE_FIXTURE_PATTERNS
_is_compile_embedded_fixture = _fixture_patterns._is_compile_embedded_fixture
_match_cross_crate_vector_consumers = _fixture_patterns._match_cross_crate_vector_consumers
_match_fixture_crates = _fixture_patterns._match_fixture_crates
_match_single_crate_fixture = _fixture_patterns._match_single_crate_fixture

FAULT_ROOTS = frozenset({
    "pqvcs-cli", "pqvcs-cli-wc", "pqvcs-cli-git", "pqvcs-cli-engine",
    "pqvcs-cli-proof", "pqvcs-cli-rehearse", "pqvcs-cli-agent",
    "pqvcs-cli-inspect", "pqvcs-cli-mutate",
})
NO_DEFAULT_ROOTS = frozenset({
    "pqvcs-kernel", "pqvcs-sign", "pqvcs-cli-core", "pqvcs-cli-bridge-api",
    "pqvcs-cli-runtime", "pqvcs-cli-hosted", "pqvcs-cli-wc", "pqvcs-cli-git",
    "pqvcs-cli-engine", "pqvcs-cli-proof", "pqvcs-cli-rehearse", "pqvcs-cli-agent",
    "pqvcs-cli-inspect", "pqvcs-cli-mutate", "pqvcs-cli", "pqvcs-keystore",
})
# Crates that actually gate on `mldsa-context` and are linted by Pass 3 Clippy.
NO_DEFAULT_CLIPPY_ROOTS = frozenset({"pqvcs-kernel", "pqvcs-sign", "pqvcs-keystore"})
SIGN_HTTPS_CLIPPY_ROOTS = frozenset({"pqvcs-sign"})
FIREWALL_PROVENANCE_CLIPPY_ROOTS = frozenset({"pqvcs-build-firewall"})
E5_STATIC_ROOTS = frozenset({
    "pqvcs-e5-test-adapter", "pqvcs-server-admission", "pqvcs-server-concealment",
    "pqvcs-server-foundation", "pqvcs-server-governance", "pqvcs-server-hosted",
    "pqvcs-server-hosted-lifecycle", "pqvcs-server-hosted-ops", "pqvcs-server-hosted-runtime",
    "pqvcs-server-identity", "pqvcs-server-ops", "pqvcs-server-ops-core",
    "pqvcs-server-ops-workflows", "pqvcs-server-proofs", "pqvcs-server-proofs-aux",
    "pqvcs-server-proofs-change", "pqvcs-server-proofs-core", "pqvcs-server-proofs-custody",
    "pqvcs-server-proofs-witness", "pqvcs-server-qualification",
})
SIGN_ACTION_ROOTS = frozenset({"pqvcs-sign"})
VERIFY_PROOF_ACTION_ROOTS = VERIFY_PROVENANCE_ACTION_ROOTS = ORD_TUI_ROOTS = ORD_MCP_ROOTS = VSCODE_EXTENSION_ROOTS = NEOVIM_PLUGIN_ROOTS = frozenset({"pqvcs-cli"})
APPLIANCE_CONTAINER_ROOTS = frozenset({"pqvcs-m8-production-service", "pqvcs-hosted-service"})
WINDOWS_PR_CORE_ROOTS = frozenset({
    "pqvcs-kernel", "pqvcs-kernel-store", "pqvcs-keystore", "pqvcs-sign-cli-schema", "pqvcs-sign",
    "pqvcs-cli-core", "pqvcs-cli-wc", "pqvcs-cli-git", "pqvcs-cli", "pqvcs-proof-verifier", "pqvcs-test-git-shim",
})
WINDOWS_STATIC_ROOTS = WINDOWS_PR_CORE_ROOTS | FIREWALL_PROVENANCE_CLIPPY_ROOTS
MACOS_PR_CORE_ROOTS = frozenset({
    "pqvcs-path-guard", "pqvcs-kernel", "pqvcs-kernel-store", "pqvcs-keystore", "pqvcs-sign",
    "pqvcs-cli-core", "pqvcs-cli-bridge-api", "pqvcs-cli-wc", "pqvcs-cli-git", "pqvcs-cli",
    "pqvcs-wire", "pqvcs-wire-proofs", "pqvcs-proof-verifier", "pqvcs-platform-signers", "pqvcs-test-git-shim",
})
MACOS_CLIPPY_ROOTS = frozenset({
    "pqvcs-path-guard", "pqvcs-kernel", "pqvcs-kernel-store", "pqvcs-sign-cli-schema", "pqvcs-sign", "pqvcs-cli-core",
    "pqvcs-cli-bridge-api", "pqvcs-cli-wc", "pqvcs-cli-git", "pqvcs-cli-runtime", "pqvcs-cli-hosted",
    "pqvcs-cli-engine", "pqvcs-cli-proof", "pqvcs-cli-rehearse", "pqvcs-cli-agent", "pqvcs-cli-inspect",
    "pqvcs-cli-mutate", "pqvcs-cli", "pqvcs-hosted-client", "pqvcs-platform-signers", "pqvcs-keystore",
    "pqvcs-server-error", "pqvcs-wire", "pqvcs-wire-proofs", "pqvcs-proof-verifier", "pqvcs-server-foundation",
    "pqvcs-server-hosted-ops", "pqvcs-server-hosted-runtime", "pqvcs-server-identity", "pqvcs-server-ops-core",
    "pqvcs-server-proofs-change", "pqvcs-server-proofs-core", "pqvcs-server-proofs-custody", "pqvcs-server-proofs-witness",
    "pqvcs-hosted-store", "pqvcs-hosted-net", "pqvcs-hosted-service", "pqvcs-test-git-shim",
}) | SIGN_HTTPS_CLIPPY_ROOTS
CLI_SMOKE_ROOTS = frozenset({"pqvcs-cli"})
ACTION_LANES = frozenset({"sign_action", "verify_proof_action", "verify_provenance_action"})
VISUAL_TOOL_LANES = frozenset({"ord_tui", "ord_mcp", "vscode_extension", "neovim_plugin"})
NON_FIXTURE_LANES = ACTION_LANES | VISUAL_TOOL_LANES | frozenset({"appliance_container", "cli_smoke"})
ROOT_NON_LIB_EXCLUDED_LANES = frozenset(
    {"verify_proof_action", "verify_provenance_action", "ord_tui", "ord_mcp", "vscode_extension", "neovim_plugin", "cli_smoke"}
)

CHECK_WORKFLOW_PATH = ".github/workflows/check.yml"
CARGO_LOCK_PATH = "Cargo.lock"

# Paths that always fail closed and enable all secondary lanes when Rust checks run.
FAIL_CLOSED_PATTERNS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/*",
    "deny.toml",
    "supply-chain/*",
    "scripts/check.sh", "scripts/check_sh/helpers.sh", "scripts/check_sh/worker.sh", "scripts/check_sh/local_run.sh",
    "scripts/check.ps1", "scripts/check_ps1/helpers.ps1", "scripts/check_ps1/worker_and_static.ps1", "scripts/check_ps1/ci_modes.ps1",
    "scripts/ci-scope-graph.py",
    "scripts/ci_scope_graph.py",
    "scripts/ci_scope_graph_cache.py",
    "scripts/ci_scope_fixture_patterns.py",
    CHECK_WORKFLOW_PATH, ".github/workflows/windows-checks.yml", ".github/workflows/macos-checks.yml",
)

# Binary replay inputs exercised by the E5 lane (docs/m8/test_qualification_cases.py).
E5_BINARY_REPLAY_PATTERNS = (
    "docs/m8/test_qualification_cases.py",
    "docs/m7/protected_journey_evidence.py",
    "scripts/m8-check.py",
    "scripts/m8_check.py",
    "scripts/m8_replay.py",
    "docs/m8/qualification-evidence-schema.json",
    "docs/m8/disposable-topology-contract.md",
    "docs/m8/qualification-case-registry.json",
    "docs/m8/case-fragments/*.json",
)

# Non-Rust documentation/automation paths that do not trigger fail-closed
# secondary-lane expansion when paired with a scoped crate change.
NON_RUST_ALLOWLIST_PATTERNS = (
    ".github/workflows/*", "book.toml", "docs/*", "site/*", "*.md",
    ".kiro/*", ".agents/*", ".claude/*", ".codex/*", ".cursor/*", ".factory/*", ".opencode/*", ".pi/*", ".entire/*",
    "scripts/automation/*", "scripts/ci-gate-*.sh", "scripts/ci-scope.sh", "scripts/ci_scope_automation_head.py", "scripts/ci_scope_helper.py", "scripts/ci_scope_lock_diff.py", "scripts/ci_scope_workflow_*.py",
    "scripts/ci-runner/*", "scripts/ci_runner_staleness.py", "scripts/m8_lab/*",
    "LICENSE*", "NOTICE", ".gitignore", ".gitattributes", ".ignore", "crates/.ignore", "scripts/.ignore",
    ".spannercgignore", "spannercg.json", ".mergify.yml", ".githooks/*", "scripts/staged_rustfmt.py",
    "scripts/guard_git.py", "scripts/privacy-guard.py", "scripts/privacy_guard.py",
    "scripts/naming-guard.py", "scripts/naming_guard.py", "scripts/naming-guard-baseline.json",
    "scripts/check-action-pins.py", "scripts/check_action_pins.py", "scripts/check-sidecar-deny.py", "scripts/check_sidecar_deny.py", "scripts/test_check_sidecar_deny.py", "scripts/run-active-units.py",
    "scripts/diff-pe-summary.py", "scripts/diff_pe_summary.py",
    "scripts/check-pe-imports.py", "scripts/check_pe_imports.py",
    "scripts/install-hooks.*", "scripts/install-ord.sh",
    "scripts/prune-gha-target-caches.py", "scripts/prune_gha_target_caches.py", "scripts/prune_gha_api.py",
    "scripts/stitch_loop_sync.py", "scripts/update-windows-shard-weights.py", "scripts/update_windows_shard_weights.py",
    "scripts/m5-*", "scripts/m6-*", "scripts/m7-*", "scripts/m7_*", "scripts/m8-*", "scripts/m8_*",
    "scripts/qualify_common.py", "scripts/experiment-2*", "scripts/evidence-gate.*",
    "scripts/final-unresolved-items-register.*", "scripts/independent-acceptance.*", "scripts/public-release-gate.*",
    "scripts/repro-record.ps1", "scripts/repro-record.sh", "scripts/update-third-party-notice.py", "scripts/update_third_party_notice.py",
    "scripts/verifier-admission-checkpoint.*",
    ".github/codeql/*",
    ".github/dependabot.yml",
    ".github/hooks/*",
    ".github/ISSUE_TEMPLATE/*",
    ".github/badges/*", ".github/npm-tools/*", ".github/scip/*",
    ".gitleaks.toml",
    "infra/pulumi/*",
    "scripts/install-ord.ps1",
    "Dockerfile",
    ".dockerignore",
    ".devcontainer/*",
    "scripts/check-no-path-attrs.py",
    "scripts/check_no_path_attrs.py",
    "scripts/check-wildcard-reexports.py",
    "scripts/check_wildcard_reexports.py",
    "scripts/test_check_wildcard_reexports.py",
    "scripts/wildcard-ratchet-baseline.json",
    "scripts/rust_lexer.py",
    "scripts/check-python-imports.py",
    "scripts/check_python_imports.py",
    "scripts/test_check_python_imports.py", "scripts/audit_root.py", "scripts/test_audit_root_split_tree.py",
    "scripts/check-cli-mldsa-cfg.py",
    "scripts/check_cli_mldsa_cfg.py",
    "scripts/check-archive-bin-allowlist.py", "scripts/check_archive_bin_allowlist.py", "scripts/check-test-target-hygiene.py", "scripts/check_test_target_hygiene.py", "scripts/test_check_test_target_hygiene.py",
    "scripts/check-file-size-ratchet.py",
    "scripts/check_file_size_ratchet.py",
    "scripts/file-size-ratchet-baseline.json",
    "scripts/check-visibility-ratchet.py",
    "scripts/check_visibility_ratchet.py",
    "scripts/visibility-ratchet-baseline.json",
    "scripts/check-cli-docs-coverage.py",
    "scripts/check_cli_docs_coverage.py",
    "scripts/cli_docs_parity.py", "scripts/clap_manual_parser.py",
    "scripts/cli_docs_drift.py", "scripts/cli_docs_guide_checks.py", "scripts/cli_docs_hosted_checks.py", "scripts/cli_contract_*.py",
    "scripts/artifact_schema_fixtures.py",
    "scripts/onramp_schema_fixtures.py",
    "scripts/test_artifact_schemas.py",
    "scripts/test_artifact_schemas_batch.py",
    "scripts/validate_artifact_schemas.py",
    "scripts/test_doc_honesty.py",
    "scripts/doc_honesty_scanner.py",
    "scripts/doc_honesty_spec_paths.py",
    "scripts/doc_honesty_appliance.py", "scripts/doc_honesty_appliance_cli.py", "scripts/doc_honesty_appliance_flags.py", "scripts/doc_honesty_billing.py", "scripts/doc_honesty_homebrew.py", "scripts/doc_honesty_onboarding.py",
    "examples/ci/*",
    "examples/parallel-agents-demo/*",
    "actions/compare-repro-records/*",
    "actions/fetch-preview-binary.sh", "actions/resolve-source-build-cache-keys.sh", "actions/verify-common.sh",
    "actions/push-and-attest-ghcr/*",
    "actions/sign/*", "actions/verify-proof/*",
    "actions/verify-provenance/*",
    "deploy/appliance/*", "deploy/billing/*",
    "deploy/helm/*",
    "editors/vscode/*", "editors/neovim/*",
    "packaging/homebrew/*",
    "pyproject.toml",
    "scripts/__init__.py",
    "scripts/build-appliance-binaries.sh", "scripts/ci-appliance-builder-image.sh",
    "scripts/render-homebrew-formula.py",
    "scripts/render_homebrew_formula.py",
    "scripts/fetch-release-binary.sh",
    "scripts/onramp-action-test.sh",
    "scripts/sccache-probe.sh",
    "rustfmt.toml",
    "clippy.toml",
    "scripts/check_fmt.py",
    "scripts/test_check_fmt.py",
    "scripts/check-feature-parity.py",
    "scripts/check_feature_parity.py",
    "scripts/test_check_feature_parity.py",
    "scripts/agent-workflows-doc-smoke.sh",
    "scripts/generate_try_fixtures.py", "scripts/try_fixtures_workflow.py", "scripts/try_companion_fixtures.py", "scripts/site_try_smoke.py",
    "scripts/tutorial-doc-smoke.sh",
    "sidecars/ord-mcp/*",
    "sidecars/ord-tui/*",
    "sidecars/sentry-telemetry/*",
)

# Audited CI config and helper paths that still trigger primary Rust checks in
# scripts/ci-scope.sh (rust=true) but do not require secondary-lane expansion
# (fault, no_default, e5, doctest). Kept separate from NON_RUST_ALLOWLIST_PATTERNS
# so non-Rust allowlist parity checks remain disjoint from rust=true paths.
NON_SECONDARY_CI_CONFIG_PATTERNS = (
    ".config/windows-shard-weights.json",
    ".config/linux-shard-weights.json",
    ".config/macos-shard-weights.json",
    ".config/nextest.toml",
    ".config/nextest-archive-bins.txt",
    "actions/configure-windows-lld-link/action.yml",
    "scripts/prune-target-cache.py", "scripts/prune_target_cache.py",
    "scripts/prune_target_cache_units.py", "scripts/ci-target-rebuilt.py",
    "scripts/check_sh/ci_modes.sh", "scripts/check_ps1/sharding.ps1",
    "scripts/macos-pr-core-build.sh",
    "scripts/cargo-env.sh",
    "scripts/cargo-tee-active-units.sh",
    "scripts/cargo-tee-active-units.cmd",
    "scripts/cargo_tee_active_units.py",
    "scripts/sccache-probe.ps1",
    "scripts/aws-lc-prefix.py", "scripts/aws_lc_prefix.py", "scripts/zstd-prefix.py", "scripts/zstd_prefix.py",
    "scripts/generate-firewall-graph.py", "scripts/generate_firewall_graph.py",
    "scripts/partition-nextest-archive.py", "scripts/partition_nextest_archive.py", "scripts/partition_nextest_archive_io.py",
    "actions/batch-upload-artifacts/*", "actions/cargo-registry-cache/*", "actions/disable-windows-defender/*", "actions/download-artifact-retry/*",
    "actions/export-gha-cache-env/*", "actions/restore-aws-lc-prefix/*", "actions/restore-zstd-prefix/*",
    "actions/setup-ci-tools/*", "actions/setup-rust-toolchain/*",
)
# CI-only paths that trigger CI Rust jobs (rust=true) while skipping local Cargo hooks (local_rust=false).
LOCAL_CI_ONLY_RUST_PATTERNS = (*NON_SECONDARY_CI_CONFIG_PATTERNS, CHECK_WORKFLOW_PATH, ".github/workflows/windows-checks.yml", ".github/workflows/macos-checks.yml")

# Non-Rust lint config paths that change workspace-wide rustfmt or clippy lint
# rules and therefore must still fail closed in compute_worker_plan.
WORKER_FAIL_CLOSED_CI_CONFIG_PATTERNS = (
    "rustfmt.toml",
    "clippy.toml",
)

# Dependency-only subtrees that Cargo never compiles when a crate is only used
# as a dependency of another crate.
NON_LIB_DEP_PREFIXES = ("tests/", "benches/", "examples/")

# Canonical lane-name aliases accepted by `--lane-cache-hash`.
LANE_ALIASES: dict[str, str] = {
    "fault": "fault",
    "FaultInjection": "fault",
    "FaultTests": "fault",
    "no_default": "no_default",
    "NoDefaultBackend": "no_default",
    "NoDefaultTests": "no_default",
    "e5": "e5",
    "E5": "e5",
}


def _matches_any(path: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(path, pat) for pat in patterns)


def _load_workspace_graph_data(
    repo_root: Path, *, roots: Iterable[str] | None = None, include_root_dev: bool = True
) -> tuple[dict[str, str], dict[str, tuple[frozenset[str], frozenset[str]]], dict[str, frozenset[str]]]:
    root_manifest = _load_toml(repo_root / "Cargo.toml")
    workspace = root_manifest.get("workspace")
    if not isinstance(workspace, dict):
        raise ValueError("Missing [workspace] table in root Cargo.toml")

    raw_members = workspace.get("members")
    if not isinstance(raw_members, list) or not raw_members:
        raise ValueError("Missing or empty workspace.members in root Cargo.toml")

    ws_deps = workspace.get("dependencies", {})
    if not isinstance(ws_deps, dict):
        raise ValueError("Invalid workspace.dependencies in root Cargo.toml")

    member_dir_to_pkg: dict[str, str] = {}
    pkg_to_member_dir: dict[str, str] = {}
    manifests: dict[str, tuple[Path, dict]] = {}
    doctest_crates: set[str] = set()

    for raw_member in raw_members:
        if not isinstance(raw_member, str) or not raw_member.strip():
            raise ValueError(f"Invalid workspace member entry: {raw_member!r}")
        member_rel = Path(raw_member).as_posix().strip("/")
        member_path = repo_root / member_rel
        manifest = _load_toml(member_path / "Cargo.toml")
        pkg_table = manifest.get("package")
        if not isinstance(pkg_table, dict) or not isinstance(pkg_table.get("name"), str):
            raise ValueError(f"Missing package.name in {member_path / 'Cargo.toml'}")
        pkg_name = pkg_table["name"]
        member_dir_to_pkg[member_rel] = pkg_name
        pkg_to_member_dir[pkg_name] = member_rel
        manifests[pkg_name] = (member_path, manifest)
        if _has_doctests(member_path, manifest):
            doctest_crates.add(pkg_name)

    custom_roots = frozenset(roots) if roots is not None else None
    required_roots = (
        custom_roots
        if custom_roots is not None
        else (
            FAULT_ROOTS
            | NO_DEFAULT_ROOTS
            | E5_STATIC_ROOTS
            | SIGN_ACTION_ROOTS
            | VERIFY_PROOF_ACTION_ROOTS
            | VERIFY_PROVENANCE_ACTION_ROOTS
            | ORD_TUI_ROOTS
            | VSCODE_EXTENSION_ROOTS
            | APPLIANCE_CONTAINER_ROOTS
            | SIGN_HTTPS_CLIPPY_ROOTS
            | WINDOWS_PR_CORE_ROOTS | WINDOWS_STATIC_ROOTS | MACOS_PR_CORE_ROOTS | MACOS_CLIPPY_ROOTS | CLI_SMOKE_ROOTS
        )
    )
    missing_roots = sorted(required_roots - set(pkg_to_member_dir))
    if missing_roots:
        raise ValueError(f"Missing expected workspace crates: {', '.join(missing_roots)}")

    direct_deps_no_dev: dict[str, set[str]] = {}
    direct_deps_with_dev: dict[str, set[str]] = {}
    for pkg_name, (member_path, manifest) in manifests.items():
        direct_deps_no_dev[pkg_name] = _extract_workspace_deps(
            manifest,
            member_path,
            repo_root,
            ws_deps,
            member_dir_to_pkg,
            pkg_to_member_dir,
            include_dev=False,
        )
        direct_deps_with_dev[pkg_name] = _extract_workspace_deps(
            manifest,
            member_path,
            repo_root,
            ws_deps,
            member_dir_to_pkg,
            pkg_to_member_dir,
            include_dev=True,
        )

    def compute_closure(
        closure_roots: frozenset[str],
        *,
        with_root_dev: bool = True,
    ) -> tuple[frozenset[str], frozenset[str]]:
        seen: set[str] = set(closure_roots)
        stack: list[str] = []
        root_dep_map = direct_deps_with_dev if with_root_dev else direct_deps_no_dev
        for root_pkg in sorted(closure_roots):
            for dep in sorted(root_dep_map[root_pkg]):
                if dep not in seen:
                    seen.add(dep)
                    stack.append(dep)
        while stack:
            cur = stack.pop()
            for dep in sorted(direct_deps_no_dev[cur]):
                if dep not in seen:
                    seen.add(dep)
                    stack.append(dep)
        return closure_roots, frozenset(seen - closure_roots)

    rev_sets: dict[str, set[str]] = {pkg: set() for pkg in manifests}
    for pkg, deps in direct_deps_with_dev.items():
        for dep in deps:
            rev_sets.setdefault(dep, set()).add(pkg)
    reverse_deps_with_dev = {pkg: frozenset(rdeps) for pkg, rdeps in rev_sets.items()}

    if custom_roots is not None:
        return member_dir_to_pkg, {"custom": compute_closure(custom_roots, with_root_dev=include_root_dev)}, reverse_deps_with_dev

    doctest_roots = frozenset(doctest_crates)
    closures = {
        "fault": compute_closure(FAULT_ROOTS),
        "no_default": compute_closure(NO_DEFAULT_ROOTS),
        "no_default_clippy": compute_closure(NO_DEFAULT_CLIPPY_ROOTS),
        "sign_https_clippy": compute_closure(SIGN_HTTPS_CLIPPY_ROOTS),
        "firewall_provenance_clippy": compute_closure(FIREWALL_PROVENANCE_CLIPPY_ROOTS & set(pkg_to_member_dir)),
        "e5": compute_closure(E5_STATIC_ROOTS),
        "doctest": compute_closure(doctest_roots),
        "sign_action": compute_closure(SIGN_ACTION_ROOTS, with_root_dev=False),
        "verify_proof_action": compute_closure(VERIFY_PROOF_ACTION_ROOTS, with_root_dev=False),
        "verify_provenance_action": compute_closure(VERIFY_PROVENANCE_ACTION_ROOTS, with_root_dev=False),
        "ord_tui": compute_closure(ORD_TUI_ROOTS, with_root_dev=False), "ord_mcp": compute_closure(ORD_MCP_ROOTS, with_root_dev=False),
        "vscode_extension": compute_closure(VSCODE_EXTENSION_ROOTS, with_root_dev=False),
        "neovim_plugin": compute_closure(NEOVIM_PLUGIN_ROOTS, with_root_dev=False),
        "appliance_container": compute_closure(APPLIANCE_CONTAINER_ROOTS, with_root_dev=False),
        "windows_pr_core": compute_closure(WINDOWS_PR_CORE_ROOTS),
        "windows_static": compute_closure(WINDOWS_STATIC_ROOTS),
        "macos_pr_core": compute_closure(MACOS_PR_CORE_ROOTS),
        "macos_clippy": compute_closure(MACOS_CLIPPY_ROOTS),
        "cli_smoke": compute_closure(CLI_SMOKE_ROOTS, with_root_dev=False),
    }
    return member_dir_to_pkg, closures, reverse_deps_with_dev


def load_workspace_closures(
    repo_root: Path, *, roots: Iterable[str] | None = None, include_root_dev: bool = True
) -> tuple[dict[str, str], dict[str, tuple[frozenset[str], frozenset[str]]]]:
    member_dir_to_pkg, closures, _ = _load_workspace_graph_data(repo_root, roots=roots, include_root_dev=include_root_dev)
    return member_dir_to_pkg, closures


def load_workspace_graph(repo_root: Path) -> WorkspaceGraph:
    cache_env = os.environ.get(CI_SCOPE_GRAPH_CACHE_ENV, "").strip()
    if cache_env:
        cached = load_workspace_graph_from_cache(repo_root, Path(cache_env))
        if cached is not None:
            return cached
    member_dir_to_pkg, closures, reverse_deps_with_dev = _load_workspace_graph_data(repo_root)
    return WorkspaceGraph(member_dir_to_pkg=member_dir_to_pkg, closures=closures, reverse_deps_with_dev=reverse_deps_with_dev)


def _classify_lanes_for_graph(
    graph: WorkspaceGraph,
    paths: list[str],
    lane_keys: tuple[str, ...],
    *,
    check_workflow_scoped: bool = False,
    cargo_lock_internal_only: bool = False,
    cargo_lock_crates: Iterable[str] = (),
) -> dict[str, bool]:
    member_dir_to_pkg, closures = graph.member_dir_to_pkg, graph.closures
    cleaned = _normalize_unique_paths(paths)
    if not cleaned:
        return {key: True for key in lane_keys}
    lanes, pkg_set = {key: False for key in lane_keys}, None

    for path in cleaned:
        if check_workflow_scoped and path == CHECK_WORKFLOW_PATH:
            continue
        if cargo_lock_internal_only and path == CARGO_LOCK_PATH:
            lock_pkgs = tuple(c.strip() for c in cargo_lock_crates if c.strip())
            if not lock_pkgs:
                return {key: True for key in lane_keys}
            if pkg_set is None:
                pkg_set = frozenset(member_dir_to_pkg.values())
            for pkg in lock_pkgs:
                if pkg not in pkg_set:
                    return {key: True for key in lane_keys}
                for lane_name in lane_keys:
                    roots, non_root_deps = closures[lane_name]
                    if pkg in roots or pkg in non_root_deps:
                        lanes[lane_name] = True
            continue
        if _matches_any(path, FAIL_CLOSED_PATTERNS):
            return {key: True for key in lane_keys}

        if _matches_any(path, E5_BINARY_REPLAY_PATTERNS):
            if "e5" in lanes:
                lanes["e5"] = True
            continue

        fixture_crates = _match_fixture_crates(path)
        if fixture_crates:
            for fixture_crate in fixture_crates:
                pkg = member_dir_to_pkg.get(f"crates/{fixture_crate}")
                if pkg is None:
                    return {key: True for key in lane_keys}
                for lane_name in lane_keys:
                    if lane_name in NON_FIXTURE_LANES:
                        continue
                    roots, _non_root_deps = closures[lane_name]
                    if pkg in roots:
                        lanes[lane_name] = True
            continue

        if _matches_any(path, NON_RUST_ALLOWLIST_PATTERNS):
            continue

        if _matches_any(path, NON_SECONDARY_CI_CONFIG_PATTERNS):
            continue

        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "crates":
            member_dir = f"crates/{parts[1]}"
            pkg = member_dir_to_pkg.get(member_dir)
            if pkg is None:
                return {key: True for key in lane_keys}
            rel_path = "/".join(parts[2:])
            is_dep_non_lib = rel_path.startswith(NON_LIB_DEP_PREFIXES)
            for lane_name in lane_keys:
                roots, non_root_deps = closures[lane_name]
                if pkg in roots:
                    if lane_name in ROOT_NON_LIB_EXCLUDED_LANES and is_dep_non_lib:
                        continue
                    lanes[lane_name] = True
                elif pkg in non_root_deps and not is_dep_non_lib:
                    lanes[lane_name] = True
            continue

        # Any unknown or global path outside crates/<member>/** and the non-Rust
        # allowlist fails closed.
        return {key: True for key in lane_keys}

    return lanes


def classify_secondary_lanes_for_graph(graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> dict[str, bool]:
    return _classify_lanes_for_graph(graph, paths, ("fault", "no_default", "e5", "doctest"), check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)


def classify_action_lanes_for_graph(graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> dict[str, bool]:
    return _classify_lanes_for_graph(graph, paths, ("sign_action", "verify_proof_action", "verify_provenance_action"), check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)


def classify_visual_tool_lanes_for_graph(graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> dict[str, bool]:
    return _classify_lanes_for_graph(graph, paths, ("ord_tui", "ord_mcp", "vscode_extension", "neovim_plugin"), check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)


def classify_appliance_container_for_graph(graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> bool:
    return _classify_lanes_for_graph(graph, paths, ("appliance_container",), check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)["appliance_container"]


def classify_cross_os_pr_lanes_for_graph(graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> dict[str, bool]:
    return _classify_lanes_for_graph(graph, paths, ("windows_pr_core", "windows_static", "macos_pr_core", "macos_clippy", "cli_smoke"), check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)


def resolve_lane_name(lane: str) -> str:
    canonical = LANE_ALIASES.get(lane.strip())
    if canonical is None:
        valid = ", ".join(sorted(LANE_ALIASES))
        raise ValueError(f"Unknown secondary lane {lane!r} (expected one of: {valid})")
    return canonical


def collect_lane_cache_inputs(repo_root: Path, lane: str) -> list[Path]:
    """Return sorted repo-relative Cargo manifest/config inputs in `lane`'s transitive closure."""
    canonical = resolve_lane_name(lane)
    member_dir_to_pkg, closures = load_workspace_closures(repo_root, roots={"fault": FAULT_ROOTS, "no_default": NO_DEFAULT_ROOTS, "e5": E5_STATIC_ROOTS}[canonical])
    pkg_to_member_dir = {pkg: member_dir for member_dir, pkg in member_dir_to_pkg.items()}
    roots, non_root_deps = closures["custom"]

    inputs: set[Path] = {Path(r) for r in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml") if (repo_root / r).is_file()}
    for pkg in sorted(roots | non_root_deps):
        member_rel = Path(pkg_to_member_dir[pkg])
        if (repo_root / member_rel / "Cargo.toml").is_file():
            inputs.add(member_rel / "Cargo.toml")
    return sorted(inputs, key=lambda p: p.as_posix())


def _hash_repo_files(repo_root: Path, rel_paths: Iterable[Path]) -> str:
    digest = hashlib.sha256()
    for rel_path in rel_paths:
        file_hash = hashlib.sha256((repo_root / rel_path).read_bytes()).hexdigest()
        digest.update(f"{rel_path.as_posix()}\0{file_hash}\n".encode("utf-8"))
    return digest.hexdigest()


def compute_lane_cache_hash(repo_root: Path, lane: str) -> str:
    """Compute a deterministic SHA-256 content hash over `lane`'s manifest closure."""
    return _hash_repo_files(repo_root, collect_lane_cache_inputs(repo_root, lane))


def collect_binary_closure_inputs(repo_root: Path, root_crate: str) -> list[Path]:
    """Return sorted repo-relative files in `root_crate`'s non-dev transitive closure."""
    crate_name = root_crate.strip()
    if not crate_name:
        raise ValueError("Binary closure root crate must be non-empty")
    member_dir_to_pkg, closures = load_workspace_closures(repo_root, roots=(crate_name,), include_root_dev=False)
    pkg_to_member_dir = {pkg: member_dir for member_dir, pkg in member_dir_to_pkg.items()}
    roots, non_root_deps = closures["custom"]
    closure_pkgs = roots | non_root_deps
    inputs: set[Path] = {Path(r) for r in ("rust-toolchain.toml", "Cargo.toml", "Cargo.lock", ".cargo/config.toml") if (repo_root / r).is_file()}
    for pkg in sorted(closure_pkgs):
        member_dir = repo_root / pkg_to_member_dir[pkg]
        if not member_dir.is_dir():
            raise ValueError(f"Missing workspace crate directory: {pkg_to_member_dir[pkg]}")
        for walk_root, dirnames, filenames in os.walk(member_dir):
            dirnames.sort()
            inputs.update((Path(walk_root) / f).relative_to(repo_root) for f in sorted(filenames))
    for pat, target_crates in COMPILE_EMBEDDED_FIXTURE_PATTERNS:
        if any(crate in closure_pkgs for crate in target_crates):
            candidates = repo_root.glob(pat) if any(c in pat for c in "*?[") else (repo_root / pat,)
            inputs.update(
                rel for c in candidates if c.is_file()
                and not _matches_any((rel := c.relative_to(repo_root)).as_posix(), CRATE_FIXTURE_EXCLUDE_PATTERNS)
            )
    return sorted(inputs, key=lambda p: p.as_posix())


def compute_binary_closure_hash(repo_root: Path, root_crate: str) -> str:
    """Compute a deterministic SHA-256 hash over `root_crate`'s non-dev binary closure."""
    return _hash_repo_files(repo_root, collect_binary_closure_inputs(repo_root, root_crate))


class StaticClippyPlan(NamedTuple):
    fail_closed: bool
    packages: tuple[str, ...]
    no_default_clippy: bool
    sign_https_clippy: bool
    firewall_provenance_clippy: bool


def _collect_scoped_reverse_closure(
    graph: WorkspaceGraph, paths: Iterable[str], *, check_workflow_scoped: bool = False, include_runtime_fixtures: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = (),
) -> tuple[bool, tuple[str, ...], list[str]]:
    cleaned = _normalize_unique_paths(paths)
    if not cleaned: return True, (), []
    seed_crates: set[str] = set()
    compile_paths: list[str] = []
    pkg_to_dir: dict[str, str] | None = None
    for path in cleaned:
        if check_workflow_scoped and path == CHECK_WORKFLOW_PATH: continue
        if cargo_lock_internal_only and path == CARGO_LOCK_PATH:
            lock_pkgs = tuple(c.strip() for c in cargo_lock_crates if c.strip())
            if not lock_pkgs: return True, (), []
            if pkg_to_dir is None: pkg_to_dir = {pkg: d for d, pkg in graph.member_dir_to_pkg.items()}
            for pkg in lock_pkgs:
                member_dir = pkg_to_dir.get(pkg)
                if member_dir is None: return True, (), []
                seed_crates.add(pkg); compile_paths.append(f"{member_dir}/Cargo.toml")
            continue
        if _matches_any(path, FAIL_CLOSED_PATTERNS) or _matches_any(path, WORKER_FAIL_CLOSED_CI_CONFIG_PATTERNS): return True, (), []
        if _matches_any(path, E5_BINARY_REPLAY_PATTERNS): continue
        fixture_crates = _match_fixture_crates(path)
        if fixture_crates:
            is_embedded = _is_compile_embedded_fixture(path)
            for fc in fixture_crates:
                pkg = graph.member_dir_to_pkg.get(f"crates/{fc}")
                if pkg is None: return True, (), []
                if is_embedded or include_runtime_fixtures: seed_crates.add(pkg)
            if is_embedded: compile_paths.append(path)
            continue
        if _matches_any(path, NON_RUST_ALLOWLIST_PATTERNS) or _matches_any(path, NON_SECONDARY_CI_CONFIG_PATTERNS): continue
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "crates":
            pkg = graph.member_dir_to_pkg.get(f"crates/{parts[1]}")
            if pkg is None: return True, (), []
            seed_crates.add(pkg)
            if include_runtime_fixtures:
                for consumer in _match_cross_crate_vector_consumers(path):
                    c_pkg = graph.member_dir_to_pkg.get(f"crates/{consumer}")
                    if c_pkg is None: return True, (), []
                    seed_crates.add(c_pkg)
            compile_paths.append(path)
            continue
        return True, (), []
    if not seed_crates: return True, (), []
    closure: set[str] = set(seed_crates)
    stack = list(seed_crates)
    while stack:
        cur = stack.pop()
        for rdep in graph.reverse_deps_with_dev.get(cur, ()):
            if rdep not in closure: closure.add(rdep); stack.append(rdep)
    return False, tuple(sorted(closure)), compile_paths


def compute_static_clippy_plan_for_graph(graph: WorkspaceGraph, paths: Iterable[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> StaticClippyPlan:
    fail_closed, packages, compile_paths = _collect_scoped_reverse_closure(graph, paths, check_workflow_scoped=check_workflow_scoped, include_runtime_fixtures=False, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)
    if fail_closed or not packages: return StaticClippyPlan(True, (), True, True, True)
    flags = _classify_lanes_for_graph(graph, compile_paths, ("no_default_clippy", "sign_https_clippy", "firewall_provenance_clippy"), check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)
    return StaticClippyPlan(False, packages, flags["no_default_clippy"], flags["sign_https_clippy"], flags["firewall_provenance_clippy"])


def compute_linux_test_plan_for_graph(graph: WorkspaceGraph, paths: Iterable[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = (), weights_path: Path | None = None) -> LinuxTestPlan:
    fail_closed, packages, _ = _collect_scoped_reverse_closure(graph, paths, check_workflow_scoped=check_workflow_scoped, include_runtime_fixtures=True, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)
    if fail_closed or not packages: return LinuxTestPlan(True, (), 4, "[1,2,3,4]")
    shard_count = compute_linux_shard_count(packages, weights_path=weights_path)
    return LinuxTestPlan(False, packages, shard_count, format_shard_matrix(shard_count))


def compute_linux_test_plan(repo_root: Path, paths: Iterable[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> LinuxTestPlan:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    path_list = list(paths)
    return compute_linux_test_plan_for_graph(resolved_graph, path_list, check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates, weights_path=repo_root / ".config" / "linux-shard-weights.json")


def _compute_pr_core_plan_for_graph(graph: WorkspaceGraph, paths: Iterable[str], *, roots: frozenset[str], max_shards: int, shard_counter, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = (), ensure_cli: bool = False, weights_path: Path | None = None) -> PrCoreTestPlan:
    full_matrix = format_shard_matrix(max_shards, max_shards=max_shards)
    fail_closed, packages, _ = _collect_scoped_reverse_closure(graph, paths, check_workflow_scoped=check_workflow_scoped, include_runtime_fixtures=True, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates)
    if fail_closed or not packages: return PrCoreTestPlan(True, (), max_shards, full_matrix)
    scoped_set = set(packages) & roots
    if not scoped_set: return PrCoreTestPlan(True, (), max_shards, full_matrix)
    if ensure_cli and "pqvcs-cli" in roots: scoped_set.add("pqvcs-cli")
    scoped = tuple(sorted(scoped_set))
    shard_count = shard_counter(scoped, weights_path=weights_path)
    return PrCoreTestPlan(False, scoped, shard_count, format_shard_matrix(shard_count, max_shards=max_shards))


def compute_windows_pr_core_plan_for_graph(graph: WorkspaceGraph, paths: Iterable[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = (), ensure_cli: bool = False, weights_path: Path | None = None) -> PrCoreTestPlan:
    return _compute_pr_core_plan_for_graph(graph, paths, roots=WINDOWS_PR_CORE_ROOTS, max_shards=WINDOWS_PR_CORE_MAX_SHARDS, shard_counter=compute_windows_pr_core_shard_count, check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates, ensure_cli=ensure_cli, weights_path=weights_path)


def compute_macos_pr_core_plan_for_graph(graph: WorkspaceGraph, paths: Iterable[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = (), ensure_cli: bool = False, weights_path: Path | None = None) -> PrCoreTestPlan:
    return _compute_pr_core_plan_for_graph(graph, paths, roots=MACOS_PR_CORE_ROOTS, max_shards=MACOS_PR_CORE_MAX_SHARDS, shard_counter=compute_macos_pr_core_shard_count, check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates, ensure_cli=ensure_cli, weights_path=weights_path)


def compute_windows_pr_core_plan(repo_root: Path, paths: Iterable[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = (), ensure_cli: bool = False) -> PrCoreTestPlan:
    return compute_windows_pr_core_plan_for_graph(load_workspace_graph(repo_root) if graph is None else graph, paths, check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates, ensure_cli=ensure_cli, weights_path=repo_root / ".config" / "windows-shard-weights.json")


def compute_macos_pr_core_plan(repo_root: Path, paths: Iterable[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = (), ensure_cli: bool = False) -> PrCoreTestPlan:
    return compute_macos_pr_core_plan_for_graph(load_workspace_graph(repo_root) if graph is None else graph, paths, check_workflow_scoped=check_workflow_scoped, cargo_lock_internal_only=cargo_lock_internal_only, cargo_lock_crates=cargo_lock_crates, ensure_cli=ensure_cli, weights_path=repo_root / ".config" / "macos-shard-weights.json")


class WorkerPlan(NamedTuple):
    fail_closed: bool
    crates: tuple[str, ...]
    existing_files: tuple[str, ...]
    wildcard_files: tuple[str, ...]
    run_clippy: bool = True
    clippy_crates: tuple[str, ...] = ()
    compile_paths: tuple[str, ...] = ()


def _normalize_unique_paths(paths: Iterable[str]) -> list[str]:
    cleaned: list[str] = []; seen: set[str] = set()
    for raw in paths:
        norm = raw.strip().replace("\\", "/")
        while norm.startswith("./"): norm = norm[2:]
        if norm and norm not in seen: seen.add(norm); cleaned.append(norm)
    return cleaned


def compute_worker_plan(repo_root: Path, paths: Iterable[str], *, check_workflow_scoped: bool = False, cargo_lock_internal_only: bool = False, cargo_lock_crates: Iterable[str] = ()) -> WorkerPlan:
    resolved_root, cleaned = repo_root.resolve(), _normalize_unique_paths(paths)
    if not cleaned: return WorkerPlan(True, (), (), (), True, (), ())
    fail_closed = False; changed_crates: set[str] = set(); clippy_crates: set[str] = set(); compile_paths: list[str] = []; existing_files: list[str] = []; wildcard_files: list[str] = []
    for path in cleaned:
        if check_workflow_scoped and path == CHECK_WORKFLOW_PATH: continue
        if cargo_lock_internal_only and path == CARGO_LOCK_PATH:
            lock_pkgs = tuple(c.strip() for c in cargo_lock_crates if c.strip())
            if not lock_pkgs or any(not (resolved_root / "crates" / p / "Cargo.toml").is_file() for p in lock_pkgs): fail_closed = True; break
            changed_crates.update(lock_pkgs); clippy_crates.update(lock_pkgs); compile_paths.extend(f"crates/{p}/Cargo.toml" for p in lock_pkgs); continue
        if _matches_any(path, FAIL_CLOSED_PATTERNS) or _matches_any(path, WORKER_FAIL_CLOSED_CI_CONFIG_PATTERNS): fail_closed = True; break
        fixture_crates = _match_fixture_crates(path)
        if fixture_crates:
            is_embedded = _is_compile_embedded_fixture(path)
            for fixture_crate in fixture_crates:
                if (resolved_root / "crates" / fixture_crate / "Cargo.toml").is_file():
                    changed_crates.add(fixture_crate)
                    if is_embedded: clippy_crates.add(fixture_crate)
                else: fail_closed = True; break
            if fail_closed: break
            if is_embedded: compile_paths.append(path)
        elif _matches_any(path, NON_RUST_ALLOWLIST_PATTERNS) or _matches_any(path, NON_SECONDARY_CI_CONFIG_PATTERNS):
            pass
        else:
            parts = path.split("/")
            if len(parts) >= 3 and parts[0] == "crates" and (resolved_root / "crates" / parts[1] / "Cargo.toml").is_file():
                scoped_crates = {parts[1], *_match_cross_crate_vector_consumers(path)}
                if any(not (resolved_root / "crates" / crate / "Cargo.toml").is_file() for crate in scoped_crates): fail_closed = True; break
                changed_crates.update(scoped_crates); clippy_crates.update(scoped_crates); compile_paths.append(path)
            else: fail_closed = True; break
        if (resolved_root / path).is_file():
            existing_files.append(path); parts = path.split("/")
            if len(parts) >= 3 and parts[0] == "crates" and parts[-1].endswith(".rs"): wildcard_files.append(path)
    if fail_closed: return WorkerPlan(True, (), (), (), True, (), ())
    return WorkerPlan(False, tuple(sorted(changed_crates)), tuple(sorted(existing_files)), tuple(sorted(wildcard_files)), bool(clippy_crates), tuple(sorted(clippy_crates)), tuple(compile_paths))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Classify secondary CI lanes from Cargo workspace dependency closures.")
    parser.add_argument("--repo-root", default=".", help="Path to the repository root containing Cargo.toml (default: .)")
    parser.add_argument("--lane-cache-hash", default="", help="Print a SHA-256 content hash over the specified secondary lane's transitive crate dependency closure.")
    parser.add_argument("--binary-closure-hash", default="", help="Print a SHA-256 content hash over the specified root crate's non-dev binary closure.")
    parser.add_argument("--worker-plan", action="store_true", help="Also emit worker scoping plan entries (FAIL_CLOSED, RUN_CLIPPY, CLIPPY_FAULT, CLIPPY_NO_DEFAULT, CLIPPY_CRATE, CRATE, EXISTING, WILDCARD).")
    parser.add_argument("--check-workflow-scoped", action="store_true", help="Treat .github/workflows/check.yml as already diff-scoped instead of failing closed.")
    parser.add_argument("--cargo-lock-internal-only", action="store_true", help="Treat Cargo.lock as internal-only diff-scoped instead of failing closed.")
    parser.add_argument("--cargo-lock-crates", default="", help="Comma-separated workspace crate names touched by an internal-only Cargo.lock diff.")
    parser.add_argument("--serve-json", action="store_true", help="Serve JSON-line workflow_diff, lock_diff, automation_modules, and graph_scope requests over stdio.")
    parser.add_argument("--serve-tcp", default="", help="Serve JSON-line requests over a localhost TCP address (HOST:PORT).")
    parser.add_argument("--auth-token", default="", help="Optional authentication token required for JSON-line helper requests.")
    args = parser.parse_args(argv)
    if args.serve_json or args.serve_tcp:
        try:
            from scripts import ci_scope_helper as _helper_mod
        except ModuleNotFoundError:
            import ci_scope_helper as _helper_mod
        return _helper_mod.serve_tcp(args.serve_tcp, auth_token=args.auth_token) if args.serve_tcp else _helper_mod.serve_stdio(auth_token=args.auth_token)
    repo_root = Path(args.repo_root)
    if args.lane_cache_hash:
        print(compute_lane_cache_hash(repo_root, args.lane_cache_hash))
        return 0
    if args.binary_closure_hash:
        print(compute_binary_closure_hash(repo_root, args.binary_closure_hash))
        return 0
    raw_paths = sys.stdin.read().splitlines()
    graph = load_workspace_graph(repo_root)
    scoped, lock_scoped = args.check_workflow_scoped, args.cargo_lock_internal_only
    lock_crates = tuple(c.strip() for c in args.cargo_lock_crates.split(",") if c.strip())
    kw = {"check_workflow_scoped": scoped, "cargo_lock_internal_only": lock_scoped, "cargo_lock_crates": lock_crates}
    lanes = classify_secondary_lanes_for_graph(graph, raw_paths, **kw)
    action_lanes = classify_action_lanes_for_graph(graph, raw_paths, **kw)
    visual_tool_lanes = classify_visual_tool_lanes_for_graph(graph, raw_paths, **kw)
    appliance_container = classify_appliance_container_for_graph(graph, raw_paths, **kw)
    cross_os_pr_lanes = classify_cross_os_pr_lanes_for_graph(graph, raw_paths, **kw)
    for mapping, keys in ((lanes, ("fault", "no_default", "e5", "doctest")), (action_lanes, ("sign_action", "verify_proof_action", "verify_provenance_action")), (visual_tool_lanes, ("ord_tui", "ord_mcp", "vscode_extension", "neovim_plugin")), (cross_os_pr_lanes, ("windows_pr_core", "windows_static", "macos_pr_core", "macos_clippy", "cli_smoke"))):
        for key in keys: print(f"{key}={'true' if mapping[key] else 'false'}")
    print(f"appliance_container={'true' if appliance_container else 'false'}")
    static_clippy = compute_static_clippy_plan_for_graph(graph, raw_paths, **kw)
    static_pkgs = "workspace" if (static_clippy.fail_closed or not static_clippy.packages) else ",".join(static_clippy.packages)
    print(f"static_clippy_packages={static_pkgs}\nno_default_clippy={'true' if static_clippy.no_default_clippy else 'false'}\nsign_https_clippy={'true' if static_clippy.sign_https_clippy else 'false'}\nfirewall_provenance_clippy={'true' if static_clippy.firewall_provenance_clippy else 'false'}")
    linux_test = compute_linux_test_plan_for_graph(graph, raw_paths, **kw, weights_path=repo_root / ".config" / "linux-shard-weights.json")
    linux_pkgs = "workspace" if (linux_test.fail_closed or not linux_test.packages) else ",".join(linux_test.packages)
    print(f"linux_test_packages={linux_pkgs}\nlinux_shard_matrix={linux_test.shard_matrix}\nlinux_shard_count={linux_test.shard_count}")
    win_pr = compute_windows_pr_core_plan_for_graph(graph, raw_paths, **kw, weights_path=repo_root / ".config" / "windows-shard-weights.json")
    mac_pr = compute_macos_pr_core_plan_for_graph(graph, raw_paths, **kw, weights_path=repo_root / ".config" / "macos-shard-weights.json")
    print(f"windows_pr_core_packages={'all' if (win_pr.fail_closed or not win_pr.packages) else ','.join(win_pr.packages)}\nwindows_pr_core_shard_matrix={win_pr.shard_matrix}\nwindows_pr_core_shard_count={win_pr.shard_count}\nmacos_pr_core_packages={'all' if (mac_pr.fail_closed or not mac_pr.packages) else ','.join(mac_pr.packages)}\nmacos_pr_core_shard_matrix={mac_pr.shard_matrix}\nmacos_pr_core_shard_count={mac_pr.shard_count}")
    if args.worker_plan:
        plan = compute_worker_plan(repo_root, raw_paths, **kw)
        print(f"FAIL_CLOSED={int(plan.fail_closed)}")
        if not plan.fail_closed:
            clippy_lanes = _classify_lanes_for_graph(graph, list(plan.compile_paths), ("fault", "no_default_clippy"), **kw) if plan.run_clippy and plan.compile_paths else {"fault": False, "no_default_clippy": False}
            print(f"RUN_CLIPPY={int(plan.run_clippy)}\nCLIPPY_FAULT={int(clippy_lanes['fault'])}\nCLIPPY_NO_DEFAULT={int(clippy_lanes['no_default_clippy'])}")
            for prefix, items in (("CLIPPY_CRATE", plan.clippy_crates), ("CRATE", plan.crates), ("EXISTING", plan.existing_files), ("WILDCARD", plan.wildcard_files)):
                for item in items:
                    print(f"{prefix}={item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
