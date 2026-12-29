#!/usr/bin/env python3
"""Compute secondary CI lane scope from Cargo workspace manifests.

Reads newline-delimited changed repo-relative paths from stdin and emits:
  fault=<true|false>
  no_default=<true|false>
  e5=<true|false>
  doctest=<true|false>
  sign_action=<true|false>
  verify_proof_action=<true|false>
  ord_tui=<true|false>
  vscode_extension=<true|false>
  appliance_container=<true|false>

With --worker-plan, also emits worker scoping entries:
  FAIL_CLOSED=<0|1>
  RUN_CLIPPY=<0|1>         (when FAIL_CLOSED=0)
  CLIPPY_FAULT=<0|1>       (when FAIL_CLOSED=0)
  CLIPPY_NO_DEFAULT=<0|1>  (when FAIL_CLOSED=0)
  CLIPPY_CRATE=<crate>     (when FAIL_CLOSED=0)
  CRATE=<crate>            (when FAIL_CLOSED=0)
  EXISTING=<path>          (when FAIL_CLOSED=0)
  WILDCARD=<path>          (when FAIL_CLOSED=0)

Exits non-zero on any manifest or workspace graph error so scripts/ci-scope.sh
fails closed (enabling all secondary lanes).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple

try:
    from scripts.ci_scope_graph_cache import (
        CI_SCOPE_GRAPH_CACHE_ENV,
        GRAPH_CACHE_VERSION,
        WorkspaceGraph,
        compute_workspace_manifest_fingerprint,
        load_workspace_graph_from_cache,
        serialize_workspace_graph,
    )
    from scripts import ci_scope_fixture_patterns as _fixture_patterns
except ModuleNotFoundError:
    from ci_scope_graph_cache import (
        CI_SCOPE_GRAPH_CACHE_ENV,
        GRAPH_CACHE_VERSION,
        WorkspaceGraph,
        compute_workspace_manifest_fingerprint,
        load_workspace_graph_from_cache,
        serialize_workspace_graph,
    )
    import ci_scope_fixture_patterns as _fixture_patterns

COMPILE_EMBEDDED_FIXTURE_PATTERNS = _fixture_patterns.COMPILE_EMBEDDED_FIXTURE_PATTERNS
CRATE_FIXTURE_EXCLUDE_PATTERNS = _fixture_patterns.CRATE_FIXTURE_EXCLUDE_PATTERNS
CRATE_FIXTURE_PATTERNS = _fixture_patterns.CRATE_FIXTURE_PATTERNS
SINGLE_CRATE_FIXTURE_PATTERNS = _fixture_patterns.SINGLE_CRATE_FIXTURE_PATTERNS
_is_compile_embedded_fixture = _fixture_patterns._is_compile_embedded_fixture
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
VERIFY_PROOF_ACTION_ROOTS = frozenset({"pqvcs-cli"})
ORD_TUI_ROOTS = frozenset({"pqvcs-cli"})
VSCODE_EXTENSION_ROOTS = frozenset({"pqvcs-cli"})
APPLIANCE_CONTAINER_ROOTS = frozenset({"pqvcs-m8-production-service", "pqvcs-hosted-service"})
ACTION_LANES = frozenset({"sign_action", "verify_proof_action"})
VISUAL_TOOL_LANES = frozenset({"ord_tui", "vscode_extension"})
NON_FIXTURE_LANES = ACTION_LANES | VISUAL_TOOL_LANES | frozenset({"appliance_container"})
ROOT_NON_LIB_EXCLUDED_LANES = frozenset(
    {"verify_proof_action", "ord_tui", "vscode_extension"}
)

CHECK_WORKFLOW_PATH = ".github/workflows/check.yml"

# Paths that always fail closed and enable all secondary lanes when Rust checks run.
FAIL_CLOSED_PATTERNS = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/*",
    "deny.toml",
    "supply-chain/*",
    "scripts/check.sh",
    "scripts/check.ps1",
    "scripts/ci-scope.sh",
    "scripts/ci-scope-graph.py",
    "scripts/ci_scope_graph.py",
    "scripts/ci_scope_graph_cache.py",
    "scripts/ci_scope_fixture_patterns.py",
    "scripts/ci_scope_workflow_diff.py",
    CHECK_WORKFLOW_PATH,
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
    ".github/workflows/*",
    "book.toml",
    "docs/*",
    "site/*",
    "*.md",
    ".kiro/*",
    ".agents/*",
    ".claude/*",
    ".codex/*",
    ".cursor/*",
    ".factory/*",
    ".opencode/*",
    ".pi/*",
    ".entire/*",
    "scripts/automation/*",
    "scripts/ci-runner/*",
    "scripts/ci_runner_staleness.py",
    "scripts/m8_lab/*",
    "LICENSE*",
    "NOTICE",
    ".gitignore",
    ".gitattributes",
    ".ignore",
    "scripts/.ignore",
    ".spannercgignore",
    ".mergify.yml",
    ".githooks/*",
    "scripts/guard_git.py",
    "scripts/privacy-guard.py",
    "scripts/privacy_guard.py",
    "scripts/naming-guard.py",
    "scripts/naming_guard.py",
    "scripts/naming-guard-baseline.json",
    "scripts/check-action-pins.py",
    "scripts/check_action_pins.py",
    "scripts/diff-pe-summary.py",
    "scripts/diff_pe_summary.py",
    "scripts/check-pe-imports.py",
    "scripts/check_pe_imports.py",
    "scripts/install-hooks.*",
    "scripts/install-ord.sh",
    "scripts/prune-gha-target-caches.py",
    "scripts/prune_gha_target_caches.py",
    "scripts/prune_gha_api.py",
    "scripts/stitch_loop_sync.py",
    "scripts/update-windows-shard-weights.py",
    "scripts/update_windows_shard_weights.py",
    "scripts/m5-*",
    "scripts/m6-*",
    "scripts/m7-*",
    "scripts/m7_*",
    "scripts/m8-*",
    "scripts/m8_*",
    "scripts/qualify_common.py",
    "scripts/experiment-2*",
    "scripts/evidence-gate.*",
    "scripts/final-unresolved-items-register.*",
    "scripts/independent-acceptance.*",
    "scripts/public-release-gate.*",
    "scripts/repro-record.ps1",
    "scripts/update-third-party-notice.py",
    "scripts/update_third_party_notice.py",
    "scripts/verifier-admission-checkpoint.*",
    ".github/codeql/*",
    ".github/dependabot.yml",
    ".github/hooks/*",
    ".github/ISSUE_TEMPLATE/*",
    ".github/badges/*",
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
    "scripts/test_check_python_imports.py",
    "scripts/check-cli-mldsa-cfg.py",
    "scripts/check_cli_mldsa_cfg.py",
    "scripts/check-archive-bin-allowlist.py",
    "scripts/check-file-size-ratchet.py",
    "scripts/check_file_size_ratchet.py",
    "scripts/file-size-ratchet-baseline.json",
    "scripts/check-visibility-ratchet.py",
    "scripts/check_visibility_ratchet.py",
    "scripts/visibility-ratchet-baseline.json",
    "scripts/check-cli-docs-coverage.py",
    "scripts/check_cli_docs_coverage.py",
    "scripts/cli_docs_parity.py",
    "scripts/cli_docs_drift.py",
    "scripts/artifact_schema_fixtures.py",
    "scripts/onramp_schema_fixtures.py",
    "scripts/test_artifact_schemas.py",
    "scripts/test_artifact_schemas_batch.py",
    "scripts/validate_artifact_schemas.py",
    "scripts/test_doc_honesty.py",
    "scripts/doc_honesty_scanner.py",
    "scripts/doc_honesty_spec_paths.py",
    "scripts/doc_honesty_appliance.py",
    "examples/ci/*",
    "examples/parallel-agents-demo/*",
    "actions/compare-repro-records/*",
    "actions/fetch-preview-binary.sh",
    "actions/sign/*",
    "actions/verify-proof/*",
    "actions/verify-provenance/*",
    "deploy/appliance/*",
    "deploy/helm/*",
    "editors/vscode/*",
    "packaging/homebrew/*",
    "pyproject.toml",
    "scripts/__init__.py",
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
    "scripts/prune-target-cache.py",
    "scripts/prune_target_cache.py",
    "scripts/prune_target_cache_units.py",
    "scripts/cargo-env.sh",
    "scripts/cargo-tee-active-units.sh",
    "scripts/cargo-tee-active-units.cmd",
    "scripts/cargo_tee_active_units.py",
    "scripts/sccache-probe.ps1",
    "scripts/aws-lc-prefix.py",
    "scripts/aws_lc_prefix.py",
    "scripts/generate-firewall-graph.py",
    "scripts/generate_firewall_graph.py",
    "actions/cargo-registry-cache/*",
    "actions/export-gha-cache-env/*",
    "actions/restore-aws-lc-prefix/*",
    "actions/setup-ci-tools/*",
    "actions/setup-rust-toolchain/*",
)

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


def _load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected TOML table in {path}")
    return data


def _has_doctests(member_path: Path, manifest: dict) -> bool:
    pkg = manifest.get("package", {})
    lib = manifest.get("lib")
    if isinstance(lib, dict):
        if lib.get("doctest") is False:
            return False
        crate_types = lib.get("crate-type")
        if isinstance(crate_types, list) and not any(
            ct in ("lib", "rlib", "proc-macro") for ct in crate_types
        ):
            return False
        if "path" in lib:
            return (member_path / str(lib["path"])).is_file()
        return (member_path / "src" / "lib.rs").is_file()

    if isinstance(pkg, dict) and pkg.get("autolib") is False:
        return False
    return (member_path / "src" / "lib.rs").is_file()


def _extract_workspace_deps(
    manifest: dict,
    member_dir: Path,
    repo_root: Path,
    ws_deps: dict,
    member_dir_to_pkg: dict[str, str],
    pkg_to_member_dir: dict[str, str],
    *,
    include_dev: bool,
) -> set[str]:
    dep_table_keys = ["dependencies", "build-dependencies"]
    if include_dev:
        dep_table_keys.append("dev-dependencies")

    tables: list[dict] = []
    for key in dep_table_keys:
        tbl = manifest.get(key)
        if isinstance(tbl, dict):
            tables.append(tbl)

    target_section = manifest.get("target")
    if isinstance(target_section, dict):
        for target_cfg in target_section.values():
            if not isinstance(target_cfg, dict):
                continue
            for key in dep_table_keys:
                tbl = target_cfg.get(key)
                if isinstance(tbl, dict):
                    tables.append(tbl)

    resolved: set[str] = set()
    for tbl in tables:
        for dep_key, dep_spec in tbl.items():
            if not isinstance(dep_spec, dict):
                continue
            pkg_name: str | None = None
            dep_path_str: str | None = None
            path_base: Path = member_dir

            if dep_spec.get("workspace") is True:
                ws_spec = ws_deps.get(dep_key)
                if isinstance(ws_spec, dict) and "path" in ws_spec:
                    dep_path_str = str(ws_spec["path"])
                    path_base = repo_root
                    pkg_name = str(ws_spec.get("package") or dep_key)
                else:
                    continue
            elif "path" in dep_spec:
                dep_path_str = str(dep_spec["path"])
                path_base = member_dir
                pkg_name = str(dep_spec.get("package") or dep_key)
            else:
                continue

            if pkg_name in pkg_to_member_dir:
                resolved.add(pkg_name)
                continue

            if dep_path_str is not None:
                try:
                    rel_member = (path_base / dep_path_str).resolve().relative_to(
                        repo_root.resolve()
                    ).as_posix()
                except ValueError:
                    rel_member = ""
                if rel_member in member_dir_to_pkg:
                    resolved.add(member_dir_to_pkg[rel_member])

    return resolved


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
            | ORD_TUI_ROOTS
            | VSCODE_EXTENSION_ROOTS
            | APPLIANCE_CONTAINER_ROOTS
            | SIGN_HTTPS_CLIPPY_ROOTS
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
        "ord_tui": compute_closure(ORD_TUI_ROOTS, with_root_dev=False),
        "vscode_extension": compute_closure(VSCODE_EXTENSION_ROOTS, with_root_dev=False),
        "appliance_container": compute_closure(APPLIANCE_CONTAINER_ROOTS, with_root_dev=False),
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
) -> dict[str, bool]:
    member_dir_to_pkg = graph.member_dir_to_pkg
    closures = graph.closures

    cleaned: list[str] = []
    for raw in paths:
        norm = raw.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if norm:
            cleaned.append(norm)

    if not cleaned:
        return {key: True for key in lane_keys}

    lanes = {key: False for key in lane_keys}

    for path in cleaned:
        if check_workflow_scoped and path == CHECK_WORKFLOW_PATH:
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


def classify_secondary_lanes_for_graph(
    graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False
) -> dict[str, bool]:
    return _classify_lanes_for_graph(
        graph, paths, ("fault", "no_default", "e5", "doctest"), check_workflow_scoped=check_workflow_scoped
    )


def classify_secondary_lanes(
    repo_root: Path, paths: list[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False
) -> dict[str, bool]:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    return classify_secondary_lanes_for_graph(resolved_graph, paths, check_workflow_scoped=check_workflow_scoped)


def classify_action_lanes_for_graph(
    graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False
) -> dict[str, bool]:
    return _classify_lanes_for_graph(
        graph, paths, ("sign_action", "verify_proof_action"), check_workflow_scoped=check_workflow_scoped
    )


def classify_action_lanes(
    repo_root: Path, paths: list[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False
) -> dict[str, bool]:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    return classify_action_lanes_for_graph(resolved_graph, paths, check_workflow_scoped=check_workflow_scoped)


def classify_visual_tool_lanes_for_graph(
    graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False
) -> dict[str, bool]:
    return _classify_lanes_for_graph(graph, paths, ("ord_tui", "vscode_extension"), check_workflow_scoped=check_workflow_scoped)


def classify_visual_tool_lanes(
    repo_root: Path, paths: list[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False
) -> dict[str, bool]:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    return classify_visual_tool_lanes_for_graph(resolved_graph, paths, check_workflow_scoped=check_workflow_scoped)


def classify_no_default_clippy(
    repo_root: Path, paths: list[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False
) -> bool:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    return _classify_lanes_for_graph(
        resolved_graph, paths, ("no_default_clippy",), check_workflow_scoped=check_workflow_scoped
    )["no_default_clippy"]


def classify_appliance_container_for_graph(
    graph: WorkspaceGraph, paths: list[str], *, check_workflow_scoped: bool = False
) -> bool:
    return _classify_lanes_for_graph(
        graph, paths, ("appliance_container",), check_workflow_scoped=check_workflow_scoped
    )["appliance_container"]


def classify_appliance_container(
    repo_root: Path,
    paths: list[str],
    *,
    graph: WorkspaceGraph | None = None,
) -> bool:
    resolved_graph = load_workspace_graph(repo_root) if graph is None else graph
    return classify_appliance_container_for_graph(resolved_graph, paths)


def resolve_lane_name(lane: str) -> str:
    canonical = LANE_ALIASES.get(lane.strip())
    if canonical is None:
        valid = ", ".join(sorted(LANE_ALIASES))
        raise ValueError(f"Unknown secondary lane {lane!r} (expected one of: {valid})")
    return canonical


def collect_lane_cache_inputs(repo_root: Path, lane: str) -> list[Path]:
    """Return sorted repo-relative Cargo manifest/config inputs in `lane`'s transitive closure."""
    canonical = resolve_lane_name(lane)
    member_dir_to_pkg, closures = load_workspace_closures(repo_root)
    pkg_to_member_dir = {pkg: member_dir for member_dir, pkg in member_dir_to_pkg.items()}
    roots, non_root_deps = closures[canonical]

    inputs: set[Path] = set()
    for global_rel in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml"):
        candidate = repo_root / global_rel
        if candidate.is_file():
            inputs.add(Path(global_rel))

    for pkg in sorted(roots | non_root_deps):
        member_rel = Path(pkg_to_member_dir[pkg])
        candidate = repo_root / member_rel / "Cargo.toml"
        if candidate.is_file():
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


def compute_static_clippy_plan_for_graph(
    graph: WorkspaceGraph, paths: Iterable[str], *, check_workflow_scoped: bool = False
) -> StaticClippyPlan:
    cleaned = _normalize_unique_paths(paths)
    if not cleaned:
        return StaticClippyPlan(True, (), True, True, True)
    seed_crates: set[str] = set()
    compile_paths: list[str] = []
    for path in cleaned:
        if check_workflow_scoped and path == CHECK_WORKFLOW_PATH:
            continue
        if _matches_any(path, FAIL_CLOSED_PATTERNS) or _matches_any(path, WORKER_FAIL_CLOSED_CI_CONFIG_PATTERNS):
            return StaticClippyPlan(True, (), True, True, True)
        if _matches_any(path, E5_BINARY_REPLAY_PATTERNS):
            continue
        fixture_crates = _match_fixture_crates(path)
        if fixture_crates:
            is_embedded = _is_compile_embedded_fixture(path)
            for fc in fixture_crates:
                pkg = graph.member_dir_to_pkg.get(f"crates/{fc}")
                if pkg is None:
                    return StaticClippyPlan(True, (), True, True, True)
                if is_embedded:
                    seed_crates.add(pkg)
            if is_embedded:
                compile_paths.append(path)
            continue
        if _matches_any(path, NON_RUST_ALLOWLIST_PATTERNS) or _matches_any(path, NON_SECONDARY_CI_CONFIG_PATTERNS):
            continue
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "crates":
            pkg = graph.member_dir_to_pkg.get(f"crates/{parts[1]}")
            if pkg is None:
                return StaticClippyPlan(True, (), True, True, True)
            seed_crates.add(pkg)
            compile_paths.append(path)
            continue
        return StaticClippyPlan(True, (), True, True, True)
    if not seed_crates:
        return StaticClippyPlan(True, (), True, True, True)
    closure: set[str] = set(seed_crates)
    stack = list(seed_crates)
    while stack:
        cur = stack.pop()
        for rdep in graph.reverse_deps_with_dev.get(cur, ()):
            if rdep not in closure:
                closure.add(rdep)
                stack.append(rdep)
    flags = _classify_lanes_for_graph(
        graph, compile_paths, ("no_default_clippy", "sign_https_clippy", "firewall_provenance_clippy"), check_workflow_scoped=check_workflow_scoped
    )
    return StaticClippyPlan(False, tuple(sorted(closure)), flags["no_default_clippy"], flags["sign_https_clippy"], flags["firewall_provenance_clippy"])


def compute_static_clippy_plan(
    repo_root: Path, paths: Iterable[str], *, graph: WorkspaceGraph | None = None, check_workflow_scoped: bool = False
) -> StaticClippyPlan:
    return compute_static_clippy_plan_for_graph(load_workspace_graph(repo_root) if graph is None else graph, paths, check_workflow_scoped=check_workflow_scoped)


class WorkerPlan(NamedTuple):
    fail_closed: bool
    crates: tuple[str, ...]
    existing_files: tuple[str, ...]
    wildcard_files: tuple[str, ...]
    run_clippy: bool = True
    clippy_crates: tuple[str, ...] = ()
    compile_paths: tuple[str, ...] = ()


def _normalize_unique_paths(paths: Iterable[str]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        norm = raw.strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if norm and norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


def compute_worker_plan(
    repo_root: Path, paths: Iterable[str], *, check_workflow_scoped: bool = False
) -> WorkerPlan:
    resolved_root = repo_root.resolve()
    cleaned = _normalize_unique_paths(paths)
    if not cleaned:
        return WorkerPlan(True, (), (), (), True, (), ())

    fail_closed = False
    changed_crates: set[str] = set()
    clippy_crates: set[str] = set()
    compile_paths: list[str] = []
    existing_files: list[str] = []
    wildcard_files: list[str] = []

    for path in cleaned:
        if check_workflow_scoped and path == CHECK_WORKFLOW_PATH:
            continue
        if _matches_any(path, FAIL_CLOSED_PATTERNS) or _matches_any(
            path, WORKER_FAIL_CLOSED_CI_CONFIG_PATTERNS
        ):
            fail_closed = True
            break
        fixture_crates = _match_fixture_crates(path)
        if fixture_crates:
            is_embedded = _is_compile_embedded_fixture(path)
            for fixture_crate in fixture_crates:
                if (resolved_root / "crates" / fixture_crate / "Cargo.toml").is_file():
                    changed_crates.add(fixture_crate)
                    if is_embedded:
                        clippy_crates.add(fixture_crate)
                else:
                    fail_closed = True
                    break
            if fail_closed:
                break
            if is_embedded:
                compile_paths.append(path)
        elif _matches_any(path, NON_RUST_ALLOWLIST_PATTERNS):
            pass
        elif _matches_any(path, NON_SECONDARY_CI_CONFIG_PATTERNS):
            pass
        else:
            parts = path.split("/")
            if (
                len(parts) >= 3
                and parts[0] == "crates"
                and (resolved_root / "crates" / parts[1] / "Cargo.toml").is_file()
            ):
                changed_crates.add(parts[1])
                clippy_crates.add(parts[1])
                compile_paths.append(path)
            else:
                fail_closed = True
                break

        candidate = resolved_root / path
        if candidate.is_file():
            existing_files.append(path)
            parts = path.split("/")
            if len(parts) >= 3 and parts[0] == "crates" and parts[-1].endswith(".rs"):
                wildcard_files.append(path)

    if fail_closed:
        return WorkerPlan(True, (), (), (), True, (), ())

    return WorkerPlan(
        fail_closed=False,
        crates=tuple(sorted(changed_crates)),
        existing_files=tuple(sorted(existing_files)),
        wildcard_files=tuple(sorted(wildcard_files)),
        run_clippy=bool(clippy_crates),
        clippy_crates=tuple(sorted(clippy_crates)),
        compile_paths=tuple(compile_paths),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Classify secondary CI lanes from Cargo workspace dependency closures.")
    parser.add_argument("--repo-root", default=".", help="Path to the repository root containing Cargo.toml (default: .)")
    parser.add_argument("--lane-cache-hash", default="", help="Print a SHA-256 content hash over the specified secondary lane's transitive crate dependency closure.")
    parser.add_argument("--binary-closure-hash", default="", help="Print a SHA-256 content hash over the specified root crate's non-dev binary closure.")
    parser.add_argument("--worker-plan", action="store_true", help="Also emit worker scoping plan entries (FAIL_CLOSED, RUN_CLIPPY, CLIPPY_FAULT, CLIPPY_NO_DEFAULT, CLIPPY_CRATE, CRATE, EXISTING, WILDCARD).")
    parser.add_argument("--check-workflow-scoped", action="store_true", help="Treat .github/workflows/check.yml as already diff-scoped instead of failing closed.")
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root)
    if args.lane_cache_hash:
        print(compute_lane_cache_hash(repo_root, args.lane_cache_hash))
        return 0
    if args.binary_closure_hash:
        print(compute_binary_closure_hash(repo_root, args.binary_closure_hash))
        return 0
    raw_paths = sys.stdin.read().splitlines()
    graph = load_workspace_graph(repo_root)
    scoped = args.check_workflow_scoped
    lanes = classify_secondary_lanes_for_graph(graph, raw_paths, check_workflow_scoped=scoped)
    action_lanes = classify_action_lanes_for_graph(graph, raw_paths, check_workflow_scoped=scoped)
    visual_tool_lanes = classify_visual_tool_lanes_for_graph(graph, raw_paths, check_workflow_scoped=scoped)
    appliance_container = classify_appliance_container_for_graph(graph, raw_paths, check_workflow_scoped=scoped)
    for key in ("fault", "no_default", "e5", "doctest"):
        print(f"{key}={'true' if lanes[key] else 'false'}")
    for key in ("sign_action", "verify_proof_action"):
        print(f"{key}={'true' if action_lanes[key] else 'false'}")
    for key in ("ord_tui", "vscode_extension"):
        print(f"{key}={'true' if visual_tool_lanes[key] else 'false'}")
    print(f"appliance_container={'true' if appliance_container else 'false'}")
    static_clippy = compute_static_clippy_plan_for_graph(graph, raw_paths, check_workflow_scoped=scoped)
    static_pkgs = "workspace" if (static_clippy.fail_closed or not static_clippy.packages) else ",".join(static_clippy.packages)
    print(f"static_clippy_packages={static_pkgs}")
    print(f"no_default_clippy={'true' if static_clippy.no_default_clippy else 'false'}")
    print(f"sign_https_clippy={'true' if static_clippy.sign_https_clippy else 'false'}")
    print(f"firewall_provenance_clippy={'true' if static_clippy.firewall_provenance_clippy else 'false'}")
    if args.worker_plan:
        plan = compute_worker_plan(repo_root, raw_paths, check_workflow_scoped=scoped)
        print(f"FAIL_CLOSED={'1' if plan.fail_closed else '0'}")
        if not plan.fail_closed:
            if plan.run_clippy and plan.compile_paths:
                clippy_lanes = _classify_lanes_for_graph(graph, list(plan.compile_paths), ("fault", "no_default_clippy"), check_workflow_scoped=scoped)
                clippy_fault, clippy_no_default = clippy_lanes["fault"], clippy_lanes["no_default_clippy"]
            else:
                clippy_fault, clippy_no_default = False, False
            print(f"RUN_CLIPPY={'1' if plan.run_clippy else '0'}")
            print(f"CLIPPY_FAULT={'1' if clippy_fault else '0'}")
            print(f"CLIPPY_NO_DEFAULT={'1' if clippy_no_default else '0'}")
            for crate in plan.clippy_crates:
                print(f"CLIPPY_CRATE={crate}")
            for crate in plan.crates:
                print(f"CRATE={crate}")
            for item in plan.existing_files:
                print(f"EXISTING={item}")
            for item in plan.wildcard_files:
                print(f"WILDCARD={item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
