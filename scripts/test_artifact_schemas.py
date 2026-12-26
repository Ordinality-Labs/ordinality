#!/usr/bin/env python3
"""Draft 2020-12 JSON Schema validation suite for all seven artifact schemas under artifacts/.

Runs completely offline using the Python stdlib validator in
`scripts/validate_artifact_schemas.py`, and additionally cross-checks against
`check-jsonschema` when provisioned on PATH.
"""

from __future__ import annotations

import concurrent.futures
import copy
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
ARTIFACTS_DIR = REPO_ROOT / "artifacts"

from scripts.validate_artifact_schemas import (
    SchemaError,
    load_json_strict,
    loads_json_strict,
    main as validator_main,
    run_batch,
    validate_instance,
    validate_metaschema,
)

EXPECTED_SCHEMAS = (
    "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json",
    "artifacts/evidence-gate/platform-artifact.schema.json",
    "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json",
    "artifacts/independent-acceptance/independent-acceptance-packet.schema.json",
    "artifacts/m5-handoff/m5-handoff-packet.schema.json",
    "artifacts/public-release-gate/public-release-packet.schema.json",
    "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json",
)

COMMIT = "0123456789abcdef0123456789abcdef01234567"
TREE = "89abcdef0123456789abcdef0123456789abcdef"


def sha64(ch: str) -> str:
    return ch * 64


def freeze() -> dict[str, str]:
    return {"commit": COMMIT, "tree": TREE}


def build_platform_artifact(platform: str = "linux") -> dict[str, Any]:
    lanes = [
        {
            "lane": lane_name,
            "listed": 3,
            "executed": 3,
            "passed": 3,
            "comparison": "exact-pass",
            "artifact_sha256": sha64("a"),
        }
        for lane_name in (
            "inventory",
            "default",
            "no-default-backend",
            "e5",
            "fault-injection",
            "production-refusals",
        )
    ]
    return {
        "schema_version": "m4-evidence-gate-platform/v1",
        "platform": platform,
        "freeze": freeze(),
        "lanes": lanes,
        "fault_feature_lint": {
            "command": "cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings",
            "exit_code": 0,
            "artifact_sha256": sha64("a"),
        },
        "production_negative_capability": {
            "feature_refusals": 1,
            "startup_refusals": 1,
            "artifact_sha256": sha64("a"),
        },
        "fuzz_targets": [
            {
                "target": "fuzz_decode_envelope",
                "compiled": True,
                "smoke_cases": 1,
                "artifact_sha256": sha64("a"),
            }
        ],
        "mutation_archive": {
            "schema_version": "m4-mutation-outcomes/v1",
            "archive_sha256": sha64("a"),
            "outcomes": [
                {
                    "case_id": "e5/mutant-001",
                    "detected": True,
                    "artifact_sha256": sha64("a"),
                }
            ],
        },
    }


def build_producer() -> dict[str, Any]:
    return {
        "identity": "fd15-independent-generator",
        "version": "1.0.0",
        "implementation_sha256": sha64("1"),
        "input_manifest_sha256": sha64("2"),
        "independence_verified": True,
        "no_production_parser_reuse_verified": True,
        "no_production_encoder_reuse_verified": True,
    }


VECTOR_FAMILIES = (
    "hdr-a-hwm-h48-h64",
    "authority-event-v1",
    "genesis-container",
    "logkeycert-rootdigest",
    "strict-hss",
    "envelope-action",
    "merge-triples",
    "land-receipt-issuance-seal",
    "stop-floor-intake-contexts",
    "monitor-fork-evidence",
    "reserved-names-capsule",
    "locator",
)


def build_contract_vector_packet() -> dict[str, Any]:
    return {
        "schema_version": "m4-contract-vector-checkpoint/v1",
        "freeze": freeze(),
        "conformance": {
            "schema_version": "m4-contract-conformance-evidence/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "registry_schema_version": "m4-conformance-index/v1",
            "registry_rows": 40,
            "supported_tags": 35,
            "canonical_errors": 17,
            "feature_floors": 2,
            "positive_vector_hashes": 46,
            "negative_mutations": 90,
            "producer": build_producer(),
        },
        "corpus": {
            "schema_version": "m4-fd15-corpus-evidence/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "ballot": "1A",
            "header": "native-a",
            "header_hex": "50515643534c000100000000cb027352",
            "operational_contexts": [
                "ord/ticket/1\u0000",
                "ord/intake/1\u0000",
                "ord/floor/1\u0000",
                "ord/floor-read/1\u0000",
                "ord/f3-ack/1\u0000",
                "ord/copy/1\u0000",
                "ord/auth/1\u0000",
            ],
            "generator_command": "python3 encode_vectors.py",
            "output_sha256": sha64("a"),
            "corpus_sha256": sha64("a"),
            "mutation_manifest_sha256": sha64("a"),
            "polarity_check_sha256": sha64("a"),
            "generator": build_producer(),
            "key_references": 3,
            "positive_cases": 46,
            "negative_cases": 90,
            "reserved_name_refusals": 11,
            "unallocated_name_refusals": 3,
            "record_coverage": [
                {
                    "record_type": "authority-event-v1",
                    "positive_cases": 1,
                    "negative_cases": 2,
                    "single_field_mutations": 1,
                    "valid_prefix_truncations": 1,
                    "artifact_sha256": sha64("a"),
                }
            ],
            "family_coverage": [
                {
                    "family": fam,
                    "positive_cases": 1,
                    "negative_cases": 2,
                    "single_field_mutations": 1,
                    "valid_prefix_truncations": 1,
                    "artifact_sha256": sha64("a"),
                }
                for fam in VECTOR_FAMILIES
            ],
        },
        "supply_chain": {
            "schema_version": "m4-supply-chain-evidence/v1",
            "freeze": freeze(),
            "build_firewall_report_sha256": sha64("a"),
            "qualification_report_sha256": sha64("a"),
            "provenance_attestation_sha256": sha64("a"),
            "sbom_sha256": sha64("a"),
            "cargo_deny_report_sha256": sha64("a"),
            "cargo_vet_report_sha256": sha64("a"),
            "offline_source_archive_sha256": sha64("a"),
            "cargo_lock_sha256": sha64("a"),
            "approved_graph_sha256": sha64("a"),
            "registry_packages": 100,
            "workspace_packages": 10,
            "crypto_provider": "aws-lc-rs",
            "crypto_provider_version": "1.19.0",
            "crypto_sys": "aws-lc-sys",
            "crypto_sys_version": "0.47.0",
            "crypto_provider_count": 1,
            "test_signer_free_release_dag": True,
            "substitute_source_negative_detected": True,
            "comparison": "exact-pass",
        },
        "windows_repro": {
            "schema_version": "m4-windows-repro-evidence/v1",
            "freeze": freeze(),
            "platform": "windows",
            "left_environment": "runner-windows-a",
            "right_environment": "runner-windows-b",
            "left_record_sha256": sha64("a"),
            "right_record_sha256": sha64("b"),
            "report_sha256": sha64("a"),
            "artifact_count": 2,
            "comparison": "exact-pass",
            "source_date_epoch_pinned": True,
            "brepro_used": True,
            "path_remapping_used": True,
            "toolchain_inputs_match": True,
            "artifact_digests_match": True,
        },
        "error_matrix": {
            "schema_version": "m4-error-position-matrix/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "position_rule": "fd15-checker/3.1a",
            "rows": [
                {
                    "case_id": "negative-000",
                    "error": "Truncated",
                    "field": "tag",
                    "offset": 1,
                    "artifact_sha256": sha64("a"),
                },
                {
                    "case_id": "negative-001",
                    "error": "RunAlreadyConsumed",
                    "field": "tag",
                    "offset": None,
                    "artifact_sha256": sha64("a"),
                },
                {
                    "case_id": "negative-002",
                    "error": "Incomplete",
                    "field": "tag",
                    "offset": None,
                    "artifact_sha256": sha64("a"),
                },
            ],
        },
        "split_review": {
            "schema_version": "m4-producer-consumer-split-review/v1",
            "freeze": freeze(),
            "reviewer_identity": "human-split-reviewer",
            "reviewer_key_id": sha64("a"),
            "producer_identity": "fd15-independent-generator",
            "consumer_identity": "pqvcs-rust-consumer",
            "artifact_sha256": sha64("a"),
            "decision": "approved",
            "reviewed_cases": 136,
            "human_reviewer_verified": True,
            "exact_scope_verified": True,
            "independent_of_producer": True,
            "independent_of_consumer": True,
            "production_parser_reuse_absent": True,
            "production_encoder_reuse_absent": True,
        },
    }


def build_final_unresolved_items_packet() -> dict[str, Any]:
    prereq_tasks = ("0.5", "0.6", "6.11", "7.5", "8.1", "8.2", "8.3", "8.4")
    return {
        "schema_version": "m4-final-unresolved-items-packet/v1",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("e"),
        "exact_hash_approval": {
            "schema_version": "m4-exact-hash-approval/v1",
            "freeze": freeze(),
            "independent_review_artifact_sha256": sha64("1"),
            "reviewer_identity": "independent-reviewer-01",
            "reviewer_key_sha256": sha64("2"),
            "reviewer_independence_verified": True,
            "review_exact_scope_verified": True,
            "review_precedes_approval_verified": True,
            "approval_artifact_sha256": sha64("3"),
            "founder_identity": "founder-01",
            "founder_key_sha256": sha64("4"),
            "founder_human_verified": True,
            "approval_exact_scope_verified": True,
            "requirements_sha256": sha64("a"),
            "design_sha256": sha64("b"),
            "tasks_sha256": sha64("c"),
            "decision_log_sha256": sha64("d"),
            "evidence_manifest_sha256": sha64("e"),
            "capability_dag_sha256": sha64("f"),
            "unresolved_decision_register_sha256": sha64("1"),
            "scope_dispositions": [
                {"scope": "research-text", "disposition": "approved"},
                {"scope": "candidate-spec-freeze", "disposition": "approved"},
                {"scope": "implementation-authorization", "disposition": "not-approved"},
                {"scope": "deployment-qualification", "disposition": "not-approved"},
            ],
            "silent_edits_invalidate_approval": True,
            "input_digest_changes_reopen_dependents": True,
        },
        "coding_authorization": {
            "schema_version": "m4-coding-authorization/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "authorization_sha256": sha64("b"),
            "authorizer_identity": "founder-01",
            "authorizer_key_sha256": sha64("4"),
            "human_authorizer_verified": True,
            "exact_scope_verified": True,
            "separate_from_founder_approval_verified": True,
            "after_preconditions_verified": True,
            "implementation_authorization_granted": True,
            "deployment_qualification_granted": False,
            "public_release_granted": False,
        },
        "prerequisites": [
            {
                "schema_version": "m4-final-register-prerequisite/v1",
                "task": task,
                "freeze": freeze(),
                "status": "closed",
                "artifact_sha256": sha64("a"),
                "report_sha256": sha64("c"),
                "positive_cases": 2,
                "intended_mutant_cases": 1,
                "exact_error_positions": 1,
                "unchanged_state_verified": True,
            }
            for task in prereq_tasks
        ],
        "register": {
            "schema_version": "m4-final-unresolved-items-register/v1",
            "freeze": freeze(),
            "register_sha256": sha64("9"),
            "review_artifact_sha256": sha64("d"),
            "reviewer_identity": "register-reviewer-01",
            "reviewer_key_sha256": sha64("2"),
            "reviewer_independence_verified": True,
            "exact_register_hash_reviewed": True,
            "items": [
                {
                    "id": "EV-FORMAL-RERUN",
                    "owner": "formal-lead",
                    "gate": "8.100-closure-review",
                    "evidence_sha256": sha64("a"),
                    "founder_dependency": "none",
                    "closing_evidence": "exact-hash-independent-rerun-evidence",
                    "invalidation_rule": "any input digest change invalidates dependent closure",
                    "coordinate": {
                        "kind": "immutable-object",
                        "object_sha256": sha64("a"),
                    },
                    "coordinate_provenance_independently_verified": True,
                    "status": "open",
                    "refusal": {
                        "schema_version": "m4-explicit-refusal-evidence/v1",
                        "dependent_claim": "production-deployment",
                        "artifact_sha256": sha64("c"),
                        "startup_refusal_cases": 1,
                        "profile_refusal_cases": 2,
                        "exact_error_positions": 3,
                        "unchanged_state_verified": True,
                        "explicit_refusal_verified": True,
                        "not_represented_as_qualified": True,
                    },
                }
            ],
        },
    }


def build_independent_acceptance_packet() -> dict[str, Any]:
    def publisher(identity: str) -> dict[str, Any]:
        return {
            "identity": identity,
            "key_id_sha256": sha64("0"),
            "human_verified": True,
            "independence_verified": True,
        }

    def platform_run(platform: str, artifact_ch: str) -> dict[str, Any]:
        return {
            "schema_version": "m4-independent-acceptance-run/v1",
            "freeze": freeze(),
            "platform": platform,
            "artifact_sha256": sha64(artifact_ch),
            "guide_sha256": sha64("c"),
            "dossier_sha256": sha64("7"),
            "corpus_sha256": sha64("d"),
            "runner": publisher(f"{platform}-independent-runner"),
            "positive_cases": 6,
            "intended_mutant_cases": 3,
            "exact_error_positions": 3,
            "unchanged_state_checks": 3,
            "list_execute_compare_exact": True,
            "production_adapter_absent_verified": True,
        }

    return {
        "schema_version": "m4-independent-acceptance/v1",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("1"),
        "guide": {
            "schema_version": "m4-independent-acceptance-guide/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("c"),
            "publisher": publisher("independent-acceptance-publisher"),
            "audience": "private-acceptance-reviewers",
            "distribution": "private",
            "sections": ["scope", "verification"],
            "immutable_artifact_verified": True,
            "exact_scope_verified": True,
            "no_public_release_action_verified": True,
        },
        "dossier": {
            "schema_version": "m4-independent-acceptance-dossier/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("7"),
            "publisher": publisher("independent-test-dossier-author"),
            "audience": "private-acceptance-reviewers",
            "distribution": "private",
            "immutable_artifact_verified": True,
            "exact_scope_verified": True,
            "requirements": [
                {
                    "requirement": req,
                    "positive_cases": 2,
                    "intended_mutant_cases": 1,
                    "exact_error_positions": 1,
                    "unchanged_state_checks": 1,
                    "artifact_sha256": sha64("8"),
                }
                for req in ("14.5", "16.1", "16.2", "16.3", "16.4", "16.5")
            ],
        },
        "corpus": {
            "schema_version": "m4-independent-corpus-acceptance/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("a"),
            "conformance_manifest_sha256": sha64("b"),
            "registry_validation_sha256": sha64("c"),
            "corpus_sha256": sha64("d"),
            "mutation_manifest_sha256": sha64("e"),
            "exact_command_sha256": sha64("9"),
            "key_references_sha256": sha64("8"),
            "polarity_check_sha256": sha64("f"),
            "df09_report_sha256": sha64("0"),
            "generator_script": "docs/research/pre-m4/fd15-vectors/encode_vectors.py",
            "selected_header": "native-a",
            "producer": build_producer(),
            "positive_cases": 24,
            "negative_cases": 36,
            "mutation_manifest_rows": 36,
            "registry_rows": 40,
            "supported_tags": 35,
            "vector_families": [
                {
                    "family": fam,
                    "positive_cases": 2,
                    "negative_cases": 3,
                    "single_field_mutations": 2,
                    "valid_prefix_truncations": 1,
                    "artifact_sha256": sha64("1"),
                }
                for fam in VECTOR_FAMILIES
            ],
            "header_rows": [
                {
                    "role": "native-a",
                    "positive_cases": 2,
                    "negative_cases": 2,
                    "cross_role_refusals": 1,
                    "crc_cases": 1,
                    "artifact_sha256": sha64("5"),
                },
                {
                    "role": "native-b",
                    "positive_cases": 2,
                    "negative_cases": 2,
                    "cross_role_refusals": 1,
                    "crc_cases": 1,
                    "artifact_sha256": sha64("6"),
                },
            ],
            "registry_manifest_validated": True,
            "mutation_manifest_complete": True,
            "byte_lengths_complete": True,
            "error_positions_complete": True,
            "independent_polarity_check": True,
            "df09_verified": True,
        },
        "prerequisites": [
            {
                "task": task,
                "freeze": freeze(),
                "artifact_sha256": sha64("a"),
                "permit_or_report_sha256": sha64("b"),
                "positive_cases": 2,
                "intended_mutant_cases": 1,
                "exact_error_positions": 1,
                "unchanged_state_verified": True,
            }
            for task in ("6.11", "7.1", "7.2", "7.3", "7.4")
        ],
        "platforms": [platform_run("linux", "2"), platform_run("windows", "3")],
        "design_change": {
            "schema_version": "m4-design-change-reopen/v1",
            "freeze": freeze(),
            "approved_requirements_sha256": sha64("c"),
            "approved_design_sha256": sha64("c"),
            "approved_tasks_sha256": sha64("c"),
            "current_requirements_sha256": sha64("c"),
            "current_design_sha256": sha64("c"),
            "current_tasks_sha256": sha64("c"),
            "impact_assessment_sha256": sha64("f"),
            "design_changed": False,
            "impact_rows": [
                {
                    "artifact": art,
                    "affected": False,
                    "action": "not-affected",
                    "artifact_sha256": sha64("c"),
                    "evidence_sha256": sha64("d"),
                    "reviewer": publisher("design-impact-reviewer"),
                }
                for art in ("M-ID", "M-ORD", "M-LAND", "M-POL", "independent-review")
            ],
            "unchanged_scope_verified": True,
            "stale_evidence_invalidated": False,
        },
        "release_abstention": {
            "schema_version": "m4-independent-release-abstention/v1",
            "freeze": freeze(),
            "artifact_sha256": sha64("4"),
            "publication_rights": "none-implied",
            "distribution": "private",
            "public_release_action": "none",
            "public_artifact_count": 0,
            "no_public_release_action_verified": True,
            "release_gate_not_invoked_verified": True,
        },
    }


def build_m5_handoff_packet() -> dict[str, Any]:
    def pins(output_ch: str) -> dict[str, str]:
        return {
            "host_fingerprint_sha256": sha64("0"),
            "environment_sha256": sha64("1"),
            "input_sha256": sha64("2"),
            "executable_sha256": sha64("3"),
            "dependency_sha256": sha64("4"),
            "command_trace_sha256": sha64("5"),
            "output_artifact_sha256": sha64(output_ch),
        }

    def timing_run(workload: str, output_ch: str) -> dict[str, Any]:
        return {
            "schema_version": "m4-df07-timing-run/v1",
            "platform": "linux",
            "workload": workload,
            "measurement_label": "[MEASURED - CLEAN]",
            "measurement_scope": {
                "includes_signing": True,
                "includes_verification": True,
                "includes_fsync": True,
                "includes_network": True,
                "includes_witness_coverage": True,
            },
            "pins": pins(output_ch),
            "clean_idle_verified": True,
            "spans": [
                {
                    "span": "end_to_end",
                    "sample_count": 100,
                    "censored_count": 0,
                    "denominator": 100,
                    "min_ns": 1,
                    "median_ns": 700,
                    "p95_ns": 710,
                    "p99_ns": 720,
                    "max_ns": 730,
                    "samples_artifact_sha256": sha64("6"),
                }
            ],
            "overlapping_span_accounting": True,
            "censored_tail_accounting": True,
        }

    def timing_pair(workload: str) -> dict[str, Any]:
        return {
            "original": timing_run(workload, "e"),
            "rerun": timing_run(workload, "f"),
            "rerun_original_artifact_sha256": sha64("e"),
            "comparison_artifact_sha256": sha64("7"),
            "original_artifacts_preserved": True,
            "independent_rerun_verified": True,
        }

    def exp_measurement(algorithm: str, output_ch: str) -> dict[str, Any]:
        log_metrics = (
            None
            if algorithm == "ecdsa-p384"
            else {
                "append_time_median_ns": 100,
                "append_time_p99_ns": 120,
                "bytes_per_action_median": 2048,
                "bytes_per_action_max": 4096,
                "checkpoint_sign_time_median_ns": 50,
                "checkpoint_sign_time_p99_ns": 60,
                "full_log_verify_time_ns": 1000,
                "log_verification_passed": True,
            }
        )
        return {
            "pins": pins(output_ch),
            "sign_time_median_ns": 20,
            "sign_time_p99_ns": 30,
            "verify_time_median_ns": 40,
            "verify_time_p99_ns": 50,
            "throughput_milli_actions_per_second": 10000,
            "log_metrics": log_metrics,
        }

    def topic(ch: str) -> dict[str, Any]:
        return {
            "disposition": "accepted-for-m5",
            "owner": "m5-performance-owner",
            "review_artifact_sha256": sha64(ch),
            "positive_artifact_sha256": sha64("a"),
            "intended_mutant_artifact_sha256": sha64("b"),
            "mutant_error_position": "adapter-test intended-mutant-position",
            "unchanged_state_verified": True,
        }

    return {
        "schema_version": "m5-handoff-packet/v1",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("c"),
        "df07_pairs": [
            timing_pair("time-to-first-saved-change"),
            timing_pair("hot-main-1000-writers"),
        ],
        "experiment1_rows": [
            {
                "algorithm": alg,
                "writers": 16,
                "change_size_bytes": 2048,
                "actions": 1000,
                "batch_size": 100,
                "original": exp_measurement(alg, "e"),
                "rerun": exp_measurement(alg, "f"),
                "rerun_original_artifact_sha256": sha64("e"),
                "comparison_artifact_sha256": sha64("7"),
                "original_artifacts_preserved": True,
                "independent_rerun_verified": True,
            }
            for alg in ("composite", "ml-dsa-87", "ecdsa-p384")
        ],
        "hot_main": {
            "writers": 1000,
            "max_in_flight": 1000,
            "pass_bar": {
                "median_land_ms_1000_writers": 800,
                "bytes_per_signed_action_cap": None,
                "signing_time_published": True,
                "verification_time_published": True,
                "tier1_additional_fetch_basis_points": 999,
                "tier2_audit_entries": 30000,
                "tier2_audit_elapsed_ms": 59999,
            },
            "df02_matrix_report_sha256": sha64("d"),
            "df07_evidence_manifest_sha256": sha64("c"),
        },
        "reviews": {
            "performance_ledger_artifact_sha256": sha64("a"),
            "branches": topic("d"),
            "workspaces": topic("e"),
            "storage_packing": {
                "review": topic("f"),
                "garbage_collection_explicitly_excluded": True,
                "object_reclamation_verified_absent": True,
                "history_rewrite_verified_absent": True,
            },
        },
    }


def build_public_release_packet() -> dict[str, Any]:
    def platform_prov(platform: str, producer: str, key_ch: str) -> dict[str, Any]:
        return {
            "schema_version": "m4-public-release-platform-provenance/v1",
            "platform": platform,
            "freeze": freeze(),
            "producer_identity": producer,
            "producer_key_id": sha64(key_ch),
            "independence_verified": True,
            "artifact_sha256": sha64("2"),
            "source_archive_sha256": sha64("a"),
            "evidence_gate": {
                "artifact_sha256": sha64("3"),
                "report_sha256": sha64("9"),
                "comparison": "exact-pass",
                "hosts": 2,
                "tests": 100,
                "mutations": 12,
            },
            "full_verifier": {
                "manifest_sha256": sha64("b"),
                "report_sha256": sha64("4"),
                "status": "verified",
                "positive_vectors": 35,
                "negative_vectors": 86,
            },
        }

    return {
        "schema_version": "m4-public-release-packet/v1",
        "publication_rights": "none-implied",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha64("c"),
        "source_archive_sha256": sha64("a"),
        "platform_provenance": [
            platform_prov("linux", "linux-runner-01", "1"),
            platform_prov("windows", "windows-runner-01", "5"),
        ],
        "source_sanitization": {
            "schema_version": "m4-public-release-source-sanitization/v1",
            "freeze": freeze(),
            "source_archive_sha256": sha64("a"),
            "scanner_identity": "scanner-01",
            "scanner_key_id": sha64("7"),
            "scanner_independence_verified": True,
            "rule_manifest_sha256": sha64("8"),
            "report_sha256": sha64("b"),
            "verdict": "clean",
            "coverage": "complete",
            "scanned_bytes": 1048576,
            "skipped_bytes": 0,
            "tier1_findings": 0,
            "tier2_findings": 0,
        },
        "signoffs": [
            {
                "schema_version": "m4-public-release-signoff/v1",
                "kind": "legal-counsel",
                "freeze": freeze(),
                "evidence_manifest_sha256": sha64("c"),
                "artifact_sha256": sha64("d"),
                "decision": {
                    "status": "approved",
                    "signer_identity": "counsel-01",
                    "signer_key_id": sha64("e"),
                    "decision_sha256": sha64("1"),
                    "human_signer_verified": True,
                    "exact_scope_verified": True,
                    "independent_of_release_producers": True,
                },
            },
            {
                "schema_version": "m4-public-release-signoff/v1",
                "kind": "release-clearance",
                "freeze": freeze(),
                "evidence_manifest_sha256": sha64("c"),
                "artifact_sha256": sha64("d"),
                "decision": {
                    "status": "approved",
                    "signer_identity": "clearance-01",
                    "signer_key_id": sha64("f"),
                    "decision_sha256": sha64("2"),
                    "human_signer_verified": True,
                    "exact_scope_verified": True,
                    "independent_of_release_producers": True,
                },
            },
        ],
        "naming_hold": {
            "schema_version": "m4-public-release-naming-hold/v1",
            "freeze": freeze(),
            "evidence_manifest_sha256": sha64("c"),
            "artifact_sha256": sha64("0"),
            "state": {
                "status": "lifted",
                "decision_sha256": sha64("3"),
                "legal_counsel_decision_sha256": sha64("1"),
                "lifted_by": "naming-authority-01",
                "human_signoff_verified": True,
                "exact_scope_verified": True,
            },
        },
    }


def build_verifier_admission_packet() -> dict[str, Any]:
    return {
        "schema_version": "m4-verifier-admission-packet/v1",
        "inventory_schema_version": "m4-verifier-admission-inventory/v1",
        "freeze": freeze(),
        "cases": [
            {
                "case_id": "case-01",
                "positive": {
                    "selector": "checkpoint::positive",
                    "platform": "linux",
                    "comparison": "exact-pass",
                    "assertions": 3,
                    "artifact_sha256": sha64("a"),
                },
                "mutants": [
                    {
                        "mutant_id": "mutant-01",
                        "selector": "checkpoint::intended_mutant",
                        "platform": "linux",
                        "detected": True,
                        "expected_error": "ERR_INTENDED_MUTANT",
                        "actual_error": "ERR_INTENDED_MUTANT",
                        "expected_position": 17,
                        "actual_position": 17,
                        "durable_state_before_sha256": sha64("b"),
                        "durable_state_after_sha256": sha64("b"),
                        "artifact_sha256": sha64("c"),
                    }
                ],
                "cross_platform_comparison": {
                    "linux_artifact_sha256": sha64("a"),
                    "windows_artifact_sha256": sha64("d"),
                    "linux_output_sha256": sha64("e"),
                    "windows_output_sha256": sha64("e"),
                    "comparison": "exact-pass",
                },
            },
            {
                "case_id": "case-02",
                "positive": {
                    "selector": "checkpoint::positive-2",
                    "platform": "windows",
                    "comparison": "exact-pass",
                    "assertions": 1,
                    "artifact_sha256": sha64("a"),
                },
                "mutants": [],
            },
        ],
    }


SCHEMA_BUILDERS = {
    "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json": build_contract_vector_packet,
    "artifacts/evidence-gate/platform-artifact.schema.json": build_platform_artifact,
    "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json": build_final_unresolved_items_packet,
    "artifacts/independent-acceptance/independent-acceptance-packet.schema.json": build_independent_acceptance_packet,
    "artifacts/m5-handoff/m5-handoff-packet.schema.json": build_m5_handoff_packet,
    "artifacts/public-release-gate/public-release-packet.schema.json": build_public_release_packet,
    "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json": build_verifier_admission_packet,
}


def _load_draft202012_validator() -> Any | None:
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None
    return Draft202012Validator


def _run_check_jsonschema(
    check_jsonschema: str, schema_path: Path, fixture_path: Path
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            check_jsonschema,
            "--schemafile",
            str(schema_path),
            str(fixture_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


class ArtifactSchemaValidationTests(unittest.TestCase):
    def test_discovers_exact_seven_artifact_schemas(self) -> None:
        discovered = tuple(
            p.relative_to(REPO_ROOT).as_posix()
            for p in sorted(ARTIFACTS_DIR.glob("*/*.schema.json"))
        )
        self.assertEqual(discovered, EXPECTED_SCHEMAS)

    def test_all_seven_schemas_pass_draft_2020_12_metaschema(self) -> None:
        loaded_schemas: list[tuple[str, dict[str, Any]]] = []
        for rel_path in EXPECTED_SCHEMAS:
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                loaded_schemas.append((rel_path, schema))
                errors = validate_metaschema(schema, source=rel_path)
                self.assertEqual(errors, [], f"{rel_path} metaschema errors: {errors}")

        validator_cls = _load_draft202012_validator()
        if validator_cls is not None:
            for rel_path, schema in loaded_schemas:
                with self.subTest(schema=rel_path, validator="jsonschema"):
                    validator_cls.check_schema(schema)
            return

        check_jsonschema = shutil.which("check-jsonschema")
        if check_jsonschema:
            proc = subprocess.run(
                [
                    check_jsonschema,
                    "--check-metaschema",
                    *[str(REPO_ROOT / rel) for rel in EXPECTED_SCHEMAS],
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"check-jsonschema --check-metaschema failed:\n{proc.stdout}\n{proc.stderr}",
            )

    def test_metaschema_validator_rejects_broken_schemas(self) -> None:
        with self.assertRaises(SchemaError):
            loads_json_strict('{"$schema": "a", "$schema": "b"}')

        bad_draft = {
            "$schema": "http://json-schema.org/draft-07/schema#",
            "$id": "https://ordinality.local/bad.json",
            "title": "Bad draft",
            "type": "object",
        }
        self.assertTrue(validate_metaschema(bad_draft))

        bad_ref = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/bad-ref.json",
            "title": "Bad ref",
            "type": "object",
            "properties": {"a": {"$ref": "#/$defs/missing"}},
        }
        self.assertTrue(validate_metaschema(bad_ref))

        unknown_keyword = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://ordinality.local/bad-kw.json",
            "title": "Bad keyword",
            "type": "object",
            "notARealKeyword": True,
        }
        self.assertTrue(validate_metaschema(unknown_keyword))

    def test_all_seven_schemas_accept_positive_fixtures(self) -> None:
        validator_cls = _load_draft202012_validator()
        check_jsonschema = (
            None if validator_cls is not None else shutil.which("check-jsonschema")
        )
        prepared: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for rel_path, builder in SCHEMA_BUILDERS.items():
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                fixture = builder()
                errors = validate_instance(fixture, schema)
                self.assertEqual(
                    errors, [], f"{rel_path} rejected positive fixture: {errors}"
                )
                prepared.append((rel_path, schema, fixture))

        if validator_cls is not None:
            for rel_path, schema, fixture in prepared:
                with self.subTest(schema=rel_path, validator="jsonschema"):
                    validator = validator_cls(
                        schema, format_checker=validator_cls.FORMAT_CHECKER
                    )
                    js_errors = sorted(
                        validator.iter_errors(fixture), key=lambda err: list(err.path)
                    )
                    self.assertEqual(
                        js_errors,
                        [],
                        f"jsonschema Draft202012Validator rejected {rel_path}: {js_errors}",
                    )
            return

        if check_jsonschema:
            with tempfile.TemporaryDirectory(prefix="ord-schema-test-") as tmpdir:
                jobs: list[tuple[str, Path, Path]] = []
                for rel_path, _schema, fixture in prepared:
                    fixture_path = Path(tmpdir) / f"{Path(rel_path).stem}.json"
                    fixture_path.write_text(
                        json.dumps(fixture, indent=2), encoding="utf-8"
                    )
                    jobs.append((rel_path, REPO_ROOT / rel_path, fixture_path))

                max_workers = max(1, min(len(jobs), os.cpu_count() or 1))
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=max_workers
                ) as executor:
                    futures = [
                        (
                            rel_path,
                            executor.submit(
                                _run_check_jsonschema,
                                check_jsonschema,
                                schema_path,
                                fixture_path,
                            ),
                        )
                        for rel_path, schema_path, fixture_path in jobs
                    ]
                    for rel_path, future in futures:
                        with self.subTest(schema=rel_path, validator="check-jsonschema"):
                            proc = future.result()
                            self.assertEqual(
                                proc.returncode,
                                0,
                                f"check-jsonschema rejected {rel_path}:\n{proc.stdout}\n{proc.stderr}",
                            )

    def test_oneof_and_variant_positive_fixtures(self) -> None:
        # Public release gate: pending + refused signoffs, active naming hold.
        pr_schema = load_json_strict(
            REPO_ROOT / "artifacts/public-release-gate/public-release-packet.schema.json"
        )
        pr_variant = build_public_release_packet()
        pr_variant["signoffs"][0]["decision"] = {"status": "pending"}
        pr_variant["signoffs"][1]["decision"] = {
            "status": "refused",
            "signer_identity": "clearance-01",
            "decision_sha256": sha64("f"),
        }
        pr_variant["naming_hold"]["state"] = {"status": "active"}
        self.assertEqual(validate_instance(pr_variant, pr_schema), [])

        # Final unresolved-items register: all 6 NH-11 coordinate variants.
        reg_schema = load_json_strict(
            REPO_ROOT
            / "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json"
        )
        coordinate_variants = [
            {"kind": "immutable-object", "object_sha256": sha64("a")},
            {
                "kind": "repository-commit-path",
                "commit": COMMIT,
                "path": "crates/pqvcs-kernel/src/lib.rs",
                "object_sha256": sha64("b"),
            },
            {
                "kind": "generated-replacement",
                "replacement_text_sha256": sha64("1"),
                "generator_sha256": sha64("2"),
                "input_manifest_sha256": sha64("3"),
                "reproduction_evidence_sha256": sha64("4"),
            },
            {
                "kind": "extracted-line-range",
                "source_object_sha256": sha64("5"),
                "start_line": 1,
                "end_line": 10,
                "extracted_text_sha256": sha64("6"),
            },
            {
                "kind": "unavailable-original",
                "unavailability_declaration_sha256": sha64("7"),
                "replacement": {"kind": "immutable-object", "object_sha256": sha64("8")},
            },
            {"kind": "live-mutable-reference", "reference": "branch:main"},
        ]
        for coord in coordinate_variants:
            with self.subTest(coordinate_kind=coord["kind"]):
                pkt = build_final_unresolved_items_packet()
                pkt["register"]["items"][0]["coordinate"] = coord
                self.assertEqual(validate_instance(pkt, reg_schema), [])

    def test_all_seven_schemas_reject_missing_required_keys(self) -> None:
        for rel_path, builder in SCHEMA_BUILDERS.items():
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                fixture = builder()
                del fixture["freeze"]
                errors = validate_instance(fixture, schema)
                self.assertTrue(
                    any("missing required property 'freeze'" in e for e in errors),
                    f"{rel_path} should reject missing freeze, got: {errors}",
                )

    def test_all_seven_schemas_reject_unknown_keys_at_root_and_nested(self) -> None:
        for rel_path, builder in SCHEMA_BUILDERS.items():
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)

                root_extra = builder()
                root_extra["unexpected_root_field"] = True
                root_errors = validate_instance(root_extra, schema)
                self.assertTrue(
                    any("unexpected additional property" in e for e in root_errors),
                    f"{rel_path} should reject unknown root field, got: {root_errors}",
                )

                nested_extra = builder()
                nested_extra["freeze"]["unexpected_nested_field"] = "drift"
                nested_errors = validate_instance(nested_extra, schema)
                self.assertTrue(
                    any("unexpected additional property" in e for e in nested_errors),
                    f"{rel_path} should reject unknown nested field, got: {nested_errors}",
                )

    def test_platform_artifact_schema_rejects_unknown_keys_at_all_eight_levels(
        self,
    ) -> None:
        schema = load_json_strict(
            REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        )
        mutations = {
            "root": lambda p: p.__setitem__("unexpected", True),
            "freeze": lambda p: p["freeze"].__setitem__("unexpected", True),
            "lanes[]": lambda p: p["lanes"][0].__setitem__("unexpected", True),
            "fault_feature_lint": lambda p: p["fault_feature_lint"].__setitem__(
                "unexpected", True
            ),
            "production_negative_capability": lambda p: p[
                "production_negative_capability"
            ].__setitem__("unexpected", True),
            "fuzz_targets[]": lambda p: p["fuzz_targets"][0].__setitem__(
                "unexpected", True
            ),
            "mutation_archive": lambda p: p["mutation_archive"].__setitem__(
                "unexpected", True
            ),
            "mutation_archive.outcomes[]": lambda p: p["mutation_archive"]["outcomes"][
                0
            ].__setitem__("unexpected", True),
        }
        for level, mutate in mutations.items():
            with self.subTest(level=level):
                pkt = build_platform_artifact()
                mutate(pkt)
                errors = validate_instance(pkt, schema)
                self.assertTrue(
                    any("unexpected additional property 'unexpected'" in e for e in errors),
                    f"level {level} should reject unknown key, got: {errors}",
                )

    def test_all_seven_schemas_reject_enum_and_const_drift(self) -> None:
        drift_cases = [
            (
                "artifacts/evidence-gate/platform-artifact.schema.json",
                lambda p: p.__setitem__("platform", "macos"),
            ),
            (
                "artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json",
                lambda p: p["split_review"].__setitem__("decision", "rubber-stamped"),
            ),
            (
                "artifacts/final-unresolved-items-register/final-unresolved-items-packet.schema.json",
                lambda p: p["register"]["items"][0].__setitem__("status", "closed"),
            ),
            (
                "artifacts/independent-acceptance/independent-acceptance-packet.schema.json",
                lambda p: p["release_abstention"].__setitem__("distribution", "public"),
            ),
            (
                "artifacts/m5-handoff/m5-handoff-packet.schema.json",
                lambda p: p["experiment1_rows"][0].__setitem__("algorithm", "rsa-2048"),
            ),
            (
                "artifacts/public-release-gate/public-release-packet.schema.json",
                lambda p: p["signoffs"][0].__setitem__("kind", "self-approval"),
            ),
            (
                "artifacts/verifier-admission-checkpoint/verifier-admission-packet.schema.json",
                lambda p: p["cases"][0]["positive"].__setitem__("platform", "solaris"),
            ),
        ]
        for rel_path, mutate in drift_cases:
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                pkt = copy.deepcopy(SCHEMA_BUILDERS[rel_path]())
                mutate(pkt)
                errors = validate_instance(pkt, schema)
                self.assertTrue(
                    errors, f"{rel_path} should reject enum/const drift"
                )

    def test_validator_distinguishes_boolean_from_integer(self) -> None:
        schema = load_json_strict(
            REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        )
        pkt = build_platform_artifact()
        pkt["lanes"][0]["listed"] = True
        errors = validate_instance(pkt, schema)
        self.assertTrue(
            any("expected type 'integer'" in e for e in errors),
            f"boolean must not satisfy integer type, got: {errors}",
        )

    def test_all_seven_schemas_use_ordinality_local_id_and_have_no_unused_defs(
        self,
    ) -> None:
        def collect_refs(node: Any, refs: set[str]) -> None:
            if isinstance(node, dict):
                ref = node.get("$ref")
                if isinstance(ref, str):
                    refs.add(ref)
                for value in node.values():
                    collect_refs(value, refs)
            elif isinstance(node, list):
                for item in node:
                    collect_refs(item, refs)

        for rel_path in EXPECTED_SCHEMAS:
            with self.subTest(schema=rel_path):
                schema = load_json_strict(REPO_ROOT / rel_path)
                expected_id = f"https://ordinality.local/{rel_path}"
                self.assertEqual(
                    schema.get("$id"),
                    expected_id,
                    f"{rel_path} $id must be {expected_id!r}",
                )
                defs = schema.get("$defs")
                if isinstance(defs, dict):
                    refs: set[str] = set()
                    collect_refs(schema, refs)
                    unused = sorted(
                        name for name in defs if f"#/$defs/{name}" not in refs
                    )
                    self.assertEqual(
                        unused,
                        [],
                        f"{rel_path} contains unused $defs entries: {unused}",
                    )

    def test_validate_artifact_schemas_cli_accepts_valid_and_rejects_drift(
        self,
    ) -> None:
        validator_script = SCRIPTS_DIR / "validate_artifact_schemas.py"
        schema_rel = "artifacts/evidence-gate/platform-artifact.schema.json"
        schema_path = REPO_ROOT / schema_rel
        with tempfile.TemporaryDirectory(prefix="ord-schema-cli-") as tmpdir:
            valid_path = Path(tmpdir) / "valid.json"
            valid_path.write_text(
                json.dumps(build_platform_artifact(), indent=2), encoding="utf-8"
            )
            ok = subprocess.run(
                [
                    sys.executable,
                    str(validator_script),
                    "--schema",
                    str(schema_path),
                    str(valid_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

            bad_pkt = build_platform_artifact()
            del bad_pkt["freeze"]
            bad_path = Path(tmpdir) / "missing_freeze.json"
            bad_path.write_text(json.dumps(bad_pkt, indent=2), encoding="utf-8")
            bad = subprocess.run(
                [
                    sys.executable,
                    str(validator_script),
                    "--schema",
                    str(schema_path),
                    str(bad_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("missing required property 'freeze'", bad.stderr)

    def test_validate_artifact_schemas_batch_cli_handles_valid_invalid_and_malformed(
        self,
    ) -> None:
        validator_script = SCRIPTS_DIR / "validate_artifact_schemas.py"
        schema_path = REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        with tempfile.TemporaryDirectory(prefix="ord-schema-batch-") as tmpdir:
            tmp = Path(tmpdir)
            valid_pkt = build_platform_artifact()
            valid_path = tmp / "valid.json"
            valid_path.write_text(json.dumps(valid_pkt), encoding="utf-8")

            drift_pkt = build_platform_artifact()
            drift_pkt["platform"] = "macos"
            drift_path = tmp / "drift.json"
            drift_path.write_text(json.dumps(drift_pkt), encoding="utf-8")

            missing_freeze_pkt = build_platform_artifact()
            del missing_freeze_pkt["freeze"]

            dup_instance_path = tmp / "dup.json"
            dup_instance_path.write_text('{"a": 1, "a": 2}', encoding="utf-8")

            missing_schema = tmp / "does-not-exist.schema.json"
            missing_instance = tmp / "does-not-exist.json"

            lines = [
                json.dumps({"schema": str(schema_path), "instance_path": str(valid_path)}),
                json.dumps({"schema": str(schema_path), "instance": valid_pkt}),
                json.dumps({"schema": str(schema_path), "instance": missing_freeze_pkt}),
                json.dumps({"schema": str(schema_path), "instance_path": str(drift_path)}),
                json.dumps({"schema": str(missing_schema), "instance": valid_pkt}),
                json.dumps({"schema": str(schema_path), "instance_path": str(missing_instance)}),
                '{"schema": "' + str(schema_path).replace("\\", "\\\\") + '", "instance": {"k": 1, "k": 2}}',
                json.dumps({"schema": str(schema_path), "instance_path": str(dup_instance_path)}),
                "{not valid json",
                "[1, 2, 3]",
                json.dumps({"schema": str(schema_path)}),
                json.dumps(
                    {
                        "schema": str(schema_path),
                        "instance": valid_pkt,
                        "instance_path": str(valid_path),
                    }
                ),
                "",
                json.dumps({"schema": str(schema_path), "instance": valid_pkt}),
            ]

            proc = subprocess.run(
                [sys.executable, "-S", str(validator_script), "--batch"],
                input="\n".join(lines) + "\n",
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            responses = [json.loads(line) for line in proc.stdout.splitlines()]
            self.assertEqual(len(responses), 13)

            # 0: valid instance_path
            self.assertEqual(responses[0], {"ok": True, "errors": []})
            # 1: valid inline instance
            self.assertEqual(responses[1], {"ok": True, "errors": []})
            # 2: missing required property 'freeze'
            self.assertFalse(responses[2]["ok"])
            self.assertTrue(
                any("missing required property 'freeze'" in e for e in responses[2]["errors"]),
                responses[2],
            )
            self.assertTrue(
                any("validation error:" in e for e in responses[2]["errors"]),
                responses[2],
            )
            # 3: enum drift via instance_path
            self.assertFalse(responses[3]["ok"])
            self.assertTrue(
                any("validation error:" in e for e in responses[3]["errors"]),
                responses[3],
            )
            # 4: missing schema file
            self.assertFalse(responses[4]["ok"])
            self.assertTrue(
                any("schema load error" in e for e in responses[4]["errors"]),
                responses[4],
            )
            # 5: missing instance_path file
            self.assertFalse(responses[5]["ok"])
            self.assertTrue(
                any("instance load error" in e for e in responses[5]["errors"]),
                responses[5],
            )
            # 6: duplicate JSON keys in inline request
            self.assertFalse(responses[6]["ok"])
            self.assertTrue(
                any("duplicate JSON object key" in e for e in responses[6]["errors"]),
                responses[6],
            )
            # 7: duplicate JSON keys in instance_path file
            self.assertFalse(responses[7]["ok"])
            self.assertTrue(
                any("duplicate JSON object key" in e for e in responses[7]["errors"]),
                responses[7],
            )
            # 8: malformed JSON line
            self.assertFalse(responses[8]["ok"])
            self.assertTrue(
                any("request parse error" in e for e in responses[8]["errors"]),
                responses[8],
            )
            # 9: non-object JSON line
            self.assertFalse(responses[9]["ok"])
            self.assertTrue(
                any("request error" in e for e in responses[9]["errors"]),
                responses[9],
            )
            # 10: missing both instance and instance_path
            self.assertFalse(responses[10]["ok"])
            self.assertTrue(
                any("request error" in e for e in responses[10]["errors"]),
                responses[10],
            )
            # 11: both instance and instance_path provided
            self.assertFalse(responses[11]["ok"])
            self.assertTrue(
                any("request error" in e for e in responses[11]["errors"]),
                responses[11],
            )
            # 12: trailing valid request proves batch did not crash mid-stream
            self.assertEqual(responses[12], {"ok": True, "errors": []})

    def test_validate_artifact_schemas_batch_caches_metaschema_by_resolved_path(
        self,
    ) -> None:
        schema_path = REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        non_normalized = schema_path.parent / "." / schema_path.name
        valid_pkt = build_platform_artifact()
        requests = [
            json.dumps({"schema": str(schema_path), "instance": valid_pkt}),
            json.dumps({"schema": str(non_normalized), "instance": valid_pkt}),
            json.dumps({"schema": str(schema_path), "instance": build_platform_artifact("windows")}),
        ]
        stream_out = io.StringIO()
        with mock.patch(
            "scripts.validate_artifact_schemas.validate_metaschema",
            wraps=validate_metaschema,
        ) as mock_meta:
            exit_code = run_batch(requests, stream_out)

        self.assertEqual(exit_code, 0)
        self.assertEqual(mock_meta.call_count, 1)
        responses = [json.loads(line) for line in stream_out.getvalue().splitlines()]
        self.assertEqual(responses, [{"ok": True, "errors": []}] * 3)

    def test_validate_artifact_schemas_cli_rejects_conflicting_batch_flags(self) -> None:
        schema_path = REPO_ROOT / "artifacts/evidence-gate/platform-artifact.schema.json"
        with mock.patch("sys.stderr", new_callable=io.StringIO):
            with self.assertRaises(SystemExit) as ctx:
                validator_main(["--batch", "--schema", str(schema_path)])
            self.assertNotEqual(ctx.exception.code, 0)

            with self.assertRaises(SystemExit) as ctx2:
                validator_main([])
            self.assertNotEqual(ctx2.exception.code, 0)

    def test_m9_rehearsal_and_repair_package_schemas(self) -> None:
        from docs.m9 import test_m9_schemas  # noqa: PLC0415

        for rel_path in (
            "docs/m9/schemas/rehearsal-v1.schema.json",
            "docs/m9/schemas/repair-package-v1.schema.json",
        ):
            schema = load_json_strict(REPO_ROOT / rel_path)
            self.assertEqual(validate_metaschema(schema, source=rel_path), [])
            self.assertEqual(schema.get("$id"), f"https://ordinality.local/{rel_path}")
        pkg_schema = load_json_strict(REPO_ROOT / "docs/m9/schemas/repair-package-v1.schema.json")
        self.assertEqual(validate_instance(test_m9_schemas.repair_package(), pkg_schema), [])
        bad = copy.deepcopy(test_m9_schemas.repair_package())
        bad["data"]["advisory"] = False
        self.assertTrue(validate_instance(bad, pkg_schema))


if __name__ == "__main__":
    unittest.main()
