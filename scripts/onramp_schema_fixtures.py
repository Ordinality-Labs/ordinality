#!/usr/bin/env python3
"""Canonical Draft 2020-12 JSON Schema fixture builders for on-ramp sidecar schema tests."""

from __future__ import annotations

from typing import Any


def build_oidc_attestation() -> dict[str, Any]:
    return {
        "schema": "ordinality.oidc-attestation.v1",
        "ephemeral_key_id": "a" * 96,
        "ephemeral_algorithm": "id-MLDSA87-ECDSA-P384-SHA512",
        "ephemeral_public_key": "0123456789abcdef" * 8,
        "oidc_token": "header.payload.signature",
        "claims": {
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": "repo:Ordinality-Labs/ordinality:ref:refs/heads/main",
            "email": "release@ordinality.example",
            "audience": [f"pqvcs-sign:{'a' * 96}"],
            "repository": "Ordinality-Labs/ordinality",
            "workflow": "Ordinality-Labs/ordinality/.github/workflows/release.yml@refs/heads/main",
            "sha": "0123456789abcdef0123456789abcdef01234567",
            "ref": "refs/heads/main",
            "iat": 1735689600,
            "exp": 1735689900,
        },
        "rfc3161_timestamp_token": "AAAAAAAAAAAAAAAA",
        "created_at_ms": 1735689600000,
        "binding_signature": "deadbeef" * 16,
    }


def build_revocation_manifest() -> dict[str, Any]:
    return {
        "schema": "ordinality.revocation.v1",
        "entries": [
            {
                "kind": "revoke",
                "revoked_key_id": "1" * 96,
                "replacement_key_id": None,
                "reason": "key_compromise",
                "effective_at_ms": 1735689600000,
                "signer_key_id": "1" * 96,
                "signer_algorithm": "ML-DSA-87",
                "signer_public_key": "ab" * 32,
                "signature": "cd" * 32,
            },
            {
                "kind": "rotate",
                "revoked_key_id": "2" * 96,
                "replacement_key_id": "3" * 96,
                "reason": "superseded",
                "effective_at_ms": 1735689601000,
                "signer_key_id": "2" * 96,
                "signer_algorithm": "id-MLDSA87-ECDSA-P384-SHA512",
                "signer_public_key": "ef" * 32,
                "signature": "01" * 32,
            },
        ],
    }


def build_tlog_proof() -> dict[str, Any]:
    return {
        "schema": "ordinality.tlog-proof.v1",
        "statement_id": f"sha384:{'a' * 96}",
        "log_index": 0,
        "integrated_time_ms": 1735689600000,
        "inclusion_proof": ["b" * 96],
        "checkpoint": {
            "origin": "ordinality.example/tlog/v1",
            "tree_size": 2,
            "hash_algorithm": "sha384",
            "root_hash": "c" * 96,
            "checkpoint_time_ms": 1735689601000,
            "log_key_id": "d" * 96,
            "log_algorithm": "ML-DSA-87",
            "log_public_key": "12" * 32,
            "checkpoint_signature": "34" * 32,
        },
    }


def build_rekor_proof() -> dict[str, Any]:
    return {
        "schema": "ordinality.rekor-proof.v1",
        "statement_id": f"sha384:{'a' * 96}",
        "uuid": "rekor-entry-0001",
        "log_id": "b" * 64,
        "log_index": 0,
        "integrated_time": 1735689600,
        "body": "e30=",
        "signed_entry_timestamp": "AAAAAAAAAAAAAAAA",
        "checkpoint_key_algorithm": "ed25519",
        "checkpoint_public_key": "c" * 64,
        "inclusion_proof": {
            "log_index": 0,
            "tree_size": 2,
            "root_hash": "d" * 64,
            "hashes": ["e" * 64],
            "checkpoint": "rekor.example.test - 1\n2\nAAAAAAAAAAAAAAAA\n",
        },
    }


ONRAMP_SCHEMA_BUILDERS = {
    "docs/onramp/schemas/oidc-attestation-v1.schema.json": build_oidc_attestation,
    "docs/onramp/schemas/rekor-proof-v1.schema.json": build_rekor_proof,
    "docs/onramp/schemas/revocation-v1.schema.json": build_revocation_manifest,
    "docs/onramp/schemas/tlog-proof-v1.schema.json": build_tlog_proof,
}


def build_onramp_positive_cases() -> list[tuple[str, str, dict[str, Any]]]:
    cases = [
        (rel_path, "default", builder())
        for rel_path, builder in ONRAMP_SCHEMA_BUILDERS.items()
    ]
    oidc_nullable = build_oidc_attestation()
    oidc_nullable["claims"]["email"] = None
    oidc_nullable["rfc3161_timestamp_token"] = None
    cases.append(
        (
            "docs/onramp/schemas/oidc-attestation-v1.schema.json",
            "nullable-email-and-tsa",
            oidc_nullable,
        )
    )
    rekor_p256 = build_rekor_proof()
    rekor_p256["checkpoint_key_algorithm"] = "ecdsa-p256"
    rekor_p256["checkpoint_public_key"] = "04" + ("f" * 128)
    cases.append(
        ("docs/onramp/schemas/rekor-proof-v1.schema.json", "ecdsa-p256-key", rekor_p256)
    )
    return cases


def build_onramp_negative_cases() -> list[tuple[str, str, dict[str, Any]]]:
    oidc_bad_schema = build_oidc_attestation()
    oidc_bad_schema["schema"] = "ordinality.oidc-attestation.v2"
    oidc_bad_email = build_oidc_attestation()
    oidc_bad_email["claims"]["email"] = 123
    oidc_extra = build_oidc_attestation()
    oidc_extra["claims"]["unexpected"] = True
    rekor_bad_alg = build_rekor_proof()
    rekor_bad_alg["checkpoint_key_algorithm"] = "rsa-2048"
    rekor_null_set = build_rekor_proof()
    rekor_null_set["signed_entry_timestamp"] = None
    rev_bad_kind = build_revocation_manifest()
    rev_bad_kind["entries"][0]["kind"] = "expire"
    rev_bad_replacement = build_revocation_manifest()
    rev_bad_replacement["entries"][1]["replacement_key_id"] = "not-96-hex"
    tlog_missing_cp = build_tlog_proof()
    del tlog_missing_cp["checkpoint"]
    tlog_bad_tree_size = build_tlog_proof()
    tlog_bad_tree_size["checkpoint"]["tree_size"] = 0
    return [
        ("docs/onramp/schemas/oidc-attestation-v1.schema.json", "bad-const", oidc_bad_schema),
        ("docs/onramp/schemas/oidc-attestation-v1.schema.json", "bad-email-type", oidc_bad_email),
        ("docs/onramp/schemas/oidc-attestation-v1.schema.json", "extra-claim-key", oidc_extra),
        ("docs/onramp/schemas/rekor-proof-v1.schema.json", "bad-key-alg", rekor_bad_alg),
        ("docs/onramp/schemas/rekor-proof-v1.schema.json", "null-set", rekor_null_set),
        ("docs/onramp/schemas/revocation-v1.schema.json", "bad-kind-enum", rev_bad_kind),
        ("docs/onramp/schemas/revocation-v1.schema.json", "bad-replacement-hex", rev_bad_replacement),
        ("docs/onramp/schemas/tlog-proof-v1.schema.json", "missing-checkpoint", tlog_missing_cp),
        ("docs/onramp/schemas/tlog-proof-v1.schema.json", "zero-tree-size", tlog_bad_tree_size),
    ]
