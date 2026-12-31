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


def build_dsse_envelope() -> dict[str, Any]:
    return {
        "payloadType": "application/vnd.in-toto+json",
        "payload": "e30=",
        "signatures": [
            {
                "keyid": "a" * 96,
                "algorithm": "id-MLDSA87-ECDSA-P384-SHA512",
                "publicKey": "0123456789abcdef" * 8,
                "sig": "AAAAAAAAAAAAAAAA",
            }
        ],
    }


def build_bundle_signature() -> dict[str, Any]:
    return {
        "schema": "ordinality.bundle.v1",
        "media_type": "application/vnd.ordinality.bundle.v1+json",
        "kind": "signature",
        "signature_b64": "AAAAAAAAAAAAAAAA",
        "verification_material": {},
    }


def build_bundle_dsse() -> dict[str, Any]:
    return {
        "schema": "ordinality.bundle.v1",
        "media_type": "application/vnd.ordinality.bundle.v1+json",
        "kind": "dsse_attestation",
        "dsse_envelope": build_dsse_envelope(),
        "verification_material": {},
    }


ONRAMP_SCHEMA_BUILDERS = {
    "docs/onramp/schemas/bundle-v1.schema.json": build_bundle_signature,
    "docs/onramp/schemas/dsse-envelope-v1.schema.json": build_dsse_envelope,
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
    bundle_dsse = build_bundle_dsse()
    cases.append(
        ("docs/onramp/schemas/bundle-v1.schema.json", "dsse-attestation", bundle_dsse)
    )
    bundle_full_vm = build_bundle_signature()
    bundle_full_vm["verification_material"] = {
        "oidc_attestation": build_oidc_attestation(),
        "tlog_proof": build_tlog_proof(),
        "rfc3161_timestamp_b64": "AAAAAAAAAAAAAAAA",
        "revocation_manifest": build_revocation_manifest(),
    }
    cases.append(
        ("docs/onramp/schemas/bundle-v1.schema.json", "full-verification-material", bundle_full_vm)
    )
    bundle_null_vm = build_bundle_dsse()
    bundle_null_vm["verification_material"] = {
        "oidc_attestation": None,
        "tlog_proof": build_rekor_proof(),
        "rfc3161_timestamp_b64": None,
        "revocation_manifest": None,
    }
    cases.append(
        ("docs/onramp/schemas/bundle-v1.schema.json", "rekor-and-null-vm", bundle_null_vm)
    )
    dsse_multi = build_dsse_envelope()
    dsse_multi["signatures"].append(
        {
            "keyid": "b" * 96,
            "algorithm": "ML-DSA-87",
            "publicKey": "fedcba9876543210" * 8,
            "sig": "BBBBBBBBBBBBBBBB",
        }
    )
    cases.append(
        ("docs/onramp/schemas/dsse-envelope-v1.schema.json", "multi-signature", dsse_multi)
    )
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
    bundle_bad_schema = build_bundle_signature()
    bundle_bad_schema["schema"] = "ordinality.bundle.v2"
    bundle_bad_media_type = build_bundle_signature()
    bundle_bad_media_type["media_type"] = "application/json"
    bundle_both_payloads = build_bundle_signature()
    bundle_both_payloads["dsse_envelope"] = build_dsse_envelope()
    bundle_neither_payload = build_bundle_signature()
    del bundle_neither_payload["signature_b64"]
    bundle_kind_mismatch_sig = build_bundle_signature()
    bundle_kind_mismatch_sig["kind"] = "dsse_attestation"
    bundle_kind_mismatch_dsse = build_bundle_dsse()
    bundle_kind_mismatch_dsse["kind"] = "signature"
    bundle_extra_vm = build_bundle_signature()
    bundle_extra_vm["verification_material"]["unexpected"] = True
    bundle_bad_vm_tlog = build_bundle_signature()
    bundle_bad_vm_tlog["verification_material"]["tlog_proof"] = {
        "schema": "ordinality.unknown.v1"
    }
    dsse_bad_payload_type = build_dsse_envelope()
    dsse_bad_payload_type["payloadType"] = "application/json"
    dsse_empty_sigs = build_dsse_envelope()
    dsse_empty_sigs["signatures"] = []
    dsse_bad_keyid = build_dsse_envelope()
    dsse_bad_keyid["signatures"][0]["keyid"] = "short"
    dsse_bad_alg = build_dsse_envelope()
    dsse_bad_alg["signatures"][0]["algorithm"] = "ed25519"
    dsse_extra_sig_key = build_dsse_envelope()
    dsse_extra_sig_key["signatures"][0]["extra"] = "nope"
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
        ("docs/onramp/schemas/bundle-v1.schema.json", "bad-schema-const", bundle_bad_schema),
        ("docs/onramp/schemas/bundle-v1.schema.json", "bad-media-type", bundle_bad_media_type),
        ("docs/onramp/schemas/bundle-v1.schema.json", "both-sig-and-dsse", bundle_both_payloads),
        ("docs/onramp/schemas/bundle-v1.schema.json", "missing-payload", bundle_neither_payload),
        ("docs/onramp/schemas/bundle-v1.schema.json", "kind-mismatch-sig", bundle_kind_mismatch_sig),
        ("docs/onramp/schemas/bundle-v1.schema.json", "kind-mismatch-dsse", bundle_kind_mismatch_dsse),
        ("docs/onramp/schemas/bundle-v1.schema.json", "extra-vm-key", bundle_extra_vm),
        ("docs/onramp/schemas/bundle-v1.schema.json", "bad-vm-tlog-schema", bundle_bad_vm_tlog),
        ("docs/onramp/schemas/dsse-envelope-v1.schema.json", "bad-payload-type", dsse_bad_payload_type),
        ("docs/onramp/schemas/dsse-envelope-v1.schema.json", "empty-signatures", dsse_empty_sigs),
        ("docs/onramp/schemas/dsse-envelope-v1.schema.json", "bad-keyid", dsse_bad_keyid),
        ("docs/onramp/schemas/dsse-envelope-v1.schema.json", "bad-algorithm", dsse_bad_alg),
        ("docs/onramp/schemas/dsse-envelope-v1.schema.json", "extra-sig-key", dsse_extra_sig_key),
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
