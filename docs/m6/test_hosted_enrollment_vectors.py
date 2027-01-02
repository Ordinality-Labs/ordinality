#!/usr/bin/env python3
"""Independent cross-language reader and golden-vector verification for all seven
hosted enrollment wire and local state schemas.

Covers:
  - pqvcs/hosted-enrollment-bundle/v1 (text layout + canonical_bytes SHA-384)
  - pqvcs/hosted-enrollment-preview/v1 and v2 (binary layout + SHA-384 digest)
  - pqvcs/hosted-enrollment-pin/v1 and v2 (binary layout + embedded digest)
  - pqvcs/hosted-transport-profile/v1 (text layout + strict unknown-key rejection)
  - pqvcs/hosted-client-credentials/v1 (text layout + strict unknown-key rejection)
"""

from __future__ import annotations

import hashlib
import json
import struct
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
VECTORS_DIR = (
    REPO_ROOT / "crates" / "pqvcs-kernel" / "vectors" / "hosted-enrollment"
)

MAX_RECORD_BYTES = 262_144
MAX_BUNDLE_TEXT_BYTES = 262_144
MAX_BUNDLE_PUBKEY_BYTES = 16_384
MAX_BUNDLE_CERT_BYTES = 32_768
MAX_BUNDLE_SIGNATURE_BYTES = 32_768
MAX_HOSTED_NAME_BYTES = 128
MAX_HOSTED_CHOICES = 32
MAX_TARGET_BYTES = 4_096

BUNDLE_SCHEMA = "pqvcs/hosted-enrollment-bundle/v1"
BUNDLE_SIGNING_DOMAIN = b"pqvcs/hosted-enrollment-bundle/v1\x00"
PREVIEW_TAG_V2 = b"pqvcs/hosted-enrollment-preview/v2\x00"
PREVIEW_TAG_V1 = b"pqvcs/hosted-enrollment-preview/v1\x00"
PIN_TAG_V2 = b"pqvcs/hosted-enrollment-pin/v2\x00"
PIN_TAG_V1 = b"pqvcs/hosted-enrollment-pin/v1\x00"
TRANSPORT_SCHEMA = "pqvcs/hosted-transport-profile/v1"
CREDENTIALS_SCHEMA = "pqvcs/hosted-client-credentials/v1"

KNOWN_BUNDLE_KEYS = frozenset(
    {
        "schema",
        "team",
        "repository",
        "authority_journal",
        "target_log",
        "target",
        "trusted_policy_publisher",
        "publisher_public_key_hex",
        "witness_roster_digest",
        "grants",
        "transfers",
        "evidence",
        "retention_ms",
        "cancellation_export_ms",
        "endpoint",
        "service_identity",
        "ca_cert_der_hex",
        "service_leaf_digest",
        "signature_algorithm",
        "signature_hex",
    }
)
KNOWN_TRANSPORT_KEYS = frozenset(
    {
        "schema",
        "endpoint",
        "service_identity",
        "ca_cert_der_hex",
        "service_leaf_digest",
        "credentials_path",
    }
)
KNOWN_CREDENTIALS_KEYS = frozenset(
    {
        "schema",
        "identity",
        "peer_secret_hex",
        "cert_chain_der_hex",
        "private_key_pkcs8_der_hex",
        "expires_at_ms",
    }
)

GRANT_ORDER = (
    "enrolled-reader",
    "policy-publisher",
    "witness-submitter",
    "evidence-writer",
    "evidence-reader",
    "exporter",
    "reviewer",
    "retention-administrator",
    "audit-reader",
)
GRANT_CODE_TO_NAME = {idx + 1: name for idx, name in enumerate(GRANT_ORDER)}
GRANT_NAME_TO_CODE = {name: idx + 1 for idx, name in enumerate(GRANT_ORDER)}

TRANSFER_ORDER = (
    "policy-distribution",
    "witness-operations",
    "evidence-retention",
    "review-sharing",
)

EVIDENCE_ORDER = (
    "enrollment-metadata",
    "policy-releases",
    "accepted-proof-bytes",
    "acw-evidence",
    "witness-evidence",
    "dependency-objects",
    "refusal-reports",
    "git-mapping-observations",
    "review-events",
    "service-audit-metadata",
)
EVIDENCE_CODE_TO_NAME = {idx + 1: name for idx, name in enumerate(EVIDENCE_ORDER)}
EVIDENCE_NAME_TO_CODE = {name: idx + 1 for idx, name in enumerate(EVIDENCE_ORDER)}

SYNC_HEALTH_CODES = {1: "never-synced", 2: "synced", 3: "unavailable"}


class WireDecodeError(ValueError):
    """Deterministic refusal with a stable error category (never embeds secrets)."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


def sha384_tagged(data: bytes) -> str:
    return f"sha384:{hashlib.sha384(data).hexdigest()}"


def put_u64(v: int) -> bytes:
    return struct.pack(">Q", v)


def put_n(v: int) -> bytes:
    return struct.pack(">I", v)


def put_b(data: bytes) -> bytes:
    return put_n(len(data)) + data


def decode_hex(text: str, exact_len: int | None = None) -> bytes:
    if not text or len(text) % 2 != 0:
        raise WireDecodeError("malformed_hex")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise WireDecodeError("malformed_hex") from exc
    if exact_len is not None and len(raw) != exact_len:
        raise WireDecodeError("wrong_length")
    return raw


def parse_kv_strict(text: str, allowed_keys: frozenset[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise WireDecodeError("missing_equals")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key not in allowed_keys:
            raise WireDecodeError("unknown_key")
        if key in result:
            raise WireDecodeError("duplicate_key")
        result[key] = value
    return result


def parse_u64(text: str) -> int:
    if not text or not text.isascii() or not text.isdigit():
        raise WireDecodeError("invalid_u64")
    val = int(text, 10)
    if val < 0 or val > (1 << 64) - 1:
        raise WireDecodeError("invalid_u64")
    return val


def decode_bundle_and_canonical_bytes(raw: bytes) -> tuple[dict, bytes]:
    if len(raw) > MAX_BUNDLE_TEXT_BYTES:
        raise WireDecodeError("oversize_field")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise WireDecodeError("invalid_utf8") from exc

    kv = parse_kv_strict(text, KNOWN_BUNDLE_KEYS)
    if kv.get("schema") != BUNDLE_SCHEMA:
        raise WireDecodeError("wrong_schema")

    def req(key: str) -> str:
        if key not in kv:
            raise WireDecodeError("missing_field")
        return kv[key]

    team_id = decode_hex(req("team"), 16)
    repo_val = kv.get("repository", "")
    repo_id = decode_hex(repo_val, 16) if repo_val else None
    authority_journal_id = decode_hex(req("authority_journal"), 16)
    target_log_id = decode_hex(req("target_log"), 16)
    target_bytes = req("target").encode("utf-8")
    if not target_bytes or len(target_bytes) > MAX_TARGET_BYTES:
        raise WireDecodeError("oversize_field")
    trusted_policy_publisher = decode_hex(req("trusted_policy_publisher"), 48)
    publisher_public_key = decode_hex(req("publisher_public_key_hex"))
    if not publisher_public_key or len(publisher_public_key) > MAX_BUNDLE_PUBKEY_BYTES:
        raise WireDecodeError("oversize_field")
    witness_roster_digest = decode_hex(req("witness_roster_digest"), 48)

    grant_codes: set[int] = set()
    for part in req("grants").split(","):
        item = part.strip()
        if not item:
            continue
        if item not in GRANT_NAME_TO_CODE:
            raise WireDecodeError("unknown_grant")
        grant_codes.add(GRANT_NAME_TO_CODE[item])
    if not grant_codes:
        raise WireDecodeError("empty_grants")
    ordered_grants = [GRANT_CODE_TO_NAME[c] for c in sorted(grant_codes)]

    transfer_flags = {name: 0 for name in TRANSFER_ORDER}
    for part in req("transfers").split(","):
        item = part.strip()
        if not item:
            continue
        if item not in transfer_flags:
            raise WireDecodeError("unknown_transfer")
        transfer_flags[item] = 1
    if not any(transfer_flags.values()):
        raise WireDecodeError("empty_transfers")

    evidence_codes: set[int] = set()
    for part in req("evidence").split(","):
        item = part.strip()
        if not item:
            continue
        if item not in EVIDENCE_NAME_TO_CODE:
            raise WireDecodeError("unknown_evidence")
        evidence_codes.add(EVIDENCE_NAME_TO_CODE[item])
    if not evidence_codes:
        raise WireDecodeError("empty_evidence")
    ordered_evidence = [EVIDENCE_CODE_TO_NAME[c] for c in sorted(evidence_codes)]

    retention_ms = parse_u64(req("retention_ms"))
    cancellation_export_ms = parse_u64(req("cancellation_export_ms"))
    endpoint = req("endpoint")
    if not endpoint or len(endpoint.encode("utf-8")) > 256 or any(ch.isspace() for ch in endpoint):
        raise WireDecodeError("oversize_field")
    service_identity = req("service_identity")
    if (
        not service_identity
        or len(service_identity.encode("utf-8")) > 253
        or any(ch.isspace() for ch in service_identity)
    ):
        raise WireDecodeError("oversize_field")
    ca_cert_der = decode_hex(req("ca_cert_der_hex"))
    if not ca_cert_der or len(ca_cert_der) > MAX_BUNDLE_CERT_BYTES:
        raise WireDecodeError("oversize_field")
    service_leaf_digest = decode_hex(req("service_leaf_digest"), 48)
    signature_algorithm = req("signature_algorithm").encode("utf-8")
    signature = decode_hex(req("signature_hex"))
    if not signature_algorithm or not signature or len(signature) > MAX_BUNDLE_SIGNATURE_BYTES:
        raise WireDecodeError("oversize_field")

    parts = [
        BUNDLE_SIGNING_DOMAIN,
        put_b(team_id),
        (put_u64(1) + put_b(repo_id)) if repo_id is not None else put_u64(0),
        put_b(authority_journal_id),
        put_b(target_log_id),
        put_b(target_bytes),
        put_b(trusted_policy_publisher),
        put_b(publisher_public_key),
        put_b(witness_roster_digest),
        put_n(len(ordered_grants)),
        *[put_b(name.encode("utf-8")) for name in ordered_grants],
        *[put_u64(transfer_flags[name]) for name in TRANSFER_ORDER],
        put_n(len(ordered_evidence)),
        *[put_b(name.encode("utf-8")) for name in ordered_evidence],
        put_u64(retention_ms),
        put_u64(cancellation_export_ms),
        put_b(endpoint.encode("utf-8")),
        put_b(service_identity.encode("utf-8")),
        put_b(ca_cert_der),
        put_b(service_leaf_digest),
    ]
    canonical = b"".join(parts)
    parsed = {
        "has_repository": repo_id is not None,
        "grants": ordered_grants,
        "evidence": ordered_evidence,
    }
    return parsed, canonical


class BinaryReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise WireDecodeError("truncated")
        chunk = self.data[self.pos : self.pos + n]
        self.pos += n
        return chunk

    def tag(self, expected: bytes) -> None:
        if len(self.data) < len(expected):
            raise WireDecodeError("truncated")
        if self.data[: len(expected)] != expected:
            raise WireDecodeError("wrong_tag")
        self.pos = len(expected)

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def n(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def b(self, max_len: int | None = None, exact_len: int | None = None) -> bytes:
        length = self.n()
        if length > len(self.data) - self.pos:
            raise WireDecodeError("malformed")
        if max_len is not None and length > max_len:
            raise WireDecodeError("oversize_field")
        if exact_len is not None and length != exact_len:
            raise WireDecodeError("wrong_length")
        return self.take(length)

    def finish(self) -> None:
        if self.pos != len(self.data):
            raise WireDecodeError("trailing_bytes")


def decode_preview(raw: bytes, expected_tag: bytes | None = None) -> tuple[dict, str]:
    if len(raw) > MAX_RECORD_BYTES:
        raise WireDecodeError("oversize_field")
    if expected_tag is not None:
        tag = expected_tag
        legacy_v1 = tag == PREVIEW_TAG_V1
    elif raw.startswith(PREVIEW_TAG_V2):
        tag = PREVIEW_TAG_V2
        legacy_v1 = False
    elif raw.startswith(PREVIEW_TAG_V1):
        tag = PREVIEW_TAG_V1
        legacy_v1 = True
    else:
        raise WireDecodeError("wrong_tag")

    reader = BinaryReader(raw)
    reader.tag(tag)
    _team_id = reader.b(exact_len=16)
    _repo_id = reader.b(exact_len=16)
    repo_format = reader.u64()
    if repo_format == 0:
        raise WireDecodeError("invalid_value")
    hash_alg = reader.b(max_len=MAX_HOSTED_NAME_BYTES)
    sig_profile = reader.b(max_len=MAX_HOSTED_NAME_BYTES)
    if not hash_alg or not sig_profile:
        raise WireDecodeError("invalid_value")
    _journal_id = reader.b(exact_len=16)
    _target_log_id = reader.b(exact_len=16)
    target = b""
    if not legacy_v1:
        target = reader.b(max_len=MAX_TARGET_BYTES)
        if not target:
            raise WireDecodeError("invalid_value")
    _publisher = reader.b(exact_len=48)

    grants_count = reader.n()
    if grants_count == 0 or grants_count > MAX_HOSTED_CHOICES:
        raise WireDecodeError("malformed")
    prev_code = 0
    for idx in range(grants_count):
        code = reader.u64()
        if idx > 0 and code <= prev_code:
            raise WireDecodeError("invalid_value")
        if code not in GRANT_CODE_TO_NAME:
            raise WireDecodeError("invalid_value")
        prev_code = code

    transfers = []
    for _ in range(4):
        flag = reader.u64()
        if flag not in (0, 1):
            raise WireDecodeError("invalid_value")
        transfers.append(flag)
    if not any(transfers):
        raise WireDecodeError("invalid_value")

    evidence_count = reader.n()
    if evidence_count == 0 or evidence_count > MAX_HOSTED_CHOICES:
        raise WireDecodeError("malformed")
    prev_code = 0
    for idx in range(evidence_count):
        code = reader.u64()
        if idx > 0 and code <= prev_code:
            raise WireDecodeError("invalid_value")
        if code not in EVIDENCE_CODE_TO_NAME:
            raise WireDecodeError("invalid_value")
        prev_code = code

    _retention_ms = reader.u64()
    _cancel_ms = reader.u64()
    _witness_roster_digest = reader.b(exact_len=48)
    reader.finish()

    return {"legacy_v1": legacy_v1, "target": target}, sha384_tagged(raw)


def decode_pin(raw: bytes) -> tuple[dict, str]:
    if len(raw) > MAX_RECORD_BYTES:
        raise WireDecodeError("oversize_field")
    if raw.startswith(PIN_TAG_V2):
        tag = PIN_TAG_V2
        legacy_v1 = False
    elif raw.startswith(PIN_TAG_V1):
        tag = PIN_TAG_V1
        legacy_v1 = True
    else:
        raise WireDecodeError("wrong_tag")

    reader = BinaryReader(raw)
    reader.tag(tag)
    preview_bytes = reader.b()
    expected_preview_tag = PREVIEW_TAG_V1 if legacy_v1 else PREVIEW_TAG_V2
    _, computed_preview_digest = decode_preview(preview_bytes, expected_tag=expected_preview_tag)
    stored_digest = reader.b(exact_len=48)
    if f"sha384:{stored_digest.hex()}" != computed_preview_digest:
        raise WireDecodeError("digest_mismatch")
    sync_enabled = reader.u64()
    if sync_enabled not in (0, 1):
        raise WireDecodeError("invalid_value")
    has_policy = reader.u64()
    if has_policy not in (0, 1):
        raise WireDecodeError("invalid_value")
    if has_policy == 1:
        _epoch = reader.u64()
        if not legacy_v1:
            _policy_id = reader.b(exact_len=48)
        _policy_digest = reader.b(exact_len=48)
    last_sync = reader.u64()
    if last_sync not in SYNC_HEALTH_CODES:
        raise WireDecodeError("invalid_value")
    reader.finish()
    return {"legacy_v1": legacy_v1, "has_policy": bool(has_policy)}, computed_preview_digest


def decode_transport_profile(raw: bytes) -> dict[str, str]:
    if len(raw) > MAX_RECORD_BYTES:
        raise WireDecodeError("oversize_field")
    kv = parse_kv_strict(raw.decode("utf-8"), KNOWN_TRANSPORT_KEYS)
    if kv.get("schema") != TRANSPORT_SCHEMA:
        raise WireDecodeError("wrong_schema")
    for req_key in ("endpoint", "service_identity"):
        if not kv.get(req_key):
            raise WireDecodeError("missing_field")
    decode_hex(kv.get("ca_cert_der_hex", ""))
    decode_hex(kv.get("service_leaf_digest", ""), 48)
    return {
        "endpoint": kv["endpoint"],
        "service_identity": kv["service_identity"],
        "credentials_path": kv.get("credentials_path", ""),
    }


def decode_client_credentials(raw: bytes) -> dict[str, object]:
    """Validates client credentials without retaining or returning secret values."""
    if len(raw) > MAX_RECORD_BYTES:
        raise WireDecodeError("oversize_field")
    kv = parse_kv_strict(raw.decode("utf-8"), KNOWN_CREDENTIALS_KEYS)
    if kv.get("schema") != CREDENTIALS_SCHEMA:
        raise WireDecodeError("wrong_schema")
    identity = kv.get("identity", "")
    if not identity:
        raise WireDecodeError("missing_field")
    peer_secret = decode_hex(kv.get("peer_secret_hex", ""))
    if len(peer_secret) < 32:
        raise WireDecodeError("short_peer_secret")
    chain_raw = kv.get("cert_chain_der_hex", "")
    certs = [p.strip() for p in chain_raw.split(",") if p.strip()]
    if not certs:
        raise WireDecodeError("empty_cert_chain")
    for cert_hex in certs:
        decode_hex(cert_hex)
    _private_key = decode_hex(kv.get("private_key_pkcs8_der_hex", ""))
    expires_at_ms = None
    if kv.get("expires_at_ms"):
        expires_at_ms = parse_u64(kv["expires_at_ms"])
    return {"identity": identity, "expires_at_ms": expires_at_ms}


class HostedEnrollmentVectorTests(unittest.TestCase):
    def test_all_manifest_vectors(self) -> None:
        manifest = json.loads((VECTORS_DIR / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "pqvcs/hosted-enrollment-vectors/v1")
        vectors = manifest["vectors"]
        self.assertGreaterEqual(len(vectors), 20)

        seen_schemas: set[str] = set()
        accepted_count = 0
        rejected_count = 0

        for meta in vectors:
            schema = meta["schema"]
            seen_schemas.add(schema)
            raw = (VECTORS_DIR / meta["file"]).read_bytes()
            self.assertEqual(
                sha384_tagged(raw),
                meta["file_sha384"],
                f"file_sha384 mismatch for {meta['name']}",
            )

            if meta["expect"] == "accept":
                accepted_count += 1
                if schema == BUNDLE_SCHEMA:
                    _, canonical = decode_bundle_and_canonical_bytes(raw)
                    self.assertEqual(
                        sha384_tagged(canonical),
                        meta["canonical_bytes_sha384"],
                        f"canonical_bytes_sha384 mismatch for {meta['name']}",
                    )
                elif schema in (
                    "pqvcs/hosted-enrollment-preview/v1",
                    "pqvcs/hosted-enrollment-preview/v2",
                ):
                    _, digest = decode_preview(raw)
                    self.assertEqual(digest, meta["preview_digest"])
                elif schema in (
                    "pqvcs/hosted-enrollment-pin/v1",
                    "pqvcs/hosted-enrollment-pin/v2",
                ):
                    _, digest = decode_pin(raw)
                    self.assertEqual(digest, meta["preview_digest"])
                elif schema == TRANSPORT_SCHEMA:
                    tp = decode_transport_profile(raw)
                    self.assertTrue(tp["endpoint"])
                elif schema == CREDENTIALS_SCHEMA:
                    creds = decode_client_credentials(raw)
                    self.assertEqual(creds["identity"], meta["expected_identity"])
                    self.assertEqual(creds["expires_at_ms"], meta["expected_expires_at_ms"])
                else:
                    self.fail(f"unexpected schema {schema}")
            else:
                rejected_count += 1
                with self.assertRaises(WireDecodeError) as ctx:
                    if schema == BUNDLE_SCHEMA:
                        decode_bundle_and_canonical_bytes(raw)
                    elif schema in (
                        "pqvcs/hosted-enrollment-preview/v1",
                        "pqvcs/hosted-enrollment-preview/v2",
                    ):
                        decode_preview(raw)
                    elif schema in (
                        "pqvcs/hosted-enrollment-pin/v1",
                        "pqvcs/hosted-enrollment-pin/v2",
                    ):
                        decode_pin(raw)
                    elif schema == TRANSPORT_SCHEMA:
                        decode_transport_profile(raw)
                    elif schema == CREDENTIALS_SCHEMA:
                        decode_client_credentials(raw)
                    else:
                        self.fail(f"unexpected schema {schema}")
                self.assertEqual(
                    ctx.exception.kind,
                    meta["expected_error"],
                    f"wrong refusal kind for {meta['name']}",
                )

        self.assertEqual(
            seen_schemas,
            {
                BUNDLE_SCHEMA,
                "pqvcs/hosted-enrollment-preview/v1",
                "pqvcs/hosted-enrollment-preview/v2",
                "pqvcs/hosted-enrollment-pin/v1",
                "pqvcs/hosted-enrollment-pin/v2",
                TRANSPORT_SCHEMA,
                CREDENTIALS_SCHEMA,
            },
        )
        self.assertGreaterEqual(accepted_count, 10)
        self.assertGreaterEqual(rejected_count, 13)


if __name__ == "__main__":
    unittest.main()
