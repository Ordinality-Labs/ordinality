//! Shared deterministic tombstone fixture for integration evidence.
//!
//! Hashes and signatures are non-cryptographic test adapters. Payloads are
//! generated at runtime and contain no provider-shaped secret material.

use super::closure_backup::{
    b, fake_hash, list, rec_ctx, rec_id, rec_sh_strict, u, DOMAIN, JOURNAL_LOG, REGION,
};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::storage::StoragePath;
use pqvcs_server_hosted::tombstones::{TombstonePin, TombstoneReplayPins};

pub const REDACTION_TAG: &[u8] = b"pqvcs/redaction/v1\0";
pub const ORIGINAL_SEQ: u64 = 42;
pub const TOMBSTONE_GENERATION: u64 = 9;
pub const COPY_ACK: &[u8] = b"deterministic-copy-ack";

pub fn tombstone_path() -> StoragePath {
    StoragePath::parse(b"authority/tombstones.log").expect("tombstone path")
}

pub fn object(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

pub fn row(copy: u8, outcome: u64, ack: &[u8]) -> Vec<u8> {
    [b(&[copy; 16]), b(&[copy; 48]), u(outcome), b(ack)].concat()
}

pub fn rows(outcome: u64, ack: &[u8]) -> Vec<Vec<u8>> {
    vec![row(0x10, outcome, ack), row(0x20, outcome, ack)]
}

#[allow(clippy::too_many_arguments)]
pub fn redaction_payload(
    object_id: &TypedId,
    generation: u64,
    phase: u64,
    reason: u64,
    prev: &[u8],
    auth: &[u8],
    cut: u64,
    rows: &[Vec<u8>],
) -> Vec<u8> {
    [
        REDACTION_TAG.to_vec(),
        rec_sh_strict([0x4e; 48]),
        rec_ctx(),
        rec_id(object_id),
        u(ORIGINAL_SEQ),
        u(generation),
        u(phase),
        u(reason),
        b(REGION),
        b(prev),
        b(auth),
        u(cut),
        list(rows),
    ]
    .concat()
}

pub fn authorization(object_id: &TypedId) -> Vec<u8> {
    redaction_payload(
        object_id,
        TOMBSTONE_GENERATION,
        1,
        0,
        b"",
        b"",
        10,
        &rows(0, b""),
    )
}

pub fn digest(payload: &[u8]) -> Vec<u8> {
    fake_hash(HashAlg::Sha384, payload)
}

#[allow(clippy::too_many_arguments)]
pub fn successor(
    object_id: &TypedId,
    first: &[u8],
    previous: &[u8],
    phase: u64,
    reason: u64,
    cut: u64,
    outcome: u64,
    ack: &[u8],
) -> Vec<u8> {
    redaction_payload(
        object_id,
        TOMBSTONE_GENERATION,
        phase,
        reason,
        &digest(previous),
        &digest(first),
        cut,
        &rows(outcome, ack),
    )
}

pub fn successor_with_rows(
    object_id: &TypedId,
    first: &[u8],
    previous: &[u8],
    phase: u64,
    cut: u64,
    rows: &[Vec<u8>],
) -> Vec<u8> {
    redaction_payload(
        object_id,
        TOMBSTONE_GENERATION,
        phase,
        0,
        &digest(previous),
        &digest(first),
        cut,
        rows,
    )
}

pub fn pins(tip: TombstonePin) -> TombstoneReplayPins {
    TombstoneReplayPins {
        domain: DOMAIN,
        journal: JOURNAL_LOG,
        region: REGION.to_vec(),
        native_hash: HashAlg::Sha384,
        tip,
    }
}
