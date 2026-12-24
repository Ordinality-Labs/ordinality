//! Canonical client payload builders for the hosted control-plane operations.

use crate::control_plane::{
    bad, fixed, key, rb, ru, R_CLAIM, R_GET, R_HANDOFF, R_LIST, R_PROOF, R_REPORT, R_REVIEWED,
    R_TRUST_ANCHORS,
};
use pqvcs_hosted_net::{HostedScope as WireScope, TransportError};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};

/// Encodes enrollment input from the canonical local preview and bootstrap identities.
pub fn enroll(preview: &[u8], identities: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, preview);
    let _ = put_n(&mut out, identities.len());
    for identity in identities {
        let _ = put_b(&mut out, identity.as_bytes());
    }
    out
}

/// Encodes scope proof trust anchors as `(algorithm, public_key)` pairs.
pub fn trust_anchors(scope: &WireScope, keys: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    let _ = put_n(&mut body, keys.len());
    for (alg, pk) in keys {
        let _ = put_b(&mut body, alg);
        let _ = put_b(&mut body, pk);
    }
    scoped(scope, R_TRUST_ANCHORS, body)
}

/// Encodes a signed policy release and its publisher public-key file.
pub fn policy(scope: &WireScope, key_file: &[u8], release: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, &key(scope));
    let _ = put_b(&mut out, key_file);
    let _ = put_b(&mut out, release);
    out
}

fn scoped(scope: &WireScope, op: u64, body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, op);
    let _ = put_b(&mut out, &key(scope));
    out.extend_from_slice(&body);
    out
}

/// Encodes proof ingestion.
pub fn proof(scope: &WireScope, attempt: &[u8], proof: &[u8], time: u64) -> Vec<u8> {
    let mut body = Vec::new();
    let _ = put_b(&mut body, attempt);
    let _ = put_b(&mut body, proof);
    for x in [
        b"archived".as_slice(),
        b"witness-input-retained".as_slice(),
        b"policy-current".as_slice(),
    ] {
        let _ = put_b(&mut body, x);
    }
    put_u64(&mut body, time);
    scoped(scope, R_PROOF, body)
}

/// Encodes a bounded refusal report.
#[allow(clippy::too_many_arguments)]
pub fn report(
    scope: &WireScope,
    attempt: &[u8],
    report: &[u8],
    run: &[u8],
    target: &[u8],
    policy: ([u8; 48], u64, u64, [u8; 48]),
    code: &[u8],
    field: &[u8],
    next_action: &[u8],
    time: u64,
) -> Vec<u8> {
    let mut body = Vec::new();
    for x in [attempt, report, run, b"".as_slice(), target] {
        let _ = put_b(&mut body, x);
    }
    let _ = put_b(&mut body, &policy.0);
    put_u64(&mut body, policy.1);
    put_u64(&mut body, policy.2);
    let _ = put_b(&mut body, &policy.3);
    for x in [code, field, next_action] {
        let _ = put_b(&mut body, x);
    }
    for x in [
        b"archived".as_slice(),
        b"witness-input-retained".as_slice(),
        b"policy-current".as_slice(),
    ] {
        let _ = put_b(&mut body, x);
    }
    put_u64(&mut body, time);
    scoped(scope, R_REPORT, body)
}

/// Encodes claim.
pub fn claim(scope: &WireScope, subject: [u8; 16], expected: u64, time: u64) -> Vec<u8> {
    review_mutation(scope, R_CLAIM, subject, expected, time, &[], &[])
}

/// Encodes handoff.
pub fn handoff(
    scope: &WireScope,
    subject: [u8; 16],
    expected: u64,
    time: u64,
    next: &[u8],
    note: &[u8],
) -> Vec<u8> {
    review_mutation(scope, R_HANDOFF, subject, expected, time, next, note)
}

/// Encodes mark-reviewed.
pub fn reviewed(
    scope: &WireScope,
    subject: [u8; 16],
    expected: u64,
    time: u64,
    note: &[u8],
) -> Vec<u8> {
    review_mutation(scope, R_REVIEWED, subject, expected, time, &[], note)
}

fn review_mutation(
    scope: &WireScope,
    op: u64,
    subject: [u8; 16],
    expected: u64,
    time: u64,
    next: &[u8],
    note: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    let _ = put_b(&mut body, &subject);
    put_u64(&mut body, expected);
    put_u64(&mut body, time);
    if op == R_HANDOFF {
        let _ = put_b(&mut body, next);
    }
    if op != R_CLAIM {
        let _ = put_b(&mut body, note);
    }
    scoped(scope, op, body)
}

/// Encodes a subject detail read.
pub fn get(scope: &WireScope, subject: [u8; 16]) -> Vec<u8> {
    let mut body = Vec::new();
    let _ = put_b(&mut body, &subject);
    scoped(scope, R_GET, body)
}

/// Encodes a kind-filtered inventory read.
pub fn list(
    scope: &WireScope,
    kind: u64,
    include_superseded: bool,
    offset: u64,
    limit: u64,
) -> Vec<u8> {
    list_filtered(
        scope,
        None,
        None,
        None,
        None,
        None,
        0,
        kind,
        include_superseded,
        offset,
        limit,
    )
}

/// Encodes an inventory read with exact run, target, policy, outcome and kind filters.
#[allow(clippy::too_many_arguments)]
pub fn list_filtered(
    scope: &WireScope,
    run_id: Option<&[u8]>,
    target_ref: Option<&[u8]>,
    policy_digest: Option<&[u8; 48]>,
    policy_epoch: Option<u64>,
    policy_version: Option<u64>,
    outcome: u64,
    kind: u64,
    include_superseded: bool,
    offset: u64,
    limit: u64,
) -> Vec<u8> {
    let mut body = Vec::new();
    for value in [run_id, target_ref, policy_digest.map(|x| &x[..])] {
        match value {
            Some(bytes) => {
                put_u64(&mut body, 1);
                let _ = put_b(&mut body, bytes);
            }
            None => put_u64(&mut body, 0),
        }
    }
    for value in [policy_epoch, policy_version] {
        match value {
            Some(number) => {
                put_u64(&mut body, 1);
                put_u64(&mut body, number);
            }
            None => put_u64(&mut body, 0),
        }
    }
    put_u64(&mut body, outcome);
    put_u64(&mut body, kind);
    put_u64(&mut body, u64::from(include_superseded));
    put_u64(&mut body, offset);
    put_u64(&mut body, limit);
    scoped(scope, R_LIST, body)
}

/// Decoded ingestion response fields.
pub type IngestResult = (bool, [u8; 16], u64, Vec<[u8; 16]>);

/// Decodes an ingestion response.
pub fn ingest_result(bytes: &[u8]) -> Result<IngestResult, TransportError> {
    let mut r = Reader::new(bytes);
    let new = match ru(&mut r)? {
        1 => true,
        2 => false,
        _ => return Err(bad()),
    };
    let subject = fixed::<16>(&rb(&mut r)?)?;
    if new {
        let count = usize::try_from(r.n().map_err(|_| bad())?).map_err(|_| bad())?;
        let mut superseded = Vec::new();
        for _ in 0..count {
            superseded.push(fixed::<16>(&rb(&mut r)?)?);
        }
        Ok((true, subject, 0, superseded))
    } else {
        Ok((false, subject, ru(&mut r)?, Vec::new()))
    }
}
