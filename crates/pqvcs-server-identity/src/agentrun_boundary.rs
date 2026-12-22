//! E5 device boundary codec (task 1.66): `agentrun/v1` kind 3.
//!
//! ```text
//! tag(pqvcs/agentrun/v1) || SH(device) || CTX || U(kind=3) || D(run)
//! || B(grantID) || B(startOp) || B(terminalOp) || U(terminalType)
//! || U(observedCount) || B(orderDigest) || ID(finalView)
//! ```
//!
//! Wire table 1.41 `agentrun/v1`. Only kind 3 is core: any other kind is
//! `NotEnabled`, so the extended run outcomes (success, failure, partial) live
//! in a separate companion record and never in this codec. `terminalType` is 7
//! (agent `RUN_END`) or 10 (device `RUN_CLOSED`). `orderDigest` is the native
//! hash of `L(B(opID))` over the ops in exact execution order, start and
//! terminal included, so a sorted set never matches. The canonical decoder
//! and encoder live in [`crate::agentrun`]; this module keeps the task 1.66
//! device-boundary verification API.
//!
//! The boundary is signed once by the enrolled observer device and compared
//! with the presented list; the device never takes its expected values from
//! that list. [`verify_boundary`] names the first field that disagrees, so a
//! device-signed boundary for the wrong run, order or terminal is refused.
//! The core has no hash function: the caller supplies one. Signature checks,
//! observer qualification and run consumption are outside this codec, and
//! the result is at most `MatchesDeviceBoundary`, never an independent claim.

use std::fmt;

use crate::agentrun::AgentRun;
use crate::e5_attachment::{AgentSummary, PresentedOp};
use pqvcs_server_foundation::rec_codec::{put_b, put_n, RecordError, TypedId};

pub use crate::agentrun::{Expect, KIND_BOUNDARY, TAG, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};

/// Compatibility name for the canonical kind-3 payload decoded by
/// [`crate::agentrun`]. Task 1.66's public API continues to decode through the
/// task 1.41 production codec rather than a parallel implementation.
pub type Boundary = AgentRun;

/// The preimage of `orderDigest`: `L(B(opID))` in the given order.
pub fn order_preimage(ops: &[PresentedOp]) -> Result<Vec<u8>, RecordError> {
    let mut out = Vec::new();
    put_n(&mut out, ops.len())?;
    for op in ops {
        put_b(&mut out, &op.id)?;
    }
    Ok(out)
}

/// The first boundary field that disagrees with the presented evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryMismatch {
    /// Wire-table field name.
    pub field: &'static str,
}

impl fmt::Display for BoundaryMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ERR_E5_BOUNDARY_MISMATCH in {}", self.field)
    }
}

impl std::error::Error for BoundaryMismatch {}

/// Facts the boundary is compared with.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// The agent summary.
    pub summary: &'a AgentSummary,
    /// The summary's final view.
    pub final_view: &'a TypedId,
    /// ID of the boundary payload, computed by the caller.
    pub payload_id: &'a TypedId,
    /// Presented ops in execution order.
    pub ops: &'a [PresentedOp],
    /// Terminal type of the presented terminal op (7 or 10).
    pub terminal_type: u64,
}

/// Compares `boundary` with `evidence`; `hash` is the native hash.
pub fn verify_boundary(
    boundary: &Boundary,
    evidence: &Evidence<'_>,
    hash: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Result<(), BoundaryMismatch> {
    let miss = |field| Err(BoundaryMismatch { field });
    let summary = evidence.summary;
    let first = evidence.ops.first().map(|op| &op.id);
    let last = evidence.ops.last().map(|op| &op.id);
    if boundary.run != summary.run || evidence.ops.iter().any(|op| op.run != boundary.run) {
        return miss("run");
    }
    if boundary.grant != summary.grant || evidence.ops.iter().any(|op| op.grant != boundary.grant) {
        return miss("grantID");
    }
    if Some(&boundary.start_op) != first || boundary.start_op != summary.start_op {
        return miss("startOp");
    }
    if Some(&boundary.terminal_op) != last || boundary.terminal_op != summary.terminal_op {
        return miss("terminalOp");
    }
    if boundary.terminal_type != evidence.terminal_type {
        return miss("terminalType");
    }
    if u64::try_from(evidence.ops.len()) != Ok(boundary.observed_count) {
        return miss("observedCount");
    }
    let Ok(preimage) = order_preimage(evidence.ops) else {
        return miss("orderDigest");
    };
    if hash(&preimage) != boundary.order_digest {
        return miss("orderDigest");
    }
    if boundary.final_view != *evidence.final_view {
        return miss("finalView");
    }
    if summary.boundary != *evidence.payload_id {
        return miss("boundaryPayload");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::{Profile, ProfileSet};
    use pqvcs_server_foundation::rec_codec::{HashAlg, RecordError, RecordErrorKind};
    use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

    // Feature: m4-server-core, Property AT-17/AT-C19: device boundary kind 3 refuses wrong run, order and terminal

    fn expect() -> Expect {
        Expect {
            domain: [1; 16],
            repo: [3; 16],
            native: HashAlg::Sha384,
        }
    }

    fn op(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    /// A stand-in order-sensitive hash (64-bit FNV-1a, repeated to 48 bytes).
    fn fake_hash(bytes: &[u8]) -> Vec<u8> {
        let acc = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |a, b| {
            (a ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        acc.to_be_bytes().repeat(6)
    }

    const FILLS: &[u8] = &[10, 11, 12, 13];

    fn ops(fills: &[u8]) -> Vec<PresentedOp> {
        fills
            .iter()
            .map(|f| PresentedOp {
                id: op(*f),
                run: [5; 16],
                grant: op(7),
                delegator: [0xd; 48],
            })
            .collect()
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            (
                "ctx",
                [e::d(1), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat(),
            ),
            ("kind", e::u(3)),
            ("run", e::d(5)),
            ("grant", e::b(&op(7))),
            ("start", e::b(&op(10))),
            ("terminal", e::b(&op(13))),
            ("terminalType", e::u(7)),
            ("count", e::u(4)),
            (
                "digest",
                e::b(&fake_hash(&order_preimage(&ops(FILLS)).unwrap())),
            ),
            ("view", e::id384(9)),
        ])
    }

    fn dec(p: &Parts) -> Result<Boundary, RecordError> {
        Boundary::decode(&p.bytes(), &expect())
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<Boundary, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn summary() -> (AgentSummary, TypedId, TypedId) {
        let payload = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![8; 48],
        };
        let view = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![9; 48],
        };
        let agent = AgentSummary {
            run: [5; 16],
            grant: op(7),
            start_op: op(10),
            terminal_op: op(13),
            ops: FILLS.iter().map(|f| op(*f)).collect(),
            boundary: payload.clone(),
        };
        (agent, view, payload)
    }

    fn check(
        boundary: &Boundary,
        presented: &[PresentedOp],
        terminal: u64,
    ) -> Result<(), BoundaryMismatch> {
        let (agent, view, payload) = summary();
        let evidence = Evidence {
            summary: &agent,
            final_view: &view,
            payload_id: &payload,
            ops: presented,
            terminal_type: terminal,
        };
        verify_boundary(boundary, &evidence, &fake_hash)
    }

    #[test]
    fn positive_roundtrips_and_matches() {
        let p = parts();
        assert_eq!(TAG.len(), 18);
        let boundary = dec(&p).unwrap();
        assert_eq!(boundary.encode().unwrap(), p.bytes());
        assert_eq!(
            boundary.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
        assert_eq!(check(&boundary, &ops(FILLS), 7), Ok(()));
        let closed = dec(&p.with("terminalType", e::u(10))).unwrap();
        assert_eq!(check(&closed, &ops(FILLS), 10), Ok(()));
    }

    #[test]
    fn decode_negatives_have_exact_positions() {
        let p = parts();
        for kind in [0u64, 1, 2, 4] {
            assert_eq!(
                dec(&p.with("kind", e::u(kind))),
                fail(RecordErrorKind::NotEnabled, p.at("kind") + 7)
            );
        }
        for terminal in [0u64, 6, 8, 11] {
            assert_eq!(
                dec(&p.with("terminalType", e::u(terminal))),
                fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7)
            );
        }
        assert_eq!(
            dec(&p.with(
                "ctx",
                [e::d(8), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat()
            )),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 4)
        );
        assert_eq!(
            dec(&p.with(
                "ctx",
                [e::d(1), e::d(2), e::b(&[8; 16]), e::d(4), e::u(6)].concat()
            )),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 44)
        );
        assert_eq!(
            dec(&p.with("run", e::b(&[5; 15]))),
            fail(RecordErrorKind::Malformed, p.at("run"))
        );
        assert_eq!(
            dec(&p.with("digest", e::b(&[1; 47]))),
            fail(RecordErrorKind::Malformed, p.at("digest"))
        );
        assert_eq!(
            Boundary::decode(&[p.bytes(), vec![0]].concat(), &expect()),
            fail(RecordErrorKind::TrailingBytes, p.bytes().len())
        );
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/agentrun/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
    }

    #[test]
    fn device_signed_wrong_run_order_or_terminal_is_rejected() {
        let boundary = dec(&parts()).unwrap();
        let mismatch = |field| Err(BoundaryMismatch { field });
        let mut wrong_run = ops(FILLS);
        wrong_run[1].run = [6; 16];
        assert_eq!(check(&boundary, &wrong_run, 7), mismatch("run"));
        let mut wrong_grant = ops(FILLS);
        wrong_grant[2].grant = op(9);
        assert_eq!(check(&boundary, &wrong_grant, 7), mismatch("grantID"));
        // a swapped middle pair keeps first, last and count: only the digest sees it
        assert_eq!(
            check(&boundary, &ops(&[10, 12, 11, 13]), 7),
            mismatch("orderDigest")
        );
        assert_eq!(
            check(&boundary, &ops(&[11, 12, 13]), 7),
            mismatch("startOp")
        );
        assert_eq!(
            check(&boundary, &ops(&[10, 11, 12]), 7),
            mismatch("terminalOp")
        );
        assert_eq!(check(&boundary, &ops(FILLS), 10), mismatch("terminalType"));
        assert_eq!(
            check(&boundary, &ops(&[10, 11, 11, 12, 13]), 7),
            mismatch("observedCount")
        );
        let mut other_view = boundary.clone();
        other_view.final_view.digest = vec![1; 48];
        assert_eq!(check(&other_view, &ops(FILLS), 7), mismatch("finalView"));
    }

    #[test]
    fn summary_must_name_this_boundary_payload() {
        let boundary = dec(&parts()).unwrap();
        let (agent, view, _) = summary();
        let other = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0; 48],
        };
        let evidence = Evidence {
            summary: &agent,
            final_view: &view,
            payload_id: &other,
            ops: &ops(FILLS),
            terminal_type: 7,
        };
        assert_eq!(
            verify_boundary(&boundary, &evidence, &fake_hash),
            Err(BoundaryMismatch {
                field: "boundaryPayload"
            })
        );
    }

    #[test]
    fn order_preimage_keeps_execution_order() {
        let forward = order_preimage(&ops(&[1, 2])).unwrap();
        let reverse = order_preimage(&ops(&[2, 1])).unwrap();
        assert_ne!(forward, reverse);
        assert_eq!(forward, [e::list(&[e::b(&op(1)), e::b(&op(2))])].concat());
    }
}
