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
