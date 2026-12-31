//! Monitor intake tickets, nonce responses, stop-disposition indexing and
//! fence floor statements (task 1.72).
//!
//! The operational statements are exactly the signed inputs of design.md
//! "Operational signing inputs":
//!
//! ```text
//! ord/ticket/1\0 || SH || D(domain) || D(account) || D(operator)
//!   || U(rosterEpoch) || B(leaf) || U(newSize) || ID(newRoot)
//!
//! ord/intake/1\0 || SH || D(domain) || D(operator) || D(account)
//!   || D(lineage) || U(rosterEpoch) || D(nonce) || U(intakeSize)
//!   || ID(intakeRoot) || B(noteDigest32) || ID(Jhead) || U(cutSize)
//!   || ID(cutRoot) || ID(policy) || U(lo_ms) || U(hi_ms)
//!
//! leaf = U(serial) || D(lineage) || ID(stopPayload) || ID(issueJHead)
//!        || ID(policy)
//!
//! ord/floor/1\0 || SH || D(operator) || D(domain) || U(f) || B(denyHash)
//!   || U(oldCount) || U(oldEnd) || B(oldRoot)
//! ```
//!
//! `ord/floor-read/1\0` is the restart floor-read form: the same fields as a
//! floor statement, followed by `D(nonce)`. Tickets, intake responses, floor
//! statements and floor-read responses are distinct roles. Their signed bytes
//! are exchanged as `S(payload) = B(payload) || B(algorithm) || B(signature)`;
//! the outer algorithm must equal the algorithm named by `SH`. This module
//! checks structure, binding, freshness and causal consistency only: actual
//! signature verification and nonce consumption are caller duties.
//!
//! A ticket is evidence of independent observation only. It is not a server
//! `Received`, not a land receipt, and not a promise of resolution. A floor
//! statement is a fence object and is never ticket evidence. The dictionary
//! here is a role-indexed verifier view, not a new exported wire object: the
//! approved table has no dictionary row, so this module deliberately invents
//! no bytes for it. Entries are canonically sorted by account, serial, operator
//! and roster epoch.
//!
//! Deny-entry bytes are the immutable entries whose hash a floor statement
//! binds:
//!
//! ```text
//! D(domain) || U(f) || B(prevDenyHash) || U(oldCount) || U(oldEnd)
//!   || B(oldRoot) || D(account) || D(target) || U(expected) || U(installed)
//!   || B(stopPayload) || L(package)
//! package = U(role) || K(signer) || B(sigAlg) || B(sig)
//! ```
//!
//! Genesis (`f = 0`) has an empty previous hash; every later entry has a
//! 48- or 64-byte previous digest. `installed` must be `expected + 1` and
//! packages are sorted by `(role, signer)` and unique. Roles 1 through 9 and
//! 11 are accepted; role 10 remains reserved. Chain verification is supplied
//! by [`check_floor_entry`] using a caller-supplied native digest.
//!
//! Assumptions where the design is silent: `noteDigest32` is exactly 32 bytes,
//! `lo_ms <= hi_ms` is part of the canonical response, and unsigned integer
//! offsets in verifier errors are the decisive byte in the response payload.
//! The ticket serial is the zero-based leaf index, so canonical ticket decode
//! requires `newSize == serial + 1`; the first serial is therefore 0.
//!
//! The disposition verifier implements the exact causal priority: outcome 1
//! (installation), then outcome 2 (target supersession/terminal transition),
//! then outcome 3 (issuer disqualification before install). Outcome 3 is never
//! a cleanup path for an already durable denial, installed claim, alert or
//! recovery fence; mere suspension that retains sibling-stop or stop-only
//! rights does not qualify; clock-only expiry does not qualify.

mod codec;
mod deny_entry;
mod disposition;
mod floor;
mod verify;

#[allow(unused_imports)]
use codec::{
    add, content_after_prefix, end_u, hash_width_ok, invalid, malformed, validate_hash_b, write_d,
    write_k, MAX_STOP_PAYLOAD_BYTES, MIN_DENY_PACKAGE_BYTES,
};

pub use codec::{
    encode_signed_role, signing_role, Cause, HeaderId, IntakeLeaf, IntakeOffsets, IntakeResponse,
    MonitorTicket, Signed, SigningRole, FLOOR_CONTEXT, FLOOR_READ_CONTEXT, INTAKE_CONTEXT,
    MAX_DENY_PACKAGES, MAX_DIGEST_WIDTH, TICKET_CONTEXT,
};
pub use deny_entry::{DenyEntry, DenyPackage};
pub use disposition::{
    check_ticket_disposition, verify_causal_disposition, CausalState, DispositionDictionary,
    DispositionEntry, DispositionError, TicketKey,
};
pub(crate) use floor::check_floor_statement;
pub use floor::{
    check_floor_entry, verify_floor_read_response, FloorChallenge, FloorPins, FloorReadResponse,
    FloorStatement,
};
pub use verify::{
    verify_inclusion, verify_intake_quorum, verify_intake_response, verify_ticket, InclusionProof,
    IntakeChallenge, MonitorPins, QuorumStatus, VerifyError,
};
