//! Sections 5/6 suffix-and-preimage history verifier (task 2.22).
//!
//! Section 5 is the exact authority-journal suffix `L(U(seq)||B(header))` and
//! section 6 is the preimage dictionary defined in [`crate::proof_preimage`].
//! This module performs the bounded deterministic replay that joins them:
//! journal rows are contiguous, hash-chained and capped; every projected entry
//! is matched at its journal occurrence to exactly one form-1 preimage and one
//! form-5 PB closure; journal-only authorization sidecars, non-target seals
//! and stop dispositions are matched to forms 2, 4 and 3. It then derives the
//! exact dependency census and invokes the section-6 census verifier, so an
//! unreferenced input is refused as unused and a withheld row or preimage is
//! `Incomplete`, never success.
//!
//! Cryptography stays outside the core. The caller supplies the native hash
//! implementation and a [`HistoryAuthorization`] implementation that decides,
//! for the exact replayed position, both package signature validity and
//! whether the signing key was authorized then. This verifier binds the exact
//! signer key, role, event type, journal position, prior header and old policy
//! bytes into that decision context. Policy bytes are replayed in journal
//! order: a PB must name the digest of the exact old policy payload, the
//! closure must carry that payload, and a projected `policy/v1` successor must
//! satisfy [`Policy::check_successor`].
//!
//! Warm replay begins at a caller-authenticated cut. The caller supplies the
//! domain and journal, immutable genesis policy and region, existing repository
//! bindings, first sequence, prior header digest, identity position, native
//! hash and exact live policy payloads at that cut. Cold replay must start at
//! genesis sequence zero and derives the initial policy and journal state from
//! genesis. Identity append proofs, complete event quorum/evidence decisions,
//! root activation reduction, non-target receipt prefix facts and stop
//! disposition checks are caller-provided through [`HistoryAuthorization`];
//! absent decisions fail closed. Merkle inclusion/consistency proofs are owned
//! by the native-head replay tasks; this verifier enforces the exact positions
//! and payload references visible in sections 5/6 rather than treating foreign
//! tree state as local truth.

mod codec;
mod projection;
mod receipt;
mod types;
mod verify;

pub use self::codec::{
    encode_id_list, encode_package_list, evidence_preimage, exactly_one, items_at, policy_state,
};
pub use self::projection::{check_primary_slot, check_projection_evidence, validate_projection};
pub use self::receipt::{
    install_bound_repo_policy, validate_receipt, validate_sidecar, validate_sidecar_shape,
};
pub use self::types::{
    AuthorizationContext, HistoryAuthorization, HistoryError, HistoryErrorKind, HistoryInput,
    PolicySnapshot, PolicyState, ReceiptPrefix, ReplayStart, ReplayState, SuffixRow,
    VerifiedHistory, WarmStart,
};
pub use self::verify::{header_digest, initialize_state, validate_stop, verify_history};

/// Largest number of authority-journal rows replayed from section 5.
pub const MAX_SUFFIX_EVENTS: usize = 65_536;
