//! Observer validation of capsule section 8: publication notes, witness
//! operators, time material and optional monitor freshness evidence.
//!
//! Section 8 items are `U(variant) || B(body)` and are canonically sorted by
//! `(variant, exact body bytes)`.  The closed variants are:
//!
//! ```text
//! 1 prior publication note       B(origin) || B(exact signed note)
//! 2 covering publication note    B(origin) || B(exact signed note)
//! 3 roster                       exact Bootstrap roster bytes
//! 4 time material                U(prev_ms) || U(close_ms) || U(policy_epoch) || ID(policy)
//! 5 monitor/intake evidence      B(S(intakeResponse)) || U(oldSize) || B(oldRoot)
//!                                || L(B(ticketItem)) || L(B(consistencyNode))
//! 6 reserved                     rejected as not enabled in this edition
//! 7 root-transition note         U(transitionSeq) || U(stage)
//!                                || B(origin) || B(exact signed note)
//! ```
//!
//! `ticketItem` is `B(leaf) || B(S(ticket)) || B(stopPayload) || L(package)
//! || B(Path)`, where `Path` is the RFC 9162 inclusion-path tail
//! `D(log) || U(index) || U(size) || L(B(sibling))`.  The consistency nodes are
//! the RFC 9162 consistency proof digests for `oldSize/oldRoot` extending to
//! the response's intake size/root.
//!
//! Publication notes use the C2SP signed-note/checkpoint shape.  This module
//! parses and binds the exact unsigned note text (including its SHA-256 note
//! digest), while cryptographic signature verification is supplied through
//! [`NoteSignatureVerifier`].  The verifier must return exact verifier-key
//! byte strings; this module then pins the publisher separately and counts
//! witness quorum by distinct roster operator, never by signature count.
//!
//! Time validation is deliberately graduated.  Malformed or conflicting bytes
//! are errors, but absent time or freshness evidence cannot raise the output
//! tier: it yields [`TimeTier::Unknown`] or [`FreshnessStatus::Unknown`].  No
//! wall clock is read here.  `closing_ms` in [`TimeBinding`] is the signed
//! closing checkpoint claim chosen by the caller; a time blob whose close is
//! beyond that signed close bracket is rejected.

mod codec;
mod eval;
mod parser;
mod types;
mod verify;

pub use codec::{
    decode_item, decode_ticket_item, encode_item, IntakeEvidence, PublicationNoteItem,
    PublicationNoteRole, Section8Item, TicketEvidence, TicketPath, TimeMaterial,
    TransitionNoteItem, MAX_CONSISTENCY_PROOF_NODES, MAX_STOP_PACKAGES, MAX_TREE_PROOF_NODES,
    NOTE_TIME_SECTION, TRANSITION_STAGE_COVERAGE, TRANSITION_STAGE_PREDECESSOR_CUT,
    VARIANT_COVERING_NOTE, VARIANT_INTAKE_EVIDENCE, VARIANT_PRIOR_NOTE, VARIANT_ROSTER,
    VARIANT_TIME_MATERIAL, VARIANT_TRANSITION_NOTE,
};
pub use eval::verify_note_time;
pub use parser::{parse_publication_note, ParsedPublicationNote};
pub use types::{
    FreshnessNeed, MonitorSignatureVerifier, NoteSignatureVerifier, NoteTimeError, NoteTimeInput,
    PublicationCoverageVerifier, StopEvidenceNeed, StopRequestVerifier, TimeBinding,
    TransitionNoteNeed, VerifiedNoteTime, VerifiedPublicationNote, VerifiedTimeMaterial,
    VerifiedTransitionNote,
};
pub use verify::verify_consistency_math;
