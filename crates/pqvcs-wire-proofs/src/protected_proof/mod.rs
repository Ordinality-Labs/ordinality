//! Portable protected change-proof witness evidence (M7-2.4).
//!
//! This module owns the sans-I/O decoding and replay of the candidate
//! `witnessevidence/v1` descriptor carried by a `change-proof/v2` publication
//! record.  The descriptor is a complete content-addressed closure: inline
//! bytes are authoritative only when they hash to their entry content ID, and
//! external bytes are resolved by the verifier from exact SHA-384 object IDs.
//! No publisher, network, clock, filesystem or stored producer result is
//! consulted here.

mod descriptor;
mod replay;
mod trust;
mod verify;

pub use descriptor::{
    EvidenceEntry, EvidenceKind, ProtectedEvidenceError, WitnessEvidenceDescriptor,
    MAX_EVIDENCE_DESCRIPTOR_BYTES, MAX_EVIDENCE_ENTRIES, MAX_EVIDENCE_OBJECT_BYTES,
    MAX_TRUST_ANCHORS_BYTES, STRICT_WITNESS_TAG, WITNESS_EVIDENCE_TAG,
};
pub use replay::{
    decode_policy_release_facts, replay_witness_evidence, verify_witness_evidence,
    PolicyReleaseFacts, ReplayedWitnessEvidence,
};
pub use trust::{
    parse_publication_note, NoteKeyAlg, ParsedWitnessNote, PinnedNoteKey, PinnedSigningKey,
    WitnessTrustAnchors,
};
pub use verify::{
    AwsLcWitnessVerifiers, CustomSignatureVerifier, PolicyReleaseSignatureVerifier,
    StrictItemVerifier, WitnessNoteVerifier, WitnessReplayContext, WitnessReplayVerifiers,
};

#[cfg(test)]
use descriptor::{component_key_id, ML_DSA_87_SIGNATURE_LEN, POLICY_RELEASE_TAG};
#[cfg(test)]
use pqvcs_wire::config::{Profile, ProfileSet};
#[cfg(test)]
use pqvcs_wire::hosted_witness::{HostedWitnessReceipt, HostedWitnessRequest};
#[cfg(test)]
use pqvcs_wire::rec_codec::Reader;
#[cfg(test)]
use pqvcs_wire::sha384;
#[cfg(test)]
use pqvcs_wire::wire::ALG_STRICT;
#[cfg(test)]
mod tests;
