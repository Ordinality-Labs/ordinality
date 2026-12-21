//! Portable protected change-proof witness evidence (M7-2.4).
//!
//! This module owns the sans-I/O decoding and replay of the candidate
//! `witnessevidence/v1` descriptor carried by a `change-proof/v2` publication
//! record.  The descriptor is a complete content-addressed closure: inline
//! bytes are authoritative only when they hash to their entry content ID, and
//! external bytes are resolved by the verifier from exact SHA-384 object IDs.
//! No publisher, network, clock, filesystem or stored producer result is
//! consulted here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    ParsedPublicKey, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1, ED25519, ML_DSA_87,
};

use crate::config::{Profile, ProfileSet};
use crate::hosted_witness::{HostedWitnessReceipt, HostedWitnessRequest};
use crate::rec_codec::{
    put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind, SignedHeader, TypedId,
    MAX_RECORD_BYTES,
};
use crate::roster_transition::{
    PolicyCommitFacts, PriorAuthorityFacts, RosterEpochScope, RosterPolicyPin, RosterScopePins,
    RosterTransition, RosterTransitionCut, RosterTransitionVerifier, VerifiedRosterEpoch,
    GENESIS_TRANSITION_ID,
};
use crate::signer_roster::{Roster, MAX_NOTE_KEY_BYTES};
use crate::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT};

/// Exact candidate descriptor tag, including its terminal NUL.
pub const WITNESS_EVIDENCE_TAG: &[u8] = b"pqvcs/witnessevidence/v1\0";
/// Exact canonical trust-anchors file tag, including its terminal NUL.
pub const WITNESS_TRUST_ANCHORS_TAG: &[u8] = b"pqvcs/witness-trust-anchors/v1\0";
/// Exact strict-witness statement tag, including its terminal NUL.
pub const STRICT_WITNESS_TAG: &[u8] = b"pqvcs/strict-witness/v1\0";
/// Maximum entries in one evidence descriptor.
pub const MAX_EVIDENCE_ENTRIES: usize = 1024;
/// Maximum descriptor bytes accepted before allocation-heavy validation.
pub const MAX_EVIDENCE_DESCRIPTOR_BYTES: usize = 1_048_576;
/// Maximum bytes in one external or inline evidence object.
pub const MAX_EVIDENCE_OBJECT_BYTES: usize = 1_048_576;
/// Maximum bytes in one canonical trust-anchors encoding.
pub const MAX_TRUST_ANCHORS_BYTES: usize = 262_144;

const POLICY_RELEASE_TAG: &[u8] = b"pqvcs/hosted-policy-release/v2\0";
const MAX_SIG_ALG_BYTES: usize = 64;
const MAX_SIGNATURE_BYTES: usize = 65_536;
const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;
const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
const ED25519_PUBLIC_KEY_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;
const COMPOSITE_PUBLIC_KEY_LEN: usize = 2_689;
const MAX_POLICY_PUBLISHER_KEYS: usize = 32;
const MAX_PINNED_NOTE_KEYS: usize = 128;

/// Evidence entry kinds in the candidate descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceKind {
    /// Independently trusted anchor evidence.
    Anchor,
    /// One authenticated policy release.
    PolicyChain,
    /// One roster transition package.
    Transition,
    /// One canonical roster.
    Roster,
    /// Canonical hosted-witness request.
    Request,
    /// Canonical hosted-witness receipt.
    Receipt,
    /// Native signed publication checkpoint/note evidence.
    Checkpoint,
    /// Strict native-head evidence item.
    StrictItem,
    /// Exact prior receipt chain-link evidence.
    ChainLink,
    /// Exact Git publication mapping/receipt evidence.
    GitMapping,
    /// Exact live-check/publication freshness evidence.
    LiveCheck,
}

impl EvidenceKind {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Anchor),
            2 => Some(Self::PolicyChain),
            3 => Some(Self::Transition),
            4 => Some(Self::Roster),
            5 => Some(Self::Request),
            6 => Some(Self::Receipt),
            7 => Some(Self::Checkpoint),
            8 => Some(Self::StrictItem),
            9 => Some(Self::ChainLink),
            10 => Some(Self::GitMapping),
            11 => Some(Self::LiveCheck),
            _ => None,
        }
    }

    /// Stable numeric kind.
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Anchor => 1,
            Self::PolicyChain => 2,
            Self::Transition => 3,
            Self::Roster => 4,
            Self::Request => 5,
            Self::Receipt => 6,
            Self::Checkpoint => 7,
            Self::StrictItem => 8,
            Self::ChainLink => 9,
            Self::GitMapping => 10,
            Self::LiveCheck => 11,
        }
    }
}

/// One canonical descriptor entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceEntry {
    /// Evidence kind.
    pub kind: EvidenceKind,
    /// Zero-based contiguous index inside its kind.
    pub index: u64,
    /// SHA-384 of the exact evidence bytes.
    pub content_id: [u8; 48],
    /// Inline exact bytes, or empty when externally content-addressed.
    pub inline: Vec<u8>,
}

/// A canonical decoded `witnessevidence/v1` descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessEvidenceDescriptor {
    /// Authorized roster epoch.
    pub epoch: u64,
    /// Active roster digest.
    pub roster_digest: [u8; 48],
    /// Active authorized transition ID, zero at genesis.
    pub transition_id: [u8; 48],
    /// Active canonical policy digest.
    pub policy_digest: [u8; 48],
    /// Exact witness request digest.
    pub request_digest: [u8; 48],
    /// Exact witness receipt digest.
    pub receipt_digest: [u8; 48],
    /// Canonically ordered evidence entries.
    pub entries: Vec<EvidenceEntry>,
}

/// Why protected-evidence replay failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedEvidenceError {
    /// Descriptor bytes are malformed or non-canonical.
    MalformedDescriptor,
    /// A required external object is absent.
    MissingObject,
    /// Inline bytes or supplied object bytes contradict their content ID.
    ObjectDigestMismatch,
    /// A required evidence kind or index is absent.
    MissingEvidence,
    /// Evidence bytes are structurally malformed.
    MalformedEvidence,
    /// Evidence is well framed but contradicts another pinned fact.
    WitnessMismatch,
    /// The authenticated policy chain does not authenticate the active minimum.
    PolicyChainMismatch,
    /// The authorized roster transition chain is contradictory.
    TransitionMismatch,
    /// The replayed witness quorum does not meet the active roster.
    QuorumMismatch,
    /// Witness trust anchors were not supplied.
    MissingTrustAnchors,
    /// Genesis roster or anchor object does not match the pinned trust anchor.
    UntrustedAnchor,
    /// A cryptographic signature over witness evidence is invalid or untrusted.
    InvalidSignature,
}

impl ProtectedEvidenceError {
    /// Stable diagnostic field name used in the PCC refusal projection.
    pub const fn field(self) -> &'static str {
        match self {
            Self::MalformedDescriptor => "publication.evidenceDescriptor",
            Self::MissingObject => "publication.evidenceDescriptor.object",
            Self::ObjectDigestMismatch => "publication.evidenceDescriptor.objectDigest",
            Self::MissingEvidence => "publication.evidenceDescriptor.entries",
            Self::MalformedEvidence => "publication.evidenceDescriptor.evidence",
            Self::WitnessMismatch => "publication.evidenceDescriptor.witness",
            Self::PolicyChainMismatch => "publication.evidenceDescriptor.policyChain",
            Self::TransitionMismatch => "publication.evidenceDescriptor.transitions",
            Self::QuorumMismatch => "publication.evidenceDescriptor.quorum",
            Self::MissingTrustAnchors => "publication.evidenceDescriptor.trustAnchors",
            Self::UntrustedAnchor => "publication.evidenceDescriptor.anchor",
            Self::InvalidSignature => "publication.evidenceDescriptor.signature",
        }
    }
}

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ProtectedEvidenceError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
        self.pos = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, ProtectedEvidenceError> {
        let bytes = self.take(4)?;
        let mut array = [0u8; 4];
        array.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(array))
    }

    fn u64(&mut self) -> Result<u64, ProtectedEvidenceError> {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(array))
    }

    fn bytes_field(&mut self) -> Result<&'a [u8], ProtectedEvidenceError> {
        let len = usize::try_from(self.u32()?)
            .map_err(|_| ProtectedEvidenceError::MalformedDescriptor)?;
        if len > MAX_EVIDENCE_OBJECT_BYTES {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        self.take(len)
    }

    fn k(&mut self) -> Result<[u8; 48], ProtectedEvidenceError> {
        let bytes = self.bytes_field()?;
        let mut out = [0u8; 48];
        if bytes.len() != 48 {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        out.copy_from_slice(bytes);
        Ok(out)
    }

    fn finish(self) -> Result<(), ProtectedEvidenceError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(ProtectedEvidenceError::MalformedDescriptor)
        }
    }
}

impl WitnessEvidenceDescriptor {
    /// Decodes exactly one canonical descriptor and enforces ordering,
    /// contiguity, content-ID shape and duplicate-alias exclusion.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtectedEvidenceError> {
        if bytes.len() > MAX_EVIDENCE_DESCRIPTOR_BYTES || !bytes.starts_with(WITNESS_EVIDENCE_TAG) {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        let mut cursor = Cursor::new(bytes);
        let tag = cursor.take(WITNESS_EVIDENCE_TAG.len())?;
        if tag != WITNESS_EVIDENCE_TAG {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        let epoch = cursor.u64()?;
        let roster_digest = cursor.k()?;
        let transition_id = cursor.k()?;
        let policy_digest = cursor.k()?;
        let request_digest = cursor.k()?;
        let receipt_digest = cursor.k()?;
        let count = usize::try_from(cursor.u32()?)
            .map_err(|_| ProtectedEvidenceError::MalformedDescriptor)?;
        if count == 0 || count > MAX_EVIDENCE_ENTRIES {
            return Err(ProtectedEvidenceError::MalformedDescriptor);
        }
        let mut entries = Vec::with_capacity(count.min(64));
        let mut previous_key: Option<(u64, u64)> = None;
        let mut next_index = [0u64; 12];
        let mut content_ids = BTreeSet::new();
        for _ in 0..count {
            let raw_kind = cursor.u64()?;
            let kind = EvidenceKind::from_u64(raw_kind)
                .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
            let index = cursor.u64()?;
            let key = (raw_kind, index);
            if previous_key.is_some_and(|previous| key <= previous) {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            previous_key = Some(key);
            let slot = usize::try_from(raw_kind)
                .map_err(|_| ProtectedEvidenceError::MalformedDescriptor)?;
            let expected = next_index
                .get_mut(slot)
                .ok_or(ProtectedEvidenceError::MalformedDescriptor)?;
            if index != *expected {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            *expected = expected.saturating_add(1);
            let content_id = cursor.k()?;
            let inline = cursor.bytes_field()?.to_vec();
            if inline.len() > MAX_EVIDENCE_OBJECT_BYTES {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            if !inline.is_empty() && sha384(&inline) != content_id {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            if !content_ids.insert(content_id) {
                return Err(ProtectedEvidenceError::MalformedDescriptor);
            }
            entries.push(EvidenceEntry {
                kind,
                index,
                content_id,
                inline,
            });
        }
        cursor.finish()?;
        Ok(Self {
            epoch,
            roster_digest,
            transition_id,
            policy_digest,
            request_digest,
            receipt_digest,
            entries,
        })
    }

    fn entries(&self, kind: EvidenceKind) -> Vec<&EvidenceEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.kind == kind)
            .collect()
    }

    /// External SHA-384 object IDs needed to make the descriptor locally complete.
    pub fn required_external_objects(&self) -> BTreeSet<Vec<u8>> {
        self.entries
            .iter()
            .filter(|entry| entry.inline.is_empty())
            .map(|entry| entry.content_id.to_vec())
            .collect()
    }

    /// Resolves exact evidence bytes from inline entries and content-addressed objects.
    pub fn resolve(
        &self,
        objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<BTreeMap<(u64, u64), Vec<u8>>, ProtectedEvidenceError> {
        let mut resolved = BTreeMap::new();
        for entry in &self.entries {
            let bytes = if entry.inline.is_empty() {
                let object = objects
                    .get(entry.content_id.as_slice())
                    .ok_or(ProtectedEvidenceError::MissingObject)?;
                if object.len() > MAX_EVIDENCE_OBJECT_BYTES || sha384(object) != entry.content_id {
                    return Err(ProtectedEvidenceError::ObjectDigestMismatch);
                }
                object.clone()
            } else {
                if sha384(&entry.inline) != entry.content_id {
                    return Err(ProtectedEvidenceError::ObjectDigestMismatch);
                }
                entry.inline.clone()
            };
            resolved.insert((entry.kind.as_u64(), entry.index), bytes);
        }
        Ok(resolved)
    }
}

fn record_error(error: RecordError) -> ProtectedEvidenceError {
    match error.kind {
        RecordErrorKind::Incomplete => ProtectedEvidenceError::MissingEvidence,
        _ => ProtectedEvidenceError::MalformedEvidence,
    }
}

fn required_one(
    resolved: &BTreeMap<(u64, u64), Vec<u8>>,
    kind: EvidenceKind,
    index: u64,
) -> Result<Vec<u8>, ProtectedEvidenceError> {
    resolved
        .get(&(kind.as_u64(), index))
        .cloned()
        .ok_or(ProtectedEvidenceError::MissingEvidence)
}

fn series(resolved: &BTreeMap<(u64, u64), Vec<u8>>, kind: EvidenceKind) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for index in 0.. {
        let key = (kind.as_u64(), index);
        let Some(bytes) = resolved.get(&key) else {
            break;
        };
        out.push(bytes.clone());
    }
    out
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn component_key_id(
    component_alg: &[u8],
    public: &[u8],
) -> Result<[u8; 48], ProtectedEvidenceError> {
    let mut input = Vec::new();
    put_b(&mut input, component_alg).map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    put_b(&mut input, public).map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    Ok(sha384(&input))
}

fn derive_component_key_ids(
    algorithm: &[u8],
    public_key: &[u8],
) -> Result<Vec<[u8; 48]>, ProtectedEvidenceError> {
    if algorithm == ALG_STRICT {
        if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        Ok(vec![component_key_id(ALG_STRICT, public_key)?])
    } else if algorithm == ALG_COMPOSITE_INTERIM || algorithm == ALG_COMPOSITE_RFC {
        if public_key.len() != COMPOSITE_PUBLIC_KEY_LEN {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        let Some((mldsa, ecdsa)) = public_key.split_at_checked(ML_DSA_87_PUBLIC_KEY_LEN) else {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        };
        if ecdsa.first() != Some(&4) {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa)
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        let mldsa_id = component_key_id(ALG_STRICT, mldsa)?;
        let ecdsa_id = component_key_id(b"ECDSA-P384", ecdsa)?;
        Ok(vec![mldsa_id, ecdsa_id])
    } else {
        Err(ProtectedEvidenceError::MalformedEvidence)
    }
}

/// A pinned policy-publisher or roster-transition signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedSigningKey {
    /// Signature algorithm identifier (`ML-DSA-87`, interim composite, or RFC composite).
    pub algorithm: Vec<u8>,
    /// Encoded public key bytes.
    pub public_key: Vec<u8>,
    /// Derived canonical component Key_IDs in signed-header order.
    pub component_key_ids: Vec<[u8; 48]>,
}

impl PinnedSigningKey {
    /// Constructs a validated pinned signing key and derives its component Key_IDs.
    pub fn new(algorithm: Vec<u8>, public_key: Vec<u8>) -> Result<Self, ProtectedEvidenceError> {
        let component_key_ids = derive_component_key_ids(&algorithm, &public_key)?;
        Ok(Self {
            algorithm,
            public_key,
            component_key_ids,
        })
    }

    /// Signature profile required by this key's algorithm.
    pub fn profile(&self) -> Profile {
        if self.algorithm == ALG_STRICT {
            Profile::Strict
        } else {
            Profile::Default
        }
    }

    /// Returns whether `header` names this exact pinned signing key.
    pub fn matches_header(&self, header: &SignedHeader) -> bool {
        header.profile == self.profile()
            && header.algorithm == self.algorithm
            && header.key_ids == self.component_key_ids
    }
}

/// Cryptographic algorithm for a pinned C2SP publication note verifier key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteKeyAlg {
    /// Ed25519 (32-byte public key, 64-byte signature).
    Ed25519,
    /// Pure ML-DSA-87 (2592-byte public key, 4627-byte signature).
    MlDsa87,
}

impl NoteKeyAlg {
    fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Ed25519),
            2 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    const fn as_u64(self) -> u64 {
        match self {
            Self::Ed25519 => 1,
            Self::MlDsa87 => 2,
        }
    }
}

/// A pinned C2SP publication note verifier public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedNoteKey {
    /// Signature algorithm.
    pub algorithm: NoteKeyAlg,
    /// Raw public key bytes.
    pub public_key: Vec<u8>,
}

impl PinnedNoteKey {
    /// Constructs a pinned Ed25519 note verifier key.
    pub fn ed25519(public_key: Vec<u8>) -> Result<Self, ProtectedEvidenceError> {
        if public_key.len() != ED25519_PUBLIC_KEY_LEN {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        Ok(Self {
            algorithm: NoteKeyAlg::Ed25519,
            public_key,
        })
    }

    /// Constructs a pinned ML-DSA-87 note verifier key.
    pub fn ml_dsa_87(public_key: Vec<u8>) -> Result<Self, ProtectedEvidenceError> {
        if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        Ok(Self {
            algorithm: NoteKeyAlg::MlDsa87,
            public_key,
        })
    }

    fn validate(&self) -> Result<(), ProtectedEvidenceError> {
        match self.algorithm {
            NoteKeyAlg::Ed25519 if self.public_key.len() == ED25519_PUBLIC_KEY_LEN => Ok(()),
            NoteKeyAlg::MlDsa87 if self.public_key.len() == ML_DSA_87_PUBLIC_KEY_LEN => Ok(()),
            _ => Err(ProtectedEvidenceError::MalformedEvidence),
        }
    }
}

/// Independently pinned trust anchors for protected v2 witness evidence replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessTrustAnchors {
    /// Independently pinned SHA-384 digest of the epoch-0 canonical `Roster`.
    pub genesis_roster_digest: [u8; 48],
    /// Independently pinned SHA-384 digest of the `Anchor` evidence object.
    pub anchor_digest: [u8; 48],
    /// Signature profiles admitted for policy releases, transitions, and rosters.
    pub profiles: ProfileSet,
    /// Pinned policy-publisher and roster-transition signing keys.
    pub policy_publisher_keys: Vec<PinnedSigningKey>,
    /// Publisher note verifier key name pinned separately from every operator.
    pub witness_publisher_note_key: Vec<u8>,
    /// Pinned C2SP note verifier public keys keyed by verifier key name.
    pub note_keys: BTreeMap<Vec<u8>, PinnedNoteKey>,
}

impl WitnessTrustAnchors {
    /// Validates local invariants on the pinned trust anchors.
    pub fn validate(&self) -> Result<(), ProtectedEvidenceError> {
        if self.policy_publisher_keys.is_empty()
            || self.policy_publisher_keys.len() > MAX_POLICY_PUBLISHER_KEYS
        {
            return Err(ProtectedEvidenceError::MissingTrustAnchors);
        }
        for key in &self.policy_publisher_keys {
            let derived = derive_component_key_ids(&key.algorithm, &key.public_key)?;
            if derived != key.component_key_ids {
                return Err(ProtectedEvidenceError::MalformedEvidence);
            }
        }
        if self.witness_publisher_note_key.is_empty()
            || self.witness_publisher_note_key.len() > MAX_NOTE_KEY_BYTES
        {
            return Err(ProtectedEvidenceError::MissingTrustAnchors);
        }
        if self.note_keys.len() > MAX_PINNED_NOTE_KEYS {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        for (name, key) in &self.note_keys {
            if name.is_empty() || name.len() > MAX_NOTE_KEY_BYTES {
                return Err(ProtectedEvidenceError::MalformedEvidence);
            }
            key.validate()?;
        }
        Ok(())
    }

    /// Finds the pinned policy-publisher key matching `header`.
    pub fn find_policy_publisher_key(&self, header: &SignedHeader) -> Option<&PinnedSigningKey> {
        self.policy_publisher_keys
            .iter()
            .find(|key| key.matches_header(header))
    }

    /// Encodes the trust anchors into canonical `pqvcs/witness-trust-anchors/v1\0` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ProtectedEvidenceError> {
        self.validate()?;
        let mut out = Vec::from(WITNESS_TRUST_ANCHORS_TAG);
        put_b(&mut out, &self.genesis_roster_digest)
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        put_b(&mut out, &self.anchor_digest)
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        let mut profile_bits = 0u64;
        if self.profiles.contains(Profile::Default) {
            profile_bits |= 1;
        }
        if self.profiles.contains(Profile::Strict) {
            profile_bits |= 2;
        }
        put_u64(&mut out, profile_bits);
        put_n(&mut out, self.policy_publisher_keys.len())
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        for key in &self.policy_publisher_keys {
            put_b(&mut out, &key.algorithm)
                .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
            put_b(&mut out, &key.public_key)
                .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        }
        put_b(&mut out, &self.witness_publisher_note_key)
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        put_n(&mut out, self.note_keys.len())
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        for (name, key) in &self.note_keys {
            put_b(&mut out, name).map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
            put_u64(&mut out, key.algorithm.as_u64());
            put_b(&mut out, &key.public_key)
                .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        }
        if out.len() > MAX_TRUST_ANCHORS_BYTES {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        Ok(out)
    }

    /// Decodes canonical `pqvcs/witness-trust-anchors/v1\0` bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtectedEvidenceError> {
        if bytes.len() > MAX_TRUST_ANCHORS_BYTES || !bytes.starts_with(WITNESS_TRUST_ANCHORS_TAG) {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        let mut reader = Reader::new(bytes);
        reader
            .tag(WITNESS_TRUST_ANCHORS_TAG)
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        let genesis_roster_digest = read_record_k(&mut reader)?;
        let anchor_digest = read_record_k(&mut reader)?;
        let profile_bits = read_record_u64(&mut reader)?;
        let profiles = match profile_bits {
            1 => ProfileSet::singleton(Profile::Default),
            2 => ProfileSet::singleton(Profile::Strict),
            3 => ProfileSet::all(),
            _ => return Err(ProtectedEvidenceError::MalformedEvidence),
        };
        let pub_count = reader
            .count(8)
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        if pub_count == 0 || pub_count > MAX_POLICY_PUBLISHER_KEYS {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        let mut policy_publisher_keys = Vec::with_capacity(pub_count);
        for _ in 0..pub_count {
            let algorithm = read_record_bytes(&mut reader)?;
            let public_key = read_record_bytes(&mut reader)?;
            policy_publisher_keys.push(PinnedSigningKey::new(algorithm, public_key)?);
        }
        let witness_publisher_note_key = read_record_bytes(&mut reader)?;
        let note_count = reader
            .count(16)
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        if note_count > MAX_PINNED_NOTE_KEYS {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        let mut note_keys = BTreeMap::new();
        let mut previous_name: Option<Vec<u8>> = None;
        for _ in 0..note_count {
            let name = read_record_bytes(&mut reader)?;
            if previous_name
                .as_ref()
                .is_some_and(|prev| name.as_slice() <= prev.as_slice())
            {
                return Err(ProtectedEvidenceError::MalformedEvidence);
            }
            let raw_alg = read_record_u64(&mut reader)?;
            let algorithm =
                NoteKeyAlg::from_u64(raw_alg).ok_or(ProtectedEvidenceError::MalformedEvidence)?;
            let public_key = read_record_bytes(&mut reader)?;
            let pinned = PinnedNoteKey {
                algorithm,
                public_key,
            };
            pinned.validate()?;
            previous_name = Some(name.clone());
            note_keys.insert(name, pinned);
        }
        reader
            .finish()
            .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
        let anchors = Self {
            genesis_roster_digest,
            anchor_digest,
            profiles,
            policy_publisher_keys,
            witness_publisher_note_key,
            note_keys,
        };
        anchors.validate()?;
        Ok(anchors)
    }
}

/// A canonically parsed C2SP signed publication note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWitnessNote {
    /// Exact signed note body including the terminal newline before `\n\n`.
    pub note_text: Vec<u8>,
    /// SHA-256 of `note_text`.
    pub digest32: [u8; 32],
    /// Publication origin line bytes.
    pub origin: Vec<u8>,
    /// Publication tree size.
    pub tree_size: u64,
    /// Decoded 32-byte tree root.
    pub root: [u8; 32],
    /// Number of signature lines.
    pub signature_count: usize,
}

fn has_forbidden_ascii_control(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|byte| (*byte < 0x20 && *byte != b'\n') || *byte == 0x7f)
}

fn last_blank_line_separator(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).rposition(|pair| pair == b"\n\n")
}

fn parse_decimal_u64(text: &str) -> Option<u64> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

fn decode_base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte.saturating_sub(b'A')),
        b'a'..=b'z' => Some(byte.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(byte.saturating_sub(b'0').saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_canonical(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4).saturating_mul(3));
    let mut chunks = bytes.as_chunks::<4>().0.iter().peekable();
    while let Some(chunk) = chunks.next() {
        let is_last = chunks.peek().is_none();
        let c0 = *chunk.first()?;
        let c1 = *chunk.get(1)?;
        let c2 = *chunk.get(2)?;
        let c3 = *chunk.get(3)?;
        let v0 = decode_base64_value(c0)?;
        let v1 = decode_base64_value(c1)?;
        if c2 == b'=' {
            if !is_last || c3 != b'=' || (v1 & 0x0f) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if c3 == b'=' {
            if !is_last {
                return None;
            }
            let v2 = decode_base64_value(c2)?;
            if (v2 & 0x03) != 0 {
                return None;
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = decode_base64_value(c2)?;
            let v3 = decode_base64_value(c3)?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    Some(out)
}

/// Parses one canonical C2SP signed publication note.
pub fn parse_publication_note(
    signed_note: &[u8],
) -> Result<ParsedWitnessNote, ProtectedEvidenceError> {
    if signed_note.is_empty()
        || signed_note.len() > MAX_RECORD_BYTES
        || has_forbidden_ascii_control(signed_note)
    {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let text =
        std::str::from_utf8(signed_note).map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let separator =
        last_blank_line_separator(signed_note).ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    let text_end = separator.saturating_add(1);
    let signatures_start = separator.saturating_add(2);
    let note_text_bytes = signed_note
        .get(..text_end)
        .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    let signature_block = text
        .get(signatures_start..)
        .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    if signature_block.is_empty() || !signature_block.ends_with('\n') {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }

    let mut signature_count = 0usize;
    let mut signature_identities = BTreeSet::new();
    for line in signature_block.split_inclusive('\n') {
        let line_without_newline = line.strip_suffix('\n').unwrap_or(line);
        let rest = line_without_newline
            .strip_prefix("— ")
            .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
        let (key_name, encoded_signature) = rest
            .split_once(' ')
            .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
        if key_name.is_empty()
            || key_name.chars().any(char::is_whitespace)
            || key_name.contains('+')
        {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        let signature = decode_base64_canonical(encoded_signature)
            .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
        let key_bytes = signature
            .get(..4)
            .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
        let mut key_id = [0u8; 4];
        key_id.copy_from_slice(key_bytes);
        if !signature_identities.insert((key_name.as_bytes().to_vec(), key_id)) {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
        signature_count = signature_count.saturating_add(1);
    }
    if signature_count == 0 {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }

    let note_text = std::str::from_utf8(note_text_bytes)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let mut lines = Vec::new();
    for line in note_text.split_inclusive('\n') {
        lines.push(line.strip_suffix('\n').unwrap_or(line));
    }
    if lines.len() < 3 {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let origin_line = *lines
        .first()
        .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    if origin_line.is_empty() {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let size_line = *lines
        .get(1)
        .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    let tree_size =
        parse_decimal_u64(size_line).ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    let root_line = *lines
        .get(2)
        .ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    let root_bytes =
        decode_base64_canonical(root_line).ok_or(ProtectedEvidenceError::MalformedEvidence)?;
    if root_bytes.len() != 32 {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&root_bytes);
    for ext in lines.iter().skip(3) {
        if ext.is_empty() {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
    }

    Ok(ParsedWitnessNote {
        note_text: note_text_bytes.to_vec(),
        digest32: sha256(note_text_bytes),
        origin: origin_line.as_bytes().to_vec(),
        tree_size,
        root,
        signature_count,
    })
}

/// Cryptographic verifier boundary for `PolicyRelease` packages.
pub trait PolicyReleaseSignatureVerifier: fmt::Debug {
    /// Returns true exactly when `signature` verifies over exact `payload` under `header`.
    fn verify_policy_release_signature(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// Cryptographic verifier boundary for C2SP signed publication notes.
pub trait WitnessNoteVerifier: fmt::Debug {
    /// Verifies signature lines in `signed_note` over exact `note_text`, returning
    /// the distinct verified signer key names. Returns `None` on malformed or invalid signatures.
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>>;
}

/// Cryptographic verifier boundary for strict-witness items.
pub trait StrictItemVerifier: fmt::Debug {
    /// Verifies that `items` structurally and cryptographically attest every head in
    /// `expected_strict_heads` with at least `roster.q` distinct operators from `roster`.
    fn verify_strict_items(
        &self,
        items: &[Vec<u8>],
        roster: &Roster,
        expected_strict_heads: &[TypedId],
        note: &ParsedWitnessNote,
        origin: &[u8],
    ) -> bool;
}

/// Bundle of sans-I/O cryptographic verifiers injected into witness replay.
pub struct WitnessReplayVerifiers<'a> {
    /// Policy-release signature verifier.
    pub policy_release: &'a dyn PolicyReleaseSignatureVerifier,
    /// Roster-transition signature and evidence verifier.
    pub transition: &'a dyn RosterTransitionVerifier,
    /// C2SP signed publication note verifier.
    pub notes: &'a dyn WitnessNoteVerifier,
    /// Strict native-head witness item verifier.
    pub strict_items: &'a dyn StrictItemVerifier,
}

impl fmt::Debug for WitnessReplayVerifiers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WitnessReplayVerifiers")
            .field("policy_release", &self.policy_release)
            .field("notes", &self.notes)
            .field("strict_items", &self.strict_items)
            .finish_non_exhaustive()
    }
}

/// Complete sans-I/O trust-anchor and cryptographic-verifier context for v2 witness replay.
#[derive(Debug)]
pub struct WitnessReplayContext<'a> {
    /// Independently pinned witness trust anchors.
    pub anchors: &'a WitnessTrustAnchors,
    /// Injected cryptographic verifier callbacks.
    pub verifiers: WitnessReplayVerifiers<'a>,
}

/// Type alias for an optional custom signature-verification callback `(alg, pk, payload, sig) -> bool`.
pub type CustomSignatureVerifier<'a> =
    dyn Fn(&[u8], &[u8], &[u8], &[u8]) -> bool + Send + Sync + 'a;

/// Built-in `aws-lc-rs` cryptographic verifier implementation for protected v2 witness replay.
pub struct AwsLcWitnessVerifiers<'a> {
    anchors: &'a WitnessTrustAnchors,
    custom_sig: Option<&'a CustomSignatureVerifier<'a>>,
}

impl fmt::Debug for AwsLcWitnessVerifiers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsLcWitnessVerifiers")
            .field("anchors", &self.anchors)
            .field("has_custom_sig", &self.custom_sig.is_some())
            .finish()
    }
}

fn verify_aws_lc_signing_signature(
    algorithm: &[u8],
    public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> bool {
    if algorithm == ALG_STRICT {
        if public_key.len() != ML_DSA_87_PUBLIC_KEY_LEN
            || signature.len() != ML_DSA_87_SIGNATURE_LEN
        {
            return false;
        }
        UnparsedPublicKey::new(&ML_DSA_87, public_key)
            .verify(payload, signature)
            .is_ok()
    } else if algorithm == ALG_COMPOSITE_INTERIM {
        let Some((ml_pk, ec_pk)) = public_key.split_at_checked(ML_DSA_87_PUBLIC_KEY_LEN) else {
            return false;
        };
        let Some((ml_sig, ec_sig)) = signature.split_at_checked(ML_DSA_87_SIGNATURE_LEN) else {
            return false;
        };
        if ec_sig.is_empty() {
            return false;
        }
        let Ok(parsed_ec) = ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ec_pk) else {
            return false;
        };
        UnparsedPublicKey::new(&ML_DSA_87, ml_pk)
            .verify(payload, ml_sig)
            .is_ok()
            && parsed_ec.verify_sig(payload, ec_sig).is_ok()
    } else {
        false
    }
}

impl<'a> AwsLcWitnessVerifiers<'a> {
    /// Creates a verifier backed by `aws-lc-rs` and `anchors`.
    pub fn new(anchors: &'a WitnessTrustAnchors) -> Self {
        Self {
            anchors,
            custom_sig: None,
        }
    }

    /// Attaches a custom signature verifier (for example, RFC 10073 composite verification).
    pub fn with_signature_verifier(mut self, verifier: &'a CustomSignatureVerifier<'a>) -> Self {
        self.custom_sig = Some(verifier);
        self
    }

    /// Builds a [`WitnessReplayContext`] borrowing this verifier and its anchors.
    pub fn context(&'a self) -> WitnessReplayContext<'a> {
        WitnessReplayContext {
            anchors: self.anchors,
            verifiers: WitnessReplayVerifiers {
                policy_release: self,
                transition: self,
                notes: self,
                strict_items: self,
            },
        }
    }

    fn verify_pinned_publisher(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        if header.algorithm != signature_algorithm {
            return false;
        }
        let Some(pinned) = self.anchors.find_policy_publisher_key(header) else {
            return false;
        };
        if let Some(custom) = self.custom_sig {
            custom(signature_algorithm, &pinned.public_key, payload, signature)
        } else {
            verify_aws_lc_signing_signature(
                signature_algorithm,
                &pinned.public_key,
                payload,
                signature,
            )
        }
    }
}

impl PolicyReleaseSignatureVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_policy_release_signature(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        self.verify_pinned_publisher(header, payload, signature_algorithm, signature)
    }
}

impl WitnessNoteVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_note_signers(&self, note_text: &[u8], signed_note: &[u8]) -> Option<Vec<Vec<u8>>> {
        let separator = last_blank_line_separator(signed_note)?;
        let sig_bytes = signed_note.get(separator.saturating_add(2)..)?;
        let text = std::str::from_utf8(sig_bytes).ok()?;
        let mut verified = Vec::new();
        for line in text.split_inclusive('\n') {
            let line = line.strip_suffix('\n')?;
            let rest = line.strip_prefix("— ")?;
            let (label, b64_sig) = rest.split_once(' ')?;
            let raw = decode_base64_canonical(b64_sig)?;
            let sig = raw.get(4..)?;
            let Some(pinned) = self.anchors.note_keys.get(label.as_bytes()) else {
                // Unknown signature lines are ignored per C2SP note rules.
                continue;
            };
            let ok = match pinned.algorithm {
                NoteKeyAlg::Ed25519 => {
                    sig.len() == ED25519_SIGNATURE_LEN
                        && UnparsedPublicKey::new(&ED25519, &pinned.public_key)
                            .verify(note_text, sig)
                            .is_ok()
                }
                NoteKeyAlg::MlDsa87 => {
                    sig.len() == ML_DSA_87_SIGNATURE_LEN
                        && UnparsedPublicKey::new(&ML_DSA_87, &pinned.public_key)
                            .verify(note_text, sig)
                            .is_ok()
                }
            };
            if !ok {
                return None;
            }
            verified.push(label.as_bytes().to_vec());
        }
        Some(verified)
    }
}

impl RosterTransitionVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_transition_signature(
        &self,
        header: &SignedHeader,
        payload: &[u8],
        signature_algorithm: &[u8],
        signature: &[u8],
    ) -> bool {
        self.verify_pinned_publisher(header, payload, signature_algorithm, signature)
    }

    fn authority_facts(
        &self,
        transition: &RosterTransition,
        evidence: &[u8],
    ) -> Option<PriorAuthorityFacts> {
        if sha384(evidence) != transition.last_old_receipt {
            return None;
        }
        let receipt = HostedWitnessReceipt::decode_vec(evidence).ok()?;
        if receipt.roster.epoch != transition.from_epoch
            || receipt.roster.digest != transition.from_roster
            || receipt.policy.digest != transition.prior_policy_digest
            || receipt.publication.origin != transition.origin
            || receipt.publication.tree_size != transition.last_old_size
        {
            return None;
        }
        let note = parse_publication_note(&receipt.signed_note).ok()?;
        if note.origin != receipt.publication.origin
            || note.tree_size != receipt.publication.tree_size
            || note.root.as_slice() != receipt.publication.tree_root.as_slice()
        {
            return None;
        }
        let signers = self.verify_note_signers(&note.note_text, &receipt.signed_note)?;
        if !signers
            .iter()
            .any(|key| key == &self.anchors.witness_publisher_note_key)
        {
            return None;
        }
        let repository = transition.ctx.repo?;
        Some(PriorAuthorityFacts {
            scope: RosterEpochScope {
                authority_domain: transition.ctx.domain,
                journal: transition.ctx.journal,
                repository,
                team: transition.team,
                target: transition.target.clone(),
                publication_log: transition.publication_log,
                origin: transition.origin.clone(),
            },
            policy: RosterPolicyPin {
                policy_id: receipt.policy.policy_id,
                digest: receipt.policy.digest,
                epoch: receipt.policy.epoch,
            },
            from_epoch: transition.from_epoch,
            from_roster: transition.from_roster,
            previous_transition: transition.previous_transition,
            cut: RosterTransitionCut {
                last_old_size: transition.last_old_size,
                last_old_root: transition.last_old_root.clone(),
                last_old_receipt: transition.last_old_receipt,
            },
            signer_key_ids: transition.header.key_ids.clone(),
        })
    }

    fn policy_commit_facts(
        &self,
        transition: &RosterTransition,
        transition_id: &[u8; 48],
        evidence: &[u8],
    ) -> Option<PolicyCommitFacts> {
        let facts = decode_policy_release_facts(evidence).ok()?;
        if !self.verify_policy_release_signature(
            &facts.header,
            &facts.payload_bytes,
            &facts.signature_algorithm,
            &facts.signature,
        ) {
            return None;
        }
        let repository: [u8; 16] = facts.repository.as_slice().try_into().ok()?;
        if facts.transition_id != *transition_id
            || facts.roster_digest != transition.to_roster
            || facts.predecessor_policy_digest != transition.prior_policy_digest
            || facts.effective_cut != transition.last_old_size
            || facts.epoch != transition.to_epoch
        {
            return None;
        }
        Some(PolicyCommitFacts {
            scope: RosterEpochScope {
                authority_domain: facts.domain,
                journal: facts.journal,
                repository,
                team: facts.team,
                target: facts.target,
                publication_log: facts.target_log,
                origin: transition.origin.clone(),
            },
            prior_policy: RosterPolicyPin {
                policy_id: facts.policy_id,
                digest: facts.predecessor_policy_digest,
                epoch: transition.from_epoch,
            },
            successor_policy: RosterPolicyPin {
                policy_id: facts.policy_id,
                digest: facts.policy_digest,
                epoch: facts.epoch,
            },
            transition_id: facts.transition_id,
            to_roster: facts.roster_digest,
            cut: RosterTransitionCut {
                last_old_size: facts.effective_cut,
                last_old_root: transition.last_old_root.clone(),
                last_old_receipt: transition.last_old_receipt,
            },
        })
    }
}

struct DecodedStrictItem {
    header: SignedHeader,
    operator: [u8; 16],
    roster_epoch: u64,
    native_head_payload: TypedId,
    origin: Vec<u8>,
    note_body_digest: Vec<u8>,
}

fn decode_strict_item_statement(payload: &[u8]) -> Option<DecodedStrictItem> {
    if payload.len() > MAX_RECORD_BYTES {
        return None;
    }
    let mut r = Reader::new(payload);
    r.tag(STRICT_WITNESS_TAG).ok()?;
    let header = r.signed_header().ok()?;
    if header.profile != Profile::Strict
        || header.algorithm != ALG_STRICT
        || header.key_ids.len() != 1
    {
        return None;
    }
    let operator = r.d().ok()?;
    let roster_epoch = r.u64().ok()?;
    let _domain = r.d().ok()?;
    let _log = r.d().ok()?;
    let kind = r.u64().ok()?;
    if !(1..=4).contains(&kind) {
        return None;
    }
    let _size = r.u64().ok()?;
    let _native_root = r.id().ok()?;
    let _cut_size = r.u64().ok()?;
    let _cut_root = r.id().ok()?;
    let native_head_payload = r.id().ok()?;
    let origin = r.b().ok()?.bytes.to_vec();
    let _publication_position = r.u64().ok()?;
    let note_body_digest = r.b().ok()?.bytes.to_vec();
    r.finish().ok()?;
    Some(DecodedStrictItem {
        header,
        operator,
        roster_epoch,
        native_head_payload,
        origin,
        note_body_digest,
    })
}

fn parse_strict_typed_pk(typed_pk: &[u8]) -> Option<([u8; 48], Vec<u8>)> {
    let mut r = Reader::new(typed_pk);
    let alg = r.b().ok()?.bytes;
    let public = r.b().ok()?.bytes;
    r.finish().ok()?;
    if alg != ALG_STRICT || public.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return None;
    }
    let key_id = component_key_id(ALG_STRICT, public).ok()?;
    Some((key_id, public.to_vec()))
}

impl StrictItemVerifier for AwsLcWitnessVerifiers<'_> {
    fn verify_strict_items(
        &self,
        items: &[Vec<u8>],
        roster: &Roster,
        expected_strict_heads: &[TypedId],
        note: &ParsedWitnessNote,
        origin: &[u8],
    ) -> bool {
        if items.is_empty() || expected_strict_heads.is_empty() {
            return false;
        }
        let note_digest_sha384 = sha384(&note.note_text);
        let expected_set: BTreeSet<&TypedId> = expected_strict_heads.iter().collect();
        let mut by_head: BTreeMap<TypedId, BTreeSet<[u8; 16]>> = BTreeMap::new();
        let mut used = BTreeSet::new();
        for item in items {
            if !used.insert(item.as_slice()) {
                return false;
            }
            let mut outer = Reader::new(item);
            let Ok(payload) = outer.b() else {
                return false;
            };
            let Ok(sig_alg) = outer.b() else {
                return false;
            };
            let Ok(signature) = outer.b() else {
                return false;
            };
            if outer.finish().is_err() || sig_alg.bytes != ALG_STRICT {
                return false;
            }
            let Some(decoded) = decode_strict_item_statement(payload.bytes) else {
                return false;
            };
            if decoded.roster_epoch != roster.epoch || decoded.origin != origin {
                return false;
            }
            if decoded.note_body_digest.as_slice() != note.digest32.as_slice()
                && decoded.note_body_digest.as_slice() != note_digest_sha384.as_slice()
            {
                return false;
            }
            if !expected_set.contains(&decoded.native_head_payload) {
                return false;
            }
            let Some(operator) = roster.operators.iter().find(|op| op.id == decoded.operator)
            else {
                return false;
            };
            let Some(strict_pk_bytes) = operator.strict_pk.as_deref() else {
                return false;
            };
            let Some((expected_key_id, raw_pk)) = parse_strict_typed_pk(strict_pk_bytes) else {
                return false;
            };
            if decoded.header.key_ids.first() != Some(&expected_key_id) {
                return false;
            }
            if !verify_aws_lc_signing_signature(ALG_STRICT, &raw_pk, payload.bytes, signature.bytes)
            {
                return false;
            }
            if !by_head
                .entry(decoded.native_head_payload)
                .or_default()
                .insert(decoded.operator)
            {
                return false;
            }
        }
        expected_strict_heads.iter().all(|head| {
            by_head
                .get(head)
                .is_some_and(|ops| u64::try_from(ops.len()).unwrap_or(u64::MAX) >= roster.q)
        })
    }
}

/// Facts decoded from a canonical policy-release package, including the exact
/// signed payload, header, signature algorithm, signature bytes, and scope pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReleaseFacts {
    /// Exact canonical signed payload bytes.
    pub payload_bytes: Vec<u8>,
    /// Decoded signed header (profile, algorithm, component Key_IDs).
    pub header: SignedHeader,
    /// Outer signature algorithm identifier.
    pub signature_algorithm: Vec<u8>,
    /// Outer signature bytes.
    pub signature: Vec<u8>,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal.
    pub journal: [u8; 16],
    /// Repository identifier bytes.
    pub repository: Vec<u8>,
    /// Target publication log identifier.
    pub target_log: [u8; 16],
    /// Hosted team identifier.
    pub team: [u8; 16],
    /// Target name bytes.
    pub target: Vec<u8>,
    /// Stable policy identifier.
    pub policy_id: [u8; 48],
    /// Canonical policy digest.
    pub policy_digest: [u8; 48],
    /// Policy epoch.
    pub epoch: u64,
    /// Policy version.
    pub version: u64,
    /// Predecessor policy digest, zero at genesis.
    pub predecessor_policy_digest: [u8; 48],
    /// Authorized transition ID, zero at genesis.
    pub transition_id: [u8; 48],
    /// Roster digest selected by this release.
    pub roster_digest: [u8; 48],
    /// Effective publication cut tree size.
    pub effective_cut: u64,
}

fn read_record_k(reader: &mut Reader<'_>) -> Result<[u8; 48], ProtectedEvidenceError> {
    reader
        .k()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

fn read_record_u64(reader: &mut Reader<'_>) -> Result<u64, ProtectedEvidenceError> {
    reader
        .u64()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

fn read_record_bytes(reader: &mut Reader<'_>) -> Result<Vec<u8>, ProtectedEvidenceError> {
    Ok(reader
        .b()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec())
}

fn read_record_d(reader: &mut Reader<'_>) -> Result<[u8; 16], ProtectedEvidenceError> {
    reader
        .d()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)
}

/// Decodes the semantic pins and signature envelope of a canonical policy-release package.
pub fn decode_policy_release_facts(
    package: &[u8],
) -> Result<PolicyReleaseFacts, ProtectedEvidenceError> {
    let mut outer = Reader::new(package);
    let payload_bytes = outer
        .b_max(MAX_RECORD_BYTES)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec();
    let signature_algorithm = outer
        .b_max(MAX_SIG_ALG_BYTES)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec();
    let signature = outer
        .b_max(MAX_SIGNATURE_BYTES)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?
        .bytes
        .to_vec();
    outer
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if signature_algorithm.is_empty() || signature.is_empty() {
        return Err(ProtectedEvidenceError::MalformedEvidence);
    }

    let mut reader = Reader::new(&payload_bytes);
    reader
        .tag(POLICY_RELEASE_TAG)
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    let header = reader
        .signed_header()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if header.algorithm != signature_algorithm {
        return Err(ProtectedEvidenceError::InvalidSignature);
    }
    let domain = read_record_d(&mut reader)?;
    let journal = read_record_d(&mut reader)?;
    let repository = read_record_bytes(&mut reader)?;
    let target_log = read_record_d(&mut reader)?;
    let ctx_epoch = read_record_u64(&mut reader)?;
    let team = read_record_d(&mut reader)?;
    let target = read_record_bytes(&mut reader)?;
    let policy_id = read_record_k(&mut reader)?;
    let policy_digest = read_record_k(&mut reader)?;
    let epoch = read_record_u64(&mut reader)?;
    let version = read_record_u64(&mut reader)?;
    let predecessor_policy_digest = read_record_k(&mut reader)?;
    let policy_bytes = read_record_bytes(&mut reader)?;
    let transition_id = read_record_k(&mut reader)?;
    let roster_digest = read_record_k(&mut reader)?;
    let effective_cut = read_record_u64(&mut reader)?;
    reader
        .finish()
        .map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    if ctx_epoch != epoch || epoch.checked_add(1) != Some(version) {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    let canonical = crate::change_proof::canonical_policy_digest(&policy_bytes);
    if canonical != policy_digest {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    Ok(PolicyReleaseFacts {
        payload_bytes,
        header,
        signature_algorithm,
        signature,
        domain,
        journal,
        repository,
        target_log,
        team,
        target,
        policy_id,
        policy_digest,
        epoch,
        version,
        predecessor_policy_digest,
        transition_id,
        roster_digest,
        effective_cut,
    })
}

/// Replayed, locally complete witness evidence facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedWitnessEvidence {
    /// Active roster epoch.
    pub epoch: u64,
    /// Required distinct operators.
    pub quorum: u64,
    /// Counted distinct operators in the receipt.
    pub counted_operators: u64,
    /// Exact active policy digest.
    pub policy_digest: [u8; 48],
    /// Exact active roster digest.
    pub roster_digest: [u8; 48],
    /// Exact transition ID.
    pub transition_id: [u8; 48],
}

fn verify_signed_note_against_roster(
    signed_note: &[u8],
    expected_origin: &[u8],
    expected_tree_size: u64,
    expected_tree_root: &[u8],
    roster: &Roster,
    anchors: &WitnessTrustAnchors,
    notes: &dyn WitnessNoteVerifier,
) -> Result<(ParsedWitnessNote, BTreeSet<[u8; 16]>), ProtectedEvidenceError> {
    let note = parse_publication_note(signed_note)?;
    if note.origin != expected_origin
        || note.tree_size != expected_tree_size
        || note.root.as_slice() != expected_tree_root
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    let Some(verified_keys) = notes.verify_note_signers(&note.note_text, signed_note) else {
        return Err(ProtectedEvidenceError::InvalidSignature);
    };
    let mut seen_keys = BTreeSet::new();
    for key in verified_keys {
        if !seen_keys.insert(key.clone()) {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
        let known = key == anchors.witness_publisher_note_key
            || roster
                .operators
                .iter()
                .any(|operator| operator.note_keys.iter().any(|pinned| pinned == &key));
        if !known {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
    }
    if !seen_keys.contains(&anchors.witness_publisher_note_key) {
        return Err(ProtectedEvidenceError::InvalidSignature);
    }
    let mut verified_operators = BTreeSet::new();
    for operator in &roster.operators {
        if operator
            .note_keys
            .iter()
            .all(|pinned| seen_keys.contains(pinned))
        {
            verified_operators.insert(operator.id);
        }
    }
    if u64::try_from(verified_operators.len()).unwrap_or(u64::MAX) < roster.q {
        return Err(ProtectedEvidenceError::QuorumMismatch);
    }
    Ok((note, verified_operators))
}

/// Replays the descriptor closure against exact objects and cryptographically
/// verifies every policy release, roster transition, witness receipt note,
/// anchor, checkpoint, and strict-witness item against `context`.
pub fn replay_witness_evidence(
    descriptor: &WitnessEvidenceDescriptor,
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    strict_native_heads: bool,
    context: &WitnessReplayContext<'_>,
) -> Result<ReplayedWitnessEvidence, ProtectedEvidenceError> {
    let anchors = context.anchors;
    let verifiers = &context.verifiers;
    anchors.validate()?;

    let resolved = descriptor.resolve(objects)?;

    for (kind, minimum) in [
        (EvidenceKind::Anchor, 1usize),
        (
            EvidenceKind::PolicyChain,
            usize::try_from(descriptor.epoch.saturating_add(1)).unwrap_or(usize::MAX),
        ),
        (
            EvidenceKind::Roster,
            usize::try_from(descriptor.epoch.saturating_add(1)).unwrap_or(usize::MAX),
        ),
        (
            EvidenceKind::Transition,
            usize::try_from(descriptor.epoch).unwrap_or(usize::MAX),
        ),
        (EvidenceKind::Request, 1),
        (EvidenceKind::Receipt, 1),
        (EvidenceKind::Checkpoint, 1),
        (EvidenceKind::GitMapping, 1),
        (EvidenceKind::LiveCheck, 1),
        (
            EvidenceKind::ChainLink,
            usize::try_from(descriptor.epoch).unwrap_or(usize::MAX),
        ),
    ] {
        if descriptor.entries(kind).len() != minimum {
            return Err(ProtectedEvidenceError::MissingEvidence);
        }
    }
    if strict_native_heads && descriptor.entries(EvidenceKind::StrictItem).is_empty() {
        return Err(ProtectedEvidenceError::MissingEvidence);
    }
    for kind in [
        EvidenceKind::Checkpoint,
        EvidenceKind::StrictItem,
        EvidenceKind::GitMapping,
        EvidenceKind::LiveCheck,
        EvidenceKind::Anchor,
    ] {
        if descriptor.entries(kind).iter().any(|entry| {
            resolved
                .get(&(entry.kind.as_u64(), entry.index))
                .is_some_and(Vec::is_empty)
        }) {
            return Err(ProtectedEvidenceError::MalformedEvidence);
        }
    }

    // 1. Validate pinned Anchor evidence.
    let anchor_bytes = required_one(&resolved, EvidenceKind::Anchor, 0)?;
    if sha384(&anchor_bytes) != anchors.anchor_digest {
        return Err(ProtectedEvidenceError::UntrustedAnchor);
    }

    let policy_releases = series(&resolved, EvidenceKind::PolicyChain);
    let rosters = series(&resolved, EvidenceKind::Roster);
    let transitions = series(&resolved, EvidenceKind::Transition);
    let chain_links = series(&resolved, EvidenceKind::ChainLink);

    // 2. Decode and cryptographically verify every PolicyRelease in the chain.
    let mut previous_policy_digest = GENESIS_TRANSITION_ID;
    let mut policy_facts = Vec::with_capacity(policy_releases.len());
    for (index, package) in policy_releases.iter().enumerate() {
        let facts = decode_policy_release_facts(package)?;
        facts
            .header
            .admit(&anchors.profiles)
            .map_err(|_| ProtectedEvidenceError::InvalidSignature)?;
        if anchors.find_policy_publisher_key(&facts.header).is_none() {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
        if !verifiers.policy_release.verify_policy_release_signature(
            &facts.header,
            &facts.payload_bytes,
            &facts.signature_algorithm,
            &facts.signature,
        ) {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
        let epoch = u64::try_from(index).unwrap_or(u64::MAX);
        if facts.epoch != epoch
            || facts.epoch > descriptor.epoch
            || facts.predecessor_policy_digest != previous_policy_digest
        {
            return Err(ProtectedEvidenceError::PolicyChainMismatch);
        }
        if let Some(genesis_policy) = policy_facts.first() {
            let genesis_policy: &PolicyReleaseFacts = genesis_policy;
            if facts.domain != genesis_policy.domain
                || facts.journal != genesis_policy.journal
                || facts.repository != genesis_policy.repository
                || facts.target_log != genesis_policy.target_log
                || facts.team != genesis_policy.team
                || facts.target != genesis_policy.target
                || facts.policy_id != genesis_policy.policy_id
            {
                return Err(ProtectedEvidenceError::PolicyChainMismatch);
            }
        }
        previous_policy_digest = facts.policy_digest;
        if epoch == descriptor.epoch
            && (facts.policy_digest != descriptor.policy_digest
                || facts.roster_digest != descriptor.roster_digest
                || facts.transition_id != descriptor.transition_id)
        {
            return Err(ProtectedEvidenceError::PolicyChainMismatch);
        }
        policy_facts.push(facts);
    }

    // 3. Pin genesis roster and verify epoch-0 via VerifiedRosterEpoch::genesis,
    //    then replay every transition via VerifiedRosterEpoch::verify_transition.
    let genesis_roster_bytes = rosters
        .first()
        .ok_or(ProtectedEvidenceError::MissingEvidence)?;
    if sha384(genesis_roster_bytes) != anchors.genesis_roster_digest {
        return Err(ProtectedEvidenceError::UntrustedAnchor);
    }
    let genesis_policy = policy_facts
        .first()
        .ok_or(ProtectedEvidenceError::MissingEvidence)?;
    let genesis_repo: [u8; 16] = genesis_policy
        .repository
        .as_slice()
        .try_into()
        .map_err(|_| ProtectedEvidenceError::PolicyChainMismatch)?;
    let decoded_genesis_roster = Roster::decode(genesis_roster_bytes).map_err(record_error)?;
    let genesis_pins = RosterScopePins {
        profiles: anchors.profiles.clone(),
        authority_domain: genesis_policy.domain,
        journal: genesis_policy.journal,
        repository: genesis_repo,
        team: genesis_policy.team,
        target: &genesis_policy.target,
        publication_log: genesis_policy.target_log,
        origin: &decoded_genesis_roster.origin,
        policy: RosterPolicyPin {
            policy_id: genesis_policy.policy_id,
            digest: genesis_policy.policy_digest,
            epoch: genesis_policy.epoch,
        },
        policy_signer_key_ids: &genesis_policy.header.key_ids,
        witness_publisher_note_key: &anchors.witness_publisher_note_key,
    };
    let mut verified_epochs = Vec::with_capacity(rosters.len());
    let mut current_epoch = VerifiedRosterEpoch::genesis(genesis_roster_bytes, &genesis_pins)
        .map_err(|_| ProtectedEvidenceError::TransitionMismatch)?;
    if genesis_policy.roster_digest != current_epoch.roster_digest()
        || genesis_policy.transition_id != GENESIS_TRANSITION_ID
    {
        return Err(ProtectedEvidenceError::PolicyChainMismatch);
    }
    verified_epochs.push(current_epoch.clone());

    for (index, package_bytes) in transitions.iter().enumerate() {
        let prior_policy = policy_facts
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let next_policy = policy_facts
            .get(index.saturating_add(1))
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let to_roster = rosters
            .get(index.saturating_add(1))
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let prev_receipt = chain_links
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        let step_pins = RosterScopePins {
            profiles: anchors.profiles.clone(),
            authority_domain: prior_policy.domain,
            journal: prior_policy.journal,
            repository: genesis_repo,
            team: prior_policy.team,
            target: &prior_policy.target,
            publication_log: prior_policy.target_log,
            origin: current_epoch.scope().origin.as_slice(),
            policy: RosterPolicyPin {
                policy_id: prior_policy.policy_id,
                digest: prior_policy.policy_digest,
                epoch: prior_policy.epoch,
            },
            policy_signer_key_ids: &next_policy.header.key_ids,
            witness_publisher_note_key: &anchors.witness_publisher_note_key,
        };
        current_epoch = current_epoch
            .verify_transition(package_bytes, &step_pins, verifiers.transition)
            .map_err(|error| {
                if error.field == "S.signature" {
                    ProtectedEvidenceError::InvalidSignature
                } else {
                    ProtectedEvidenceError::TransitionMismatch
                }
            })?;
        if current_epoch.roster_bytes() != to_roster.as_slice()
            || current_epoch.roster_digest() != sha384(to_roster)
            || current_epoch.roster_digest() != next_policy.roster_digest
            || current_epoch.transition_id() != next_policy.transition_id
        {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        let Some(cut) = current_epoch.cut() else {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        };
        if cut.last_old_receipt != sha384(prev_receipt) {
            return Err(ProtectedEvidenceError::TransitionMismatch);
        }
        verified_epochs.push(current_epoch.clone());
    }
    if current_epoch.roster_digest() != descriptor.roster_digest
        || current_epoch.transition_id() != descriptor.transition_id
    {
        return Err(ProtectedEvidenceError::TransitionMismatch);
    }
    let active_roster = current_epoch.roster();

    // 4. Verify active Request and Receipt bindings + cryptographic signed_note quorum.
    let request_bytes = required_one(&resolved, EvidenceKind::Request, 0)?;
    let receipt_bytes = required_one(&resolved, EvidenceKind::Receipt, 0)?;
    if sha384(&request_bytes) != descriptor.request_digest
        || sha384(&receipt_bytes) != descriptor.receipt_digest
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    let request = HostedWitnessRequest::decode_vec(&request_bytes).map_err(record_error)?;
    let receipt = HostedWitnessReceipt::decode_vec(&receipt_bytes).map_err(record_error)?;
    if receipt.request_digest != descriptor.request_digest
        || request.policy.digest != descriptor.policy_digest
        || request.roster.digest != descriptor.roster_digest
        || request.roster.epoch != descriptor.epoch
        || receipt.policy != request.policy
        || receipt.roster != request.roster
        || receipt.publication != request.publication
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    if receipt.roster.q != active_roster.q
        || receipt.roster.f != active_roster.f
        || receipt.roster.operators
            != active_roster
                .operators
                .iter()
                .map(|operator| operator.id)
                .collect::<BTreeSet<_>>()
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    if current_epoch.continuity_floor() != 0
        && receipt.publication.tree_size <= current_epoch.continuity_floor()
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }

    let (active_note, verified_operators) = verify_signed_note_against_roster(
        &receipt.signed_note,
        &receipt.publication.origin,
        receipt.publication.tree_size,
        &receipt.publication.tree_root,
        active_roster,
        anchors,
        verifiers.notes,
    )?;
    let counted = u64::try_from(receipt.operators.len()).unwrap_or(u64::MAX);
    if counted < active_roster.q
        || !receipt
            .operators
            .iter()
            .all(|operator| verified_operators.contains(operator))
    {
        return Err(ProtectedEvidenceError::QuorumMismatch);
    }

    // 5. Verify chain-link receipts and their cryptographic signed_note quorums.
    let expected_immediate = chain_links.last().map(std::slice::from_ref).unwrap_or(&[]);
    if receipt.chain_link_evidence != chain_links
        && receipt.chain_link_evidence.as_slice() != expected_immediate
    {
        return Err(ProtectedEvidenceError::WitnessMismatch);
    }
    for (index, link) in chain_links.iter().enumerate() {
        let previous = HostedWitnessReceipt::decode_vec(link).map_err(record_error)?;
        let link_epoch = verified_epochs
            .get(index)
            .ok_or(ProtectedEvidenceError::MissingEvidence)?;
        if previous.roster.epoch != index as u64
            || previous.policy.epoch != index as u64
            || previous.roster.digest != link_epoch.roster_digest()
        {
            return Err(ProtectedEvidenceError::WitnessMismatch);
        }
        let (_, link_verified_ops) = verify_signed_note_against_roster(
            &previous.signed_note,
            &previous.publication.origin,
            previous.publication.tree_size,
            &previous.publication.tree_root,
            link_epoch.roster(),
            anchors,
            verifiers.notes,
        )?;
        if u64::try_from(previous.operators.len()).unwrap_or(u64::MAX) < link_epoch.roster().q
            || !previous
                .operators
                .iter()
                .all(|operator| link_verified_ops.contains(operator))
        {
            return Err(ProtectedEvidenceError::QuorumMismatch);
        }
    }

    // 6. Validate Checkpoint structurally and cryptographically against active_roster.
    let checkpoint_bytes = required_one(&resolved, EvidenceKind::Checkpoint, 0)?;
    let _ = verify_signed_note_against_roster(
        &checkpoint_bytes,
        &receipt.publication.origin,
        receipt.publication.tree_size,
        &receipt.publication.tree_root,
        active_roster,
        anchors,
        verifiers.notes,
    )?;

    // 7. Validate StrictItem evidence structurally and cryptographically when required.
    let descriptor_strict_items = series(&resolved, EvidenceKind::StrictItem);
    if strict_native_heads {
        if descriptor_strict_items.is_empty()
            || descriptor_strict_items != receipt.strict_items
            || receipt.publication.strict_heads.is_empty()
        {
            return Err(ProtectedEvidenceError::WitnessMismatch);
        }
        if !verifiers.strict_items.verify_strict_items(
            &receipt.strict_items,
            active_roster,
            &receipt.publication.strict_heads,
            &active_note,
            &receipt.publication.origin,
        ) {
            return Err(ProtectedEvidenceError::InvalidSignature);
        }
    }

    Ok(ReplayedWitnessEvidence {
        epoch: descriptor.epoch,
        quorum: active_roster.q,
        counted_operators: counted,
        policy_digest: descriptor.policy_digest,
        roster_digest: descriptor.roster_digest,
        transition_id: descriptor.transition_id,
    })
}

/// Parses and replays exact descriptor bytes in one bounded operation.
pub fn verify_witness_evidence(
    descriptor_bytes: &[u8],
    objects: &BTreeMap<Vec<u8>, Vec<u8>>,
    strict_native_heads: bool,
    context: &WitnessReplayContext<'_>,
) -> Result<ReplayedWitnessEvidence, ProtectedEvidenceError> {
    let descriptor = WitnessEvidenceDescriptor::decode(descriptor_bytes)?;
    replay_witness_evidence(&descriptor, objects, strict_native_heads, context)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
    use serde_json::Value;

    use super::*;
    use crate::change_proof::{
        canonical_policy_digest, decode as decode_pcc, encode as encode_pcc,
        evaluate_at_with_objects, evaluate_at_with_objects_and_witness, projected_envelope_digest,
        ProofVerdict, ProofVersion, RefusalCode,
    };
    use crate::hosted_witness::{WitnessPolicyPin, WitnessPublicationPin, WitnessRosterPin};
    use crate::rec_codec::{put_b, put_u64, Ctx, HashAlg, SignedHeader, TypedId};
    use crate::roster_transition::{RosterTransition, SignedTransitionPackage};
    use crate::signer_roster::{Operator, Roster};

    fn from_hex(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len() % 2, 0, "even hex length");
        (0..bytes.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(std::str::from_utf8(&bytes[i..i + 2]).unwrap(), 16).unwrap()
            })
            .collect()
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn sign_mldsa(pair: &PqdsaKeyPair, payload: &[u8]) -> Vec<u8> {
        let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_LEN];
        pair.sign(payload, &mut sig).expect("mldsa sign");
        sig
    }

    fn encode_typed_pk_strict(pk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_b(&mut out, ALG_STRICT).expect("alg");
        put_b(&mut out, pk).expect("pk");
        out
    }

    fn c2sp_key_hash_ed25519(name: &str, pk: &[u8]) -> [u8; 4] {
        let mut h = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        h.update(name.as_bytes());
        h.update(b"\n");
        h.update(&[0x01]);
        h.update(pk);
        let d = h.finish();
        let mut out = [0u8; 4];
        out.copy_from_slice(&d.as_ref()[..4]);
        out
    }

    fn sign_c2sp_note(
        origin: &str,
        tree_size: u64,
        tree_root: &[u8; 32],
        publisher_name: &str,
        publisher_key: &Ed25519KeyPair,
        witnesses: &[(&str, &Ed25519KeyPair)],
    ) -> Vec<u8> {
        let body = format!("{origin}\n{tree_size}\n{}\n", base64_encode(tree_root));
        let mut note = String::new();
        note.push_str(&body);
        note.push('\n');

        let pub_hash = c2sp_key_hash_ed25519(publisher_name, publisher_key.public_key().as_ref());
        let pub_sig = publisher_key.sign(body.as_bytes());
        let mut pub_payload = Vec::with_capacity(4 + pub_sig.as_ref().len());
        pub_payload.extend_from_slice(&pub_hash);
        pub_payload.extend_from_slice(pub_sig.as_ref());
        note.push_str(&format!(
            "\u{2014} {publisher_name} {}\n",
            base64_encode(&pub_payload)
        ));

        for (w_name, w_key) in witnesses {
            let w_hash = c2sp_key_hash_ed25519(w_name, w_key.public_key().as_ref());
            let w_sig = w_key.sign(body.as_bytes());
            let mut w_payload = Vec::with_capacity(4 + w_sig.as_ref().len());
            w_payload.extend_from_slice(&w_hash);
            w_payload.extend_from_slice(w_sig.as_ref());
            note.push_str(&format!(
                "\u{2014} {w_name} {}\n",
                base64_encode(&w_payload)
            ));
        }
        note.into_bytes()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_strict_item(
        origin: &str,
        domain: &[u8; 16],
        publication_log: &[u8; 16],
        tree_size: u64,
        strict_head: &TypedId,
        note_text: &[u8],
        operator_id: &[u8; 16],
        op_strict_pair: &PqdsaKeyPair,
        epoch: u64,
    ) -> Vec<u8> {
        let pub_bytes = op_strict_pair.public_key().as_ref();
        let key_id = component_key_id(ALG_STRICT, pub_bytes).expect("strict key id");
        let header = SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: vec![key_id],
            profile_offset: 0,
        };
        let note_digest = sha384(note_text);
        let mut payload = Vec::from(STRICT_WITNESS_TAG);
        header.encode(&mut payload).expect("header");
        put_b(&mut payload, operator_id).expect("operator");
        put_u64(&mut payload, epoch);
        put_b(&mut payload, domain).expect("domain");
        put_b(&mut payload, publication_log).expect("log");
        put_u64(&mut payload, 1);
        put_u64(&mut payload, tree_size);
        put_b(&mut payload, strict_head.alg.name()).expect("native root alg");
        put_b(&mut payload, &strict_head.digest).expect("native root digest");
        put_u64(&mut payload, tree_size);
        put_b(&mut payload, strict_head.alg.name()).expect("cut root alg");
        put_b(&mut payload, &strict_head.digest).expect("cut root digest");
        put_b(&mut payload, strict_head.alg.name()).expect("head alg");
        put_b(&mut payload, &strict_head.digest).expect("head digest");
        put_b(&mut payload, origin.as_bytes()).expect("origin");
        put_u64(&mut payload, tree_size);
        put_b(&mut payload, &note_digest).expect("note digest");

        let sig = sign_mldsa(op_strict_pair, &payload);
        let mut pkg = Vec::new();
        put_b(&mut pkg, &payload).expect("payload");
        put_b(&mut pkg, ALG_STRICT).expect("alg");
        put_b(&mut pkg, &sig).expect("sig");
        pkg
    }

    fn encode_signed_transition_package(
        payload: &[u8],
        sig_alg: &[u8],
        sig: &[u8],
        authority_evidence: &[u8],
        policy_commit_evidence: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        put_b(&mut out, payload).expect("payload");
        put_b(&mut out, sig_alg).expect("alg");
        put_b(&mut out, sig).expect("sig");
        put_b(&mut out, authority_evidence).expect("authority");
        put_b(&mut out, policy_commit_evidence).expect("policy commit");
        out
    }

    struct OperatorKeys {
        id: [u8; 16],
        note_name: String,
        note_key: Ed25519KeyPair,
        strict_key: PqdsaKeyPair,
        monitor_key: PqdsaKeyPair,
    }

    struct SignedEpochFixture {
        anchors: WitnessTrustAnchors,
        descriptors: Vec<WitnessEvidenceDescriptor>,
        objects: BTreeMap<Vec<u8>, Vec<u8>>,
        publisher_note_name: String,
        publisher_note_key: Ed25519KeyPair,
        operators: Vec<OperatorKeys>,
    }

    fn build_signed_fixture(strict_profile: bool) -> SignedEpochFixture {
        let policy_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("policy key");
        let policy_pk = policy_key.public_key().as_ref().to_vec();
        let policy_pinned =
            PinnedSigningKey::new(ALG_STRICT.to_vec(), policy_pk).expect("pinned policy key");
        let policy_key_ids = policy_pinned.component_key_ids.clone();

        let publisher_note_key =
            Ed25519KeyPair::from_seed_unchecked(&[0x11; 32]).expect("publisher note key");
        let publisher_note_name = "log.example.test".to_string();
        let mut note_keys = BTreeMap::new();
        note_keys.insert(
            publisher_note_name.as_bytes().to_vec(),
            PinnedNoteKey::ed25519(publisher_note_key.public_key().as_ref().to_vec())
                .expect("pinned publisher note key"),
        );

        let mut epoch_operators: Vec<Vec<OperatorKeys>> = Vec::new();
        for epoch in 0..3u8 {
            let mut ops = Vec::new();
            for idx in 0..3u8 {
                let mut id = [0u8; 16];
                id[0] = idx + 1;
                id[15] = 0xa0 + idx;
                let seed_byte = 0x20 + epoch * 16 + idx;
                let note_key =
                    Ed25519KeyPair::from_seed_unchecked(&[seed_byte; 32]).expect("op note key");
                let strict_key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op strict key");
                let monitor_key =
                    PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).expect("op monitor key");
                let note_name = format!("witness-{idx}-e{epoch}.example.test");
                note_keys.insert(
                    note_name.as_bytes().to_vec(),
                    PinnedNoteKey::ed25519(note_key.public_key().as_ref().to_vec())
                        .expect("pinned op note key"),
                );
                ops.push(OperatorKeys {
                    id,
                    note_name,
                    note_key,
                    strict_key,
                    monitor_key,
                });
            }
            epoch_operators.push(ops);
        }

        let domain = [0x01u8; 16];
        let journal = [0x02u8; 16];
        let repo = [0x03u8; 16];
        let target_log = [0x04u8; 16];
        let team = [0x05u8; 16];
        let target = b"refs/heads/main".to_vec();
        let publication_log = target_log;
        let origin = "example.test/log";
        let policy_id = sha384(b"test-policy-id");

        let make_roster = |epoch: u64, ops: &[&OperatorKeys]| -> Roster {
            let mut roster_ops: Vec<Operator> = ops
                .iter()
                .map(|op| Operator {
                    id: op.id,
                    note_keys: vec![op.note_name.as_bytes().to_vec()],
                    strict_pk: Some(encode_typed_pk_strict(op.strict_key.public_key().as_ref())),
                    monitor_pk: encode_typed_pk_strict(op.monitor_key.public_key().as_ref()),
                })
                .collect();
            roster_ops.sort_by_key(|o| o.id);
            Roster {
                log: publication_log,
                origin: origin.as_bytes().to_vec(),
                epoch,
                f: 0,
                q: 2,
                operators: roster_ops,
            }
        };

        let make_policy_release = |epoch: u64,
                                   prev_policy: [u8; 48],
                                   roster_digest: [u8; 48],
                                   transition_id: [u8; 48],
                                   cut_tree_size: u64|
         -> (Vec<u8>, [u8; 48]) {
            let policy_bytes = format!("policy-body-epoch-{epoch}").into_bytes();
            let policy_digest = canonical_policy_digest(&policy_bytes);
            let header = SignedHeader {
                profile: Profile::Strict,
                algorithm: ALG_STRICT.to_vec(),
                key_ids: policy_key_ids.clone(),
                profile_offset: 0,
            };
            let mut payload = Vec::from(POLICY_RELEASE_TAG);
            header.encode(&mut payload).expect("header");
            put_b(&mut payload, &domain).expect("domain");
            put_b(&mut payload, &journal).expect("journal");
            put_b(&mut payload, &repo).expect("repo");
            put_b(&mut payload, &target_log).expect("target_log");
            put_u64(&mut payload, epoch);
            put_b(&mut payload, &team).expect("team");
            put_b(&mut payload, &target).expect("target");
            put_b(&mut payload, &policy_id).expect("policy_id");
            put_b(&mut payload, &policy_digest).expect("policy_digest");
            put_u64(&mut payload, epoch);
            put_u64(&mut payload, epoch + 1);
            put_b(&mut payload, &prev_policy).expect("prev_policy");
            put_b(&mut payload, &policy_bytes).expect("policy_bytes");
            put_b(&mut payload, &transition_id).expect("transition_id");
            put_b(&mut payload, &roster_digest).expect("roster_digest");
            put_u64(&mut payload, cut_tree_size);

            let sig = sign_mldsa(&policy_key, &payload);
            let mut pkg = Vec::new();
            put_b(&mut pkg, &payload).expect("payload");
            put_b(&mut pkg, ALG_STRICT).expect("alg");
            put_b(&mut pkg, &sig).expect("sig");
            (pkg, policy_digest)
        };

        let anchor_bytes = b"pqvcs/test-anchor/v1\0pinned-root".to_vec();
        let anchor_digest = sha384(&anchor_bytes);
        let git_mapping_bytes = b"pqvcs/test-git-mapping/v1\0main".to_vec();
        let git_mapping_digest = sha384(&git_mapping_bytes);
        let live_check_bytes = b"pqvcs/test-live-check/v1\0ok".to_vec();
        let live_check_digest = sha384(&live_check_bytes);

        let mut objects = BTreeMap::new();
        objects.insert(anchor_digest.to_vec(), anchor_bytes);
        objects.insert(git_mapping_digest.to_vec(), git_mapping_bytes);
        objects.insert(live_check_digest.to_vec(), live_check_bytes);

        let mut rosters_bytes: Vec<Vec<u8>> = Vec::new();
        let mut policies_bytes: Vec<Vec<u8>> = Vec::new();
        let mut policy_digests: Vec<[u8; 48]> = Vec::new();
        let mut transition_ids: Vec<[u8; 48]> = Vec::new();
        let mut transitions_bytes: Vec<Vec<u8>> = Vec::new();
        let mut receipts_bytes: Vec<Vec<u8>> = Vec::new();
        let mut tree_roots: Vec<[u8; 32]> = Vec::new();
        let mut descriptors = Vec::new();

        for epoch in 0..3u64 {
            let ops: Vec<&OperatorKeys> = epoch_operators[epoch as usize].iter().collect();
            let roster = make_roster(epoch, &ops);
            let roster_bytes = roster.encode().expect("encode roster");
            let roster_digest = sha384(&roster_bytes);
            objects.insert(roster_digest.to_vec(), roster_bytes.clone());

            let (policy_bytes, policy_digest, transition_id) = if epoch == 0 {
                let (pol, pol_digest) =
                    make_policy_release(0, [0u8; 48], roster_digest, [0u8; 48], 0);
                (pol, pol_digest, [0u8; 48])
            } else {
                let prev_idx = (epoch - 1) as usize;
                let prev_roster_digest = sha384(&rosters_bytes[prev_idx]);
                let prev_receipt_bytes = &receipts_bytes[prev_idx];
                let prev_receipt_digest = sha384(prev_receipt_bytes);
                let prev_policy_digest = policy_digests[prev_idx];
                let prev_transition_id = transition_ids[prev_idx];
                let cut_size = epoch * 10;
                let last_old_root = TypedId {
                    alg: HashAlg::Sha384,
                    digest: sha384(&tree_roots[prev_idx]).to_vec(),
                };
                let transition = RosterTransition {
                    header: SignedHeader {
                        profile: Profile::Strict,
                        algorithm: ALG_STRICT.to_vec(),
                        key_ids: policy_key_ids.clone(),
                        profile_offset: 0,
                    },
                    ctx: Ctx {
                        domain,
                        journal,
                        repo: Some(repo),
                        target_log,
                        policy_epoch: epoch,
                    },
                    team,
                    target: target.clone(),
                    publication_log,
                    origin: origin.as_bytes().to_vec(),
                    prior_policy_digest: prev_policy_digest,
                    from_epoch: epoch - 1,
                    from_roster: prev_roster_digest,
                    previous_transition: prev_transition_id,
                    to_epoch: epoch,
                    to_roster: roster_digest,
                    next_roster_bytes: roster_bytes.clone(),
                    last_old_size: cut_size,
                    last_old_root,
                    last_old_receipt: prev_receipt_digest,
                };
                let payload = transition.encode().expect("encode transition");
                let tid = RosterTransition::transition_id(&payload);
                let (next_pol_bytes, next_pol_digest) =
                    make_policy_release(epoch, prev_policy_digest, roster_digest, tid, cut_size);
                let sig = sign_mldsa(&policy_key, &payload);
                let signed_bytes = encode_signed_transition_package(
                    &payload,
                    ALG_STRICT,
                    &sig,
                    prev_receipt_bytes,
                    &next_pol_bytes,
                );
                objects.insert(sha384(&signed_bytes).to_vec(), signed_bytes.clone());
                transitions_bytes.push(signed_bytes);
                (next_pol_bytes, next_pol_digest, tid)
            };

            let policy_pkg_digest = sha384(&policy_bytes);
            objects.insert(policy_pkg_digest.to_vec(), policy_bytes.clone());

            let tree_size = (epoch + 1) * 10;
            let tree_root_full = sha384(format!("tree-root-epoch-{epoch}").as_bytes());
            let mut tree_root = [0u8; 32];
            tree_root.copy_from_slice(&tree_root_full[..32]);
            tree_roots.push(tree_root);

            let strict_head = TypedId {
                alg: HashAlg::Sha384,
                digest: sha384(format!("strict-head-epoch-{epoch}").as_bytes()).to_vec(),
            };

            let witness_signers: Vec<(&str, &Ed25519KeyPair)> = ops
                .iter()
                .take(2)
                .map(|op| (op.note_name.as_str(), &op.note_key))
                .collect();
            let signed_note = sign_c2sp_note(
                origin,
                tree_size,
                &tree_root,
                &publisher_note_name,
                &publisher_note_key,
                &witness_signers,
            );
            let parsed_note = parse_publication_note(&signed_note).expect("parse signed note");
            let strict_items: Vec<Vec<u8>> = if strict_profile {
                ops.iter()
                    .take(2)
                    .map(|op| {
                        build_strict_item(
                            origin,
                            &domain,
                            &publication_log,
                            tree_size,
                            &strict_head,
                            &parsed_note.note_text,
                            &op.id,
                            &op.strict_key,
                            epoch,
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };
            for item in &strict_items {
                objects.insert(sha384(item).to_vec(), item.clone());
            }
            let checkpoint_bytes = signed_note.clone();
            let checkpoint_digest = sha384(&checkpoint_bytes);
            objects.insert(checkpoint_digest.to_vec(), checkpoint_bytes);

            let request = HostedWitnessRequest {
                request_id: format!("req-epoch-{epoch}").into_bytes(),
                policy: WitnessPolicyPin {
                    policy_id,
                    digest: policy_digest,
                    epoch,
                    version: epoch + 1,
                },
                roster: WitnessRosterPin {
                    digest: roster_digest,
                    epoch,
                    q: roster.q,
                    f: roster.f,
                    operators: roster.operators.iter().map(|o| o.id).collect(),
                },
                publication: WitnessPublicationPin {
                    origin: origin.as_bytes().to_vec(),
                    tree_size,
                    tree_root: tree_root.to_vec(),
                    strict_heads: if strict_profile {
                        vec![strict_head]
                    } else {
                        Vec::new()
                    },
                },
            };
            let request_bytes = request.encode_vec().expect("encode request");
            let request_digest = sha384(&request_bytes);
            objects.insert(request_digest.to_vec(), request_bytes);

            let receipt = HostedWitnessReceipt {
                request_digest,
                policy: request.policy.clone(),
                roster: request.roster.clone(),
                publication: request.publication.clone(),
                signed_note,
                operators: ops.iter().take(2).map(|op| op.id).collect::<BTreeSet<_>>(),
                strict_items: strict_items.clone(),
                chain_link_evidence: receipts_bytes.clone(),
                receipt_digest: [0u8; 48],
            }
            .seal()
            .expect("seal receipt");
            let receipt_bytes = receipt.encode_vec().expect("encode receipt");
            let receipt_digest = sha384(&receipt_bytes);
            objects.insert(receipt_digest.to_vec(), receipt_bytes.clone());

            rosters_bytes.push(roster_bytes);
            policies_bytes.push(policy_bytes);
            policy_digests.push(policy_digest);
            transition_ids.push(transition_id);
            receipts_bytes.push(receipt_bytes);

            let mut entries = Vec::new();
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Anchor,
                index: 0,
                content_id: anchor_digest,
                inline: Vec::new(),
            });
            for (i, pol) in policies_bytes.iter().enumerate() {
                entries.push(EvidenceEntry {
                    kind: EvidenceKind::PolicyChain,
                    index: i as u64,
                    content_id: sha384(pol),
                    inline: Vec::new(),
                });
            }
            for (i, r) in rosters_bytes.iter().enumerate() {
                entries.push(EvidenceEntry {
                    kind: EvidenceKind::Roster,
                    index: i as u64,
                    content_id: sha384(r),
                    inline: Vec::new(),
                });
            }
            for (i, t) in transitions_bytes.iter().enumerate() {
                entries.push(EvidenceEntry {
                    kind: EvidenceKind::Transition,
                    index: i as u64,
                    content_id: sha384(t),
                    inline: Vec::new(),
                });
            }
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Request,
                index: 0,
                content_id: request_digest,
                inline: Vec::new(),
            });
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Receipt,
                index: 0,
                content_id: receipt_digest,
                inline: Vec::new(),
            });
            entries.push(EvidenceEntry {
                kind: EvidenceKind::Checkpoint,
                index: 0,
                content_id: checkpoint_digest,
                inline: Vec::new(),
            });
            for (i, item) in strict_items.iter().enumerate() {
                entries.push(EvidenceEntry {
                    kind: EvidenceKind::StrictItem,
                    index: i as u64,
                    content_id: sha384(item),
                    inline: Vec::new(),
                });
            }
            entries.push(EvidenceEntry {
                kind: EvidenceKind::GitMapping,
                index: 0,
                content_id: git_mapping_digest,
                inline: Vec::new(),
            });
            entries.push(EvidenceEntry {
                kind: EvidenceKind::LiveCheck,
                index: 0,
                content_id: live_check_digest,
                inline: Vec::new(),
            });
            for (i, link) in receipts_bytes.iter().take(epoch as usize).enumerate() {
                entries.push(EvidenceEntry {
                    kind: EvidenceKind::ChainLink,
                    index: i as u64,
                    content_id: sha384(link),
                    inline: Vec::new(),
                });
            }
            entries.sort_by_key(|e| (e.kind.as_u64(), e.index));

            descriptors.push(WitnessEvidenceDescriptor {
                epoch,
                roster_digest,
                transition_id,
                policy_digest,
                request_digest,
                receipt_digest,
                entries,
            });
        }

        let genesis_roster_digest = sha384(&rosters_bytes[0]);
        let anchors = WitnessTrustAnchors {
            genesis_roster_digest,
            anchor_digest,
            profiles: if strict_profile {
                ProfileSet::singleton(Profile::Strict)
            } else {
                ProfileSet::all()
            },
            policy_publisher_keys: vec![policy_pinned],
            witness_publisher_note_key: publisher_note_name.as_bytes().to_vec(),
            note_keys,
        };

        SignedEpochFixture {
            anchors,
            descriptors,
            objects,
            publisher_note_name,
            publisher_note_key,
            operators: epoch_operators.remove(0),
        }
    }

    type Corpus = (BTreeMap<String, Vec<u8>>, BTreeMap<Vec<u8>, Vec<u8>>);

    fn load_corpus() -> Corpus {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/m7/wire-vectors/manifest.json");
        let text = std::fs::read_to_string(&path).expect("read wire vector manifest");
        let parsed: Value = serde_json::from_str(&text).expect("parse manifest json");
        let raw_objects = parsed
            .get("objects")
            .and_then(Value::as_object)
            .expect("objects map");
        let mut by_name = BTreeMap::new();
        let mut by_id = BTreeMap::new();
        for (name, entry) in raw_objects {
            let hex = entry
                .get("bytesHex")
                .and_then(Value::as_str)
                .expect("bytesHex string");
            let bytes = from_hex(hex);
            by_id.insert(sha384(&bytes).to_vec(), bytes.clone());
            by_name.insert(name.clone(), bytes);
        }
        (by_name, by_id)
    }

    fn encode_descriptor(desc: &WitnessEvidenceDescriptor) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(WITNESS_EVIDENCE_TAG);
        out.extend_from_slice(&desc.epoch.to_be_bytes());
        for pin in [
            desc.roster_digest,
            desc.transition_id,
            desc.policy_digest,
            desc.request_digest,
            desc.receipt_digest,
        ] {
            out.extend_from_slice(&(48u32).to_be_bytes());
            out.extend_from_slice(&pin);
        }
        out.extend_from_slice(&(desc.entries.len() as u32).to_be_bytes());
        for entry in &desc.entries {
            out.extend_from_slice(&entry.kind.as_u64().to_be_bytes());
            out.extend_from_slice(&entry.index.to_be_bytes());
            out.extend_from_slice(&(48u32).to_be_bytes());
            out.extend_from_slice(&entry.content_id);
            out.extend_from_slice(&(entry.inline.len() as u32).to_be_bytes());
            out.extend_from_slice(&entry.inline);
        }
        out
    }

    #[test]
    fn witness_trust_anchors_encode_decode_roundtrip() {
        let fixture = build_signed_fixture(true);
        let encoded = fixture.anchors.encode().expect("encode trust anchors");
        let decoded = WitnessTrustAnchors::decode(&encoded).expect("decode trust anchors");
        assert_eq!(decoded, fixture.anchors);
        assert_eq!(decoded.encode().expect("reencode"), encoded);
    }

    #[test]
    fn v2_signed_external_and_inline_replay_epochs_0_to_2() {
        for strict in [false, true] {
            let fixture = build_signed_fixture(strict);
            let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
            let context = verifier.context();
            for (epoch, desc) in fixture.descriptors.iter().enumerate() {
                let replayed = replay_witness_evidence(desc, &fixture.objects, strict, &context)
                    .expect("signed external replay");
                assert_eq!(replayed.epoch, epoch as u64);
                assert_eq!(replayed.counted_operators, 2);

                let mut inline_desc = desc.clone();
                for entry in &mut inline_desc.entries {
                    entry.inline = fixture
                        .objects
                        .get(entry.content_id.as_slice())
                        .expect("object")
                        .clone();
                }
                assert!(inline_desc.required_external_objects().is_empty());
                let encoded = encode_descriptor(&inline_desc);
                let empty = BTreeMap::new();
                let inline_replayed = verify_witness_evidence(&encoded, &empty, strict, &context)
                    .expect("signed inline replay");
                assert_eq!(inline_replayed, replayed);
            }
        }
    }

    #[test]
    fn v2_missing_witness_trust_anchors_refuses_closed() {
        let (by_name, by_id) = load_corpus();
        for profile in ["strict", "composite"] {
            for epoch in 0..=2u64 {
                let name = format!("{profile}/change-proof-v2/epoch{epoch}");
                let bytes = by_name.get(&name).expect("corpus proof");
                let env = decode_pcc(bytes).expect("decode v2");
                assert_eq!(env.version, ProofVersion::V2);
                assert_eq!(encode_pcc(&env).expect("reencode v2"), *bytes);

                let verdict = evaluate_at_with_objects_and_witness(bytes, None, &by_id, None);
                match verdict {
                    ProofVerdict::Refused(error) => {
                        assert_eq!(error.code, RefusalCode::PccWitnessMismatch, "{name}");
                        assert_eq!(
                            error.field, "publication.evidenceDescriptor.trustAnchors",
                            "{name}"
                        );
                    }
                    other => panic!("{name} expected PccWitnessMismatch refusal, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn v2_corrupted_policy_signature_refuses() {
        let fixture = build_signed_fixture(true);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        let mut desc = fixture.descriptors[0].clone();
        let mut objects = fixture.objects.clone();

        let pol_entry = desc
            .entries
            .iter()
            .find(|e| e.kind == EvidenceKind::PolicyChain && e.index == 0)
            .unwrap();
        let pol_bytes = objects
            .get(pol_entry.content_id.as_slice())
            .unwrap()
            .clone();
        let mut tampered = pol_bytes;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        let tampered_id = sha384(&tampered);
        objects.insert(tampered_id.to_vec(), tampered);
        for entry in &mut desc.entries {
            if entry.kind == EvidenceKind::PolicyChain && entry.index == 0 {
                entry.content_id = tampered_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc, &objects, true, &context),
            Err(ProtectedEvidenceError::InvalidSignature)
        );
    }

    #[test]
    fn v2_corrupted_transition_signature_authority_and_policy_commit_refuse() {
        let fixture = build_signed_fixture(true);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        let base_desc = fixture.descriptors[1].clone();

        let trans_entry = base_desc
            .entries
            .iter()
            .find(|e| e.kind == EvidenceKind::Transition && e.index == 0)
            .unwrap();
        let signed = SignedTransitionPackage::decode(
            fixture
                .objects
                .get(trans_entry.content_id.as_slice())
                .unwrap(),
        )
        .unwrap();

        // 1. Corrupt transition outer signature.
        let mut bad_sig = signed.signature.clone();
        bad_sig[0] ^= 0xff;
        let bad_sig_bytes = encode_signed_transition_package(
            &signed.payload_bytes,
            &signed.signature_algorithm,
            &bad_sig,
            &signed.authority_evidence,
            &signed.policy_commit_evidence,
        );
        let bad_sig_id = sha384(&bad_sig_bytes);
        let mut objects1 = fixture.objects.clone();
        objects1.insert(bad_sig_id.to_vec(), bad_sig_bytes);
        let mut desc1 = base_desc.clone();
        for e in &mut desc1.entries {
            if e.kind == EvidenceKind::Transition && e.index == 0 {
                e.content_id = bad_sig_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc1, &objects1, true, &context),
            Err(ProtectedEvidenceError::InvalidSignature)
        );

        // 2. Valid signature over transition, but bogus authority_evidence.
        let bad_auth_bytes = encode_signed_transition_package(
            &signed.payload_bytes,
            &signed.signature_algorithm,
            &signed.signature,
            b"forged-authority-evidence",
            &signed.policy_commit_evidence,
        );
        let bad_auth_id = sha384(&bad_auth_bytes);
        let mut objects2 = fixture.objects.clone();
        objects2.insert(bad_auth_id.to_vec(), bad_auth_bytes);
        let mut desc2 = base_desc.clone();
        for e in &mut desc2.entries {
            if e.kind == EvidenceKind::Transition && e.index == 0 {
                e.content_id = bad_auth_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc2, &objects2, true, &context),
            Err(ProtectedEvidenceError::TransitionMismatch)
        );

        // 3. Valid signature over transition, but bogus policy_commit_evidence.
        let bad_pol_bytes = encode_signed_transition_package(
            &signed.payload_bytes,
            &signed.signature_algorithm,
            &signed.signature,
            &signed.authority_evidence,
            b"forged-policy-commit",
        );
        let bad_pol_id = sha384(&bad_pol_bytes);
        let mut objects3 = fixture.objects.clone();
        objects3.insert(bad_pol_id.to_vec(), bad_pol_bytes);
        let mut desc3 = base_desc;
        for e in &mut desc3.entries {
            if e.kind == EvidenceKind::Transition && e.index == 0 {
                e.content_id = bad_pol_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc3, &objects3, true, &context),
            Err(ProtectedEvidenceError::TransitionMismatch)
        );
    }

    #[test]
    fn v2_unsigned_corrupted_and_under_quorum_signed_notes_refuse() {
        let fixture = build_signed_fixture(true);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        let base_desc = fixture.descriptors[0].clone();

        // 1. Unsigned / dummy signed_note on active receipt.
        let mut rcpt = HostedWitnessReceipt::decode_vec(
            fixture
                .objects
                .get(base_desc.receipt_digest.as_slice())
                .unwrap(),
        )
        .unwrap();
        rcpt.signed_note = b"FORGED-UNSIGNED-NOTE".to_vec();
        let bad_rcpt_bytes = rcpt.encode_vec().unwrap();
        let bad_rcpt_id = sha384(&bad_rcpt_bytes);
        let mut objects1 = fixture.objects.clone();
        objects1.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);
        let mut desc1 = base_desc.clone();
        desc1.receipt_digest = bad_rcpt_id;
        for e in &mut desc1.entries {
            if e.kind == EvidenceKind::Receipt {
                e.content_id = bad_rcpt_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc1, &objects1, true, &context),
            Err(ProtectedEvidenceError::MalformedEvidence)
        );

        // 2. Under-quorum signed_note (only 1 witness signature when q=2).
        let mut rcpt2 = HostedWitnessReceipt::decode_vec(
            fixture
                .objects
                .get(base_desc.receipt_digest.as_slice())
                .unwrap(),
        )
        .unwrap();
        let origin_str = std::str::from_utf8(&rcpt2.publication.origin).unwrap();
        let root_arr: [u8; 32] = rcpt2.publication.tree_root.as_slice().try_into().unwrap();
        rcpt2.signed_note = sign_c2sp_note(
            origin_str,
            rcpt2.publication.tree_size,
            &root_arr,
            &fixture.publisher_note_name,
            &fixture.publisher_note_key,
            &[(
                fixture.operators[0].note_name.as_str(),
                &fixture.operators[0].note_key,
            )],
        );
        let bad_rcpt2_bytes = rcpt2.encode_vec().unwrap();
        let bad_rcpt2_id = sha384(&bad_rcpt2_bytes);
        let mut objects2 = fixture.objects.clone();
        objects2.insert(bad_rcpt2_id.to_vec(), bad_rcpt2_bytes);
        let mut desc2 = base_desc.clone();
        desc2.receipt_digest = bad_rcpt2_id;
        for e in &mut desc2.entries {
            if e.kind == EvidenceKind::Receipt {
                e.content_id = bad_rcpt2_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc2, &objects2, true, &context),
            Err(ProtectedEvidenceError::QuorumMismatch)
        );

        // 3. Corrupted Checkpoint object.
        let mut objects3 = fixture.objects.clone();
        let bad_cp = b"corrupted-checkpoint".to_vec();
        let bad_cp_id = sha384(&bad_cp);
        objects3.insert(bad_cp_id.to_vec(), bad_cp);
        let mut desc3 = base_desc;
        for e in &mut desc3.entries {
            if e.kind == EvidenceKind::Checkpoint {
                e.content_id = bad_cp_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc3, &objects3, true, &context),
            Err(ProtectedEvidenceError::MalformedEvidence)
        );
    }

    #[test]
    fn v2_untrusted_genesis_roster_and_anchor_refuse() {
        let fixture = build_signed_fixture(true);
        let desc = &fixture.descriptors[0];

        let mut wrong_anchor = fixture.anchors.clone();
        wrong_anchor.anchor_digest[0] ^= 0xff;
        let verifier1 = AwsLcWitnessVerifiers::new(&wrong_anchor);
        assert_eq!(
            replay_witness_evidence(desc, &fixture.objects, true, &verifier1.context()),
            Err(ProtectedEvidenceError::UntrustedAnchor)
        );

        let mut wrong_genesis = fixture.anchors.clone();
        wrong_genesis.genesis_roster_digest[0] ^= 0xff;
        let verifier2 = AwsLcWitnessVerifiers::new(&wrong_genesis);
        assert_eq!(
            replay_witness_evidence(desc, &fixture.objects, true, &verifier2.context()),
            Err(ProtectedEvidenceError::UntrustedAnchor)
        );
    }

    #[test]
    fn v2_corrupted_strict_item_refuses() {
        let fixture = build_signed_fixture(true);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        let base_desc = fixture.descriptors[0].clone();

        let mut rcpt = HostedWitnessReceipt::decode_vec(
            fixture
                .objects
                .get(base_desc.receipt_digest.as_slice())
                .unwrap(),
        )
        .unwrap();
        let mut bad_item = rcpt.strict_items[0].clone();
        let last = bad_item.len() - 1;
        bad_item[last] ^= 0xff;
        let bad_item_id = sha384(&bad_item);
        rcpt.strict_items[0] = bad_item.clone();
        let bad_rcpt_bytes = rcpt.encode_vec().unwrap();
        let bad_rcpt_id = sha384(&bad_rcpt_bytes);

        let mut objects = fixture.objects.clone();
        objects.insert(bad_item_id.to_vec(), bad_item);
        objects.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);

        let mut desc = base_desc;
        desc.receipt_digest = bad_rcpt_id;
        for e in &mut desc.entries {
            if e.kind == EvidenceKind::Receipt {
                e.content_id = bad_rcpt_id;
            }
            if e.kind == EvidenceKind::StrictItem && e.index == 0 {
                e.content_id = bad_item_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&desc, &objects, true, &context),
            Err(ProtectedEvidenceError::InvalidSignature)
        );
    }

    #[test]
    fn v2_missing_external_object_is_incomplete() {
        let (by_name, _) = load_corpus();
        let bytes = by_name
            .get("strict/change-proof-v2/epoch1")
            .expect("strict epoch1");
        let fixture = build_signed_fixture(true);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        let empty = BTreeMap::new();
        let verdict = evaluate_at_with_objects_and_witness(bytes, None, &empty, Some(&context));
        match verdict {
            ProofVerdict::Incomplete(incomplete) => {
                assert!(!incomplete.missing.is_empty());
            }
            other => panic!("expected Incomplete, got {other:?}"),
        }
    }

    #[test]
    fn v2_negative_pcc_cases_refuse_cleanly() {
        let (by_name, by_id) = load_corpus();
        let cases = [
            "negative-object/pcc/publication-field13-list-shape",
            "negative-object/pcc/publication-v1-digest-domain",
            "negative-object/pcc/required-evidence-missing",
            "negative-object/pcc/stripped-required-flag",
        ];
        for name in cases {
            let bytes = by_name.get(name).expect(name);
            let verdict = evaluate_at_with_objects(bytes, None, &by_id);
            assert!(
                matches!(verdict, ProofVerdict::Refused(_)),
                "{name} expected Refused, got {verdict:?}"
            );
        }
        let stripped = by_name
            .get("negative-object/pcc/stripped-required-flag")
            .expect("stripped flag");
        match evaluate_at_with_objects(stripped, None, &by_id) {
            ProofVerdict::Refused(err) => {
                assert_eq!(err.code, RefusalCode::PccWitnessMismatch);
                assert_eq!(err.field, "publication.witnessRequirement.required");
            }
            other => panic!("expected PccWitnessMismatch, got {other:?}"),
        }
    }

    #[test]
    fn v2_well_framed_mismatches_and_malformed_evidence_refuse() {
        let fixture = build_signed_fixture(true);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();
        let base_desc = fixture.descriptors[1].clone();

        let mut bad_policy = base_desc.clone();
        bad_policy.policy_digest[0] ^= 0xff;
        assert_eq!(
            replay_witness_evidence(&bad_policy, &fixture.objects, true, &context),
            Err(ProtectedEvidenceError::PolicyChainMismatch)
        );

        let mut bad_objects = fixture.objects.clone();
        let first_ext = base_desc
            .required_external_objects()
            .into_iter()
            .next()
            .expect("external object");
        let entry = bad_objects.get_mut(&first_ext).expect("present");
        entry[0] ^= 0x01;
        assert_eq!(
            replay_witness_evidence(&base_desc, &bad_objects, true, &context),
            Err(ProtectedEvidenceError::ObjectDigestMismatch)
        );

        let mut conflict = base_desc.clone();
        conflict.entries[0].inline = fixture
            .objects
            .get(conflict.entries[0].content_id.as_slice())
            .unwrap()
            .clone();
        conflict.entries[0].inline[0] ^= 0x01;
        assert_eq!(
            WitnessEvidenceDescriptor::decode(&encode_descriptor(&conflict)),
            Err(ProtectedEvidenceError::MalformedDescriptor)
        );

        assert_eq!(
            WitnessEvidenceDescriptor::decode(&encode_descriptor(&base_desc)[..10]),
            Err(ProtectedEvidenceError::MalformedDescriptor)
        );

        let mut no_strict = base_desc.clone();
        no_strict
            .entries
            .retain(|e| e.kind != EvidenceKind::StrictItem);
        assert_eq!(
            replay_witness_evidence(&no_strict, &fixture.objects, true, &context),
            Err(ProtectedEvidenceError::MissingEvidence)
        );
        assert!(replay_witness_evidence(&no_strict, &fixture.objects, false, &context).is_ok());

        // Missing pqvcs/ prefix on request/receipt/policy tags must be refused.
        let (by_name, _) = load_corpus();
        let req_bytes = by_name
            .get("strict/witness-request/epoch0")
            .expect("request epoch0");
        assert!(HostedWitnessRequest::decode_vec(&req_bytes[6..]).is_err());
        let rcpt_bytes = by_name
            .get("strict/witness-receipt/epoch0")
            .expect("receipt epoch0");
        assert!(HostedWitnessReceipt::decode_vec(&rcpt_bytes[6..]).is_err());
        let pol_bytes = by_name
            .get("strict/policy-release/epoch0")
            .expect("policy epoch0");
        let mut r = Reader::new(pol_bytes);
        let payload = r.b().unwrap().bytes.to_vec();
        let alg = r.b().unwrap().bytes.to_vec();
        let sig = r.b().unwrap().bytes.to_vec();
        let stripped_payload = &payload[6..];
        let mut stripped_pol = Vec::new();
        stripped_pol.extend_from_slice(&(stripped_payload.len() as u32).to_be_bytes());
        stripped_pol.extend_from_slice(stripped_payload);
        stripped_pol.extend_from_slice(&(alg.len() as u32).to_be_bytes());
        stripped_pol.extend_from_slice(&alg);
        stripped_pol.extend_from_slice(&(sig.len() as u32).to_be_bytes());
        stripped_pol.extend_from_slice(&sig);
        assert_eq!(
            decode_policy_release_facts(&stripped_pol),
            Err(ProtectedEvidenceError::MalformedEvidence)
        );

        // Epoch 2 receipt with wrong chain link list must refuse with WitnessMismatch.
        let mut epoch2_desc = fixture.descriptors[2].clone();
        let r0_entry = epoch2_desc
            .entries
            .iter()
            .find(|e| e.kind == EvidenceKind::ChainLink && e.index == 0)
            .unwrap();
        let r0 = fixture
            .objects
            .get(r0_entry.content_id.as_slice())
            .unwrap()
            .clone();
        let mut bad_chain_receipt = HostedWitnessReceipt::decode_vec(
            fixture
                .objects
                .get(epoch2_desc.receipt_digest.as_slice())
                .unwrap(),
        )
        .unwrap();
        bad_chain_receipt.chain_link_evidence = vec![r0];
        let bad_rcpt_bytes = bad_chain_receipt.encode_vec().unwrap();
        let bad_rcpt_id = sha384(&bad_rcpt_bytes);
        let mut bad_objects2 = fixture.objects.clone();
        bad_objects2.insert(bad_rcpt_id.to_vec(), bad_rcpt_bytes);
        epoch2_desc.receipt_digest = bad_rcpt_id;
        for entry in &mut epoch2_desc.entries {
            if entry.kind == EvidenceKind::Receipt {
                entry.content_id = bad_rcpt_id;
            }
        }
        assert_eq!(
            replay_witness_evidence(&epoch2_desc, &bad_objects2, true, &context),
            Err(ProtectedEvidenceError::WitnessMismatch)
        );
    }

    #[test]
    fn v1_byte_stability_and_mixed_version_refusal() {
        let (by_name, _) = load_corpus();
        let v1_bytes = by_name.get("legacy/change-proof-v1").expect("legacy v1");
        let v1_env = decode_pcc(v1_bytes).expect("decode v1");
        assert_eq!(v1_env.version, ProofVersion::V1);
        assert_eq!(encode_pcc(&v1_env).expect("reencode v1"), *v1_bytes);
        assert_eq!(
            projected_envelope_digest(&v1_env).expect("v1 projected digest"),
            v1_env.transport_digest
        );

        let mut v1_as_v2 = b"pqvcs/change-proof/v2\0".to_vec();
        v1_as_v2.extend_from_slice(&v1_bytes[b"pqvcs/change-proof/v1\0".len()..]);
        assert!(decode_pcc(&v1_as_v2).is_err());

        let v2_bytes = by_name
            .get("strict/change-proof-v2/epoch1")
            .expect("strict epoch1");
        let mut v2_as_v1 = b"pqvcs/change-proof/v1\0".to_vec();
        v2_as_v1.extend_from_slice(&v2_bytes[b"pqvcs/change-proof/v2\0".len()..]);
        assert!(decode_pcc(&v2_as_v1).is_err());
    }
}
