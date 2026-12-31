use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;
use aws_lc_rs::signature::{ParsedPublicKey, ECDSA_P384_SHA384_ASN1};

use pqvcs_wire::rec_codec::{put_b, RecordError, RecordErrorKind};
use pqvcs_wire::sha384;
use pqvcs_wire::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_STRICT};

/// Exact candidate descriptor tag, including its terminal NUL.
pub const WITNESS_EVIDENCE_TAG: &[u8] = b"pqvcs/witnessevidence/v1\0";
/// Exact canonical trust-anchors file tag, including its terminal NUL.
pub(crate) const WITNESS_TRUST_ANCHORS_TAG: &[u8] = b"pqvcs/witness-trust-anchors/v1\0";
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

pub(super) const POLICY_RELEASE_TAG: &[u8] = b"pqvcs/hosted-policy-release/v2\0";
pub(super) const MAX_SIG_ALG_BYTES: usize = 64;
pub(super) const MAX_SIGNATURE_BYTES: usize = 65_536;
pub(super) const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;
pub(super) const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
pub(super) const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub(super) const ED25519_SIGNATURE_LEN: usize = 64;
pub(super) const COMPOSITE_PUBLIC_KEY_LEN: usize = 2_689;
pub(super) const MAX_POLICY_PUBLISHER_KEYS: usize = 32;
pub(super) const MAX_PINNED_NOTE_KEYS: usize = 128;

pub use pqvcs_wire::EvidenceKind;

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

pub(super) struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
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

    pub(super) fn finish(self) -> Result<(), ProtectedEvidenceError> {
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

    pub(super) fn entries(&self, kind: EvidenceKind) -> Vec<&EvidenceEntry> {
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

pub(super) fn record_error(error: RecordError) -> ProtectedEvidenceError {
    match error.kind {
        RecordErrorKind::Incomplete => ProtectedEvidenceError::MissingEvidence,
        _ => ProtectedEvidenceError::MalformedEvidence,
    }
}

pub(super) fn required_one(
    resolved: &BTreeMap<(u64, u64), Vec<u8>>,
    kind: EvidenceKind,
    index: u64,
) -> Result<Vec<u8>, ProtectedEvidenceError> {
    resolved
        .get(&(kind.as_u64(), index))
        .cloned()
        .ok_or(ProtectedEvidenceError::MissingEvidence)
}

pub(super) fn series(resolved: &BTreeMap<(u64, u64), Vec<u8>>, kind: EvidenceKind) -> Vec<Vec<u8>> {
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

pub(super) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = digest::digest(&digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub(super) fn component_key_id(
    component_alg: &[u8],
    public: &[u8],
) -> Result<[u8; 48], ProtectedEvidenceError> {
    let mut input = Vec::new();
    put_b(&mut input, component_alg).map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    put_b(&mut input, public).map_err(|_| ProtectedEvidenceError::MalformedEvidence)?;
    Ok(sha384(&input))
}

pub(super) fn derive_component_key_ids(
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
