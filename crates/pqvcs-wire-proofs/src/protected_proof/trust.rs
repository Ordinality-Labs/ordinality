use std::collections::{BTreeMap, BTreeSet};

use pqvcs_wire::base64::decode_canonical;
use pqvcs_wire::config::{Profile, ProfileSet};
use pqvcs_wire::rec_codec::{put_b, put_n, put_u64, Reader, SignedHeader, MAX_RECORD_BYTES};
use pqvcs_wire::signer_roster::MAX_NOTE_KEY_BYTES;
use pqvcs_wire::wire::ALG_STRICT;

use super::descriptor::{
    derive_component_key_ids, sha256, ProtectedEvidenceError, ED25519_PUBLIC_KEY_LEN,
    MAX_PINNED_NOTE_KEYS, MAX_POLICY_PUBLISHER_KEYS, MAX_TRUST_ANCHORS_BYTES,
    ML_DSA_87_PUBLIC_KEY_LEN, WITNESS_TRUST_ANCHORS_TAG,
};
use super::replay::{read_record_bytes, read_record_k, read_record_u64};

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

pub(super) fn last_blank_line_separator(bytes: &[u8]) -> Option<usize> {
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
        let signature =
            decode_canonical(encoded_signature).ok_or(ProtectedEvidenceError::MalformedEvidence)?;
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
        decode_canonical(root_line).ok_or(ProtectedEvidenceError::MalformedEvidence)?;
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
