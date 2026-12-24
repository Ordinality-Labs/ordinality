//! Agent Change Warrant records (`pqvcs/agent-change-warrant/v1`, M5 R17/R18).
//!
//! Fields after the signed header, in their canonical order:
//!
//! | # | Field | Encoding |
//! | --- | --- | --- |
//! | 1 | warrant ID | bytes, a raw SHA-384 or SHA-512 digest |
//! | 2 | nonce | bytes, 16 to 64 bytes |
//! | 3 | repository ID | bytes, exactly 16 bytes |
//! | 4 | branch or target | bytes, non-empty and at most 4,096 bytes |
//! | 5 | agent run ID | bytes, non-empty and at most 64 bytes |
//! | 6 | delegation Entry_ID | bytes, a raw SHA-384 or SHA-512 digest |
//! | 7 | agent Key_ID | bytes (48) |
//! | 8 | delegator device Key_ID | bytes (48) |
//! | 9 | action type | u64; every known action decodes, M5 enforcement requires Land |
//! | 10 | paths | list<bytes>, strictly ascending byte-wise W3 repository-relative paths |
//! | 11 | previous revision | Object_ID |
//! | 12 | previous tree | Object_ID |
//! | 13 | proposal/result digest | Object_ID |
//! | 14 | policy digest | Object_ID |
//! | 15 | policy epoch | u64 |
//! | 16 | not-before | u64, inclusive |
//! | 17 | expiry | u64, inclusive |
//! | 18 | maximum one-use window | u64 |
//! | 19 | one-use key | Object_ID |
//!
//! Decoding is structural and fail-closed: malformed canonical bytes, unknown
//! action codes, out-of-bound fields, invalid paths, duplicate paths and
//! non-canonical path order are typed [`DecodeError`]s. Whether the action is
//! Land, the window is usable, the one-use key matches, and the warrant is
//! inside its delegation is enforcement semantics for the pure warrant checker,
//! not payload decoding.

use crate::crypto::sign::{ParsedVerifyKey, VerifyScratch};
use crate::crypto::{KeyId, KeyPair, Profile, PublicKey};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError, SigError};
use crate::hash::{HashAlgorithm, ObjectId};
use crate::record::action::{decode_key_id, ActionType};
use crate::record::{Signable, SignedRecord};

/// Exact length of an Ordinality repository ID in bytes.
pub const REPOSITORY_ID_LEN: usize = 16;
/// Shortest permitted warrant nonce in bytes.
pub const MIN_NONCE_LEN: usize = 16;
/// Longest permitted warrant nonce in bytes.
pub const MAX_NONCE_LEN: usize = 64;
/// Largest branch/target byte string the warrant carries.
pub const MAX_BRANCH_OR_TARGET_BYTES: usize = 4_096;
/// Largest agent-run byte string the warrant carries.
pub const MAX_RUN_BYTES: usize = 64;
/// Largest number of paths in one warrant, matching the inherited framed-item ceiling.
pub const MAX_WARRANT_PATHS: usize = 65_536;
/// Largest raw repository-relative path in bytes (W3).
pub const MAX_WARRANT_PATH_BYTES: usize = 4_096;
/// Largest path segment in bytes (W3).
pub const MAX_WARRANT_PATH_SEGMENT_BYTES: usize = 255;

/// A device-authorized, one-use authorization for one exact proposed agent change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentChangeWarrant {
    /// The warrant identifier: the raw digest portion of a content-addressed object ID.
    pub warrant_id: Vec<u8>,
    /// Unique nonce within the repository, 16 to 64 bytes.
    pub nonce: Vec<u8>,
    /// The exact 16-byte repository ID.
    pub repository: Vec<u8>,
    /// The canonical branch or target-log name bytes.
    pub branch_or_target: Vec<u8>,
    /// The exact agent run ID bytes used by the acting delegation.
    pub run: Vec<u8>,
    /// The exact delegation Entry_ID bytes (a SHA-384 or SHA-512 digest).
    pub delegation: Vec<u8>,
    /// The exact agent Key_ID.
    pub agent_key: KeyId,
    /// The exact delegator device Key_ID.
    pub delegator_key: KeyId,
    /// The authorized action. M5 enforcement requires [`ActionType::Land`].
    pub action: ActionType,
    /// Exact repository-relative paths, strictly ascending byte-wise and duplicate-free.
    pub paths: Vec<Vec<u8>>,
    /// Previous authoritative revision Object_ID.
    pub previous_revision: ObjectId,
    /// Previous authoritative tree Object_ID.
    pub previous_tree: ObjectId,
    /// Proposed result/change digest Object_ID.
    pub proposal: ObjectId,
    /// Canonical policy digest Object_ID.
    pub policy_digest: ObjectId,
    /// Policy epoch.
    pub policy_epoch: u64,
    /// Inclusive start of the warrant validity window, in milliseconds since the Unix epoch.
    pub not_before: u64,
    /// Inclusive end of the warrant validity window, in milliseconds since the Unix epoch.
    pub expiry: u64,
    /// Maximum permitted one-use window, in milliseconds.
    pub maximum_one_use_window: u64,
    /// One-use key bound to repository, warrant ID and proposal digest.
    pub use_key: ObjectId,
}

fn is_digest_id(bytes: &[u8]) -> bool {
    HashAlgorithm::ALL
        .iter()
        .any(|alg| bytes.len() == alg.len())
}

fn valid_path_segment(segment: &[u8]) -> bool {
    !segment.is_empty()
        && segment.len() <= MAX_WARRANT_PATH_SEGMENT_BYTES
        && segment != b"."
        && segment != b".."
        && segment
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Whether `path` is one canonical W3 repository-relative path.
fn valid_warrant_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= MAX_WARRANT_PATH_BYTES
        && path.split(|byte| *byte == b'/').all(valid_path_segment)
}

fn paths_error(paths: &[Vec<u8>]) -> Option<&'static str> {
    if paths.len() > MAX_WARRANT_PATHS {
        return Some("paths");
    }
    if paths.iter().any(|path| !valid_warrant_path(path)) {
        return Some("path");
    }
    if paths
        .iter()
        .zip(paths.iter().skip(1))
        .all(|(left, right)| left < right)
    {
        None
    } else {
        Some("paths")
    }
}

fn structural_error(record: &AgentChangeWarrant) -> Option<&'static str> {
    if !is_digest_id(&record.warrant_id) {
        return Some("warrant id");
    }
    if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&record.nonce.len()) {
        return Some("nonce");
    }
    if record.repository.len() != REPOSITORY_ID_LEN {
        return Some("repository");
    }
    if record.branch_or_target.is_empty()
        || record.branch_or_target.len() > MAX_BRANCH_OR_TARGET_BYTES
    {
        return Some("branch or target");
    }
    if record.run.is_empty() || record.run.len() > MAX_RUN_BYTES {
        return Some("run");
    }
    if !is_digest_id(&record.delegation) {
        return Some("delegation");
    }
    paths_error(&record.paths)
}

fn invalid(field: &'static str) -> DecodeError {
    DecodeError::InvalidValue { field }
}

impl Signable for AgentChangeWarrant {
    const TAG: DomainTag = DomainTag::AGENT_CHANGE_WARRANT;

    fn encode_fields(&self, e: &mut Encoder) {
        if let Some(reason) = structural_error(self) {
            e.refuse(reason);
        }
        e.bytes(&self.warrant_id);
        e.bytes(&self.nonce);
        e.bytes(&self.repository);
        e.bytes(&self.branch_or_target);
        e.bytes(&self.run);
        e.bytes(&self.delegation);
        e.bytes(self.agent_key.as_bytes());
        e.bytes(self.delegator_key.as_bytes());
        e.u64(self.action.code());
        e.list(&self.paths, |e, path| e.bytes(path));
        self.previous_revision.encode_into(e);
        self.previous_tree.encode_into(e);
        self.proposal.encode_into(e);
        self.policy_digest.encode_into(e);
        e.u64(self.policy_epoch);
        e.u64(self.not_before);
        e.u64(self.expiry);
        e.u64(self.maximum_one_use_window);
        self.use_key.encode_into(e);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let warrant_id = d.bytes()?.to_vec();
        if !is_digest_id(&warrant_id) {
            return Err(invalid("warrant id"));
        }
        let nonce = d.bytes()?.to_vec();
        if !(MIN_NONCE_LEN..=MAX_NONCE_LEN).contains(&nonce.len()) {
            return Err(invalid("nonce"));
        }
        let repository = d.bytes()?.to_vec();
        if repository.len() != REPOSITORY_ID_LEN {
            return Err(invalid("repository"));
        }
        let branch_or_target = d.bytes()?.to_vec();
        if branch_or_target.is_empty() || branch_or_target.len() > MAX_BRANCH_OR_TARGET_BYTES {
            return Err(invalid("branch or target"));
        }
        let run = d.bytes()?.to_vec();
        if run.is_empty() || run.len() > MAX_RUN_BYTES {
            return Err(invalid("run"));
        }
        let delegation = d.bytes()?.to_vec();
        if !is_digest_id(&delegation) {
            return Err(invalid("delegation"));
        }
        let agent_key = decode_key_id(d, "agent key id")?;
        let delegator_key = decode_key_id(d, "delegator key id")?;
        let action = ActionType::from_code(d.u64()?).ok_or(DecodeError::InvalidValue {
            field: "action type",
        })?;
        let paths = d.list_bounded(MAX_WARRANT_PATHS, "paths", Decoder::MIN_BYTES_LEN, |d| {
            d.bytes().map(<[u8]>::to_vec)
        })?;
        if let Some(field) = paths_error(&paths) {
            return Err(invalid(field));
        }
        let record = Self {
            warrant_id,
            nonce,
            repository,
            branch_or_target,
            run,
            delegation,
            agent_key,
            delegator_key,
            action,
            paths,
            previous_revision: ObjectId::decode_from(d)?,
            previous_tree: ObjectId::decode_from(d)?,
            proposal: ObjectId::decode_from(d)?,
            policy_digest: ObjectId::decode_from(d)?,
            policy_epoch: d.u64()?,
            not_before: d.u64()?,
            expiry: d.u64()?,
            maximum_one_use_window: d.u64()?,
            use_key: ObjectId::decode_from(d)?,
        };
        debug_assert_eq!(structural_error(&record), None);
        Ok(record)
    }
}

/// Computes the one-use key: `alg(repository || warrantId || proposalDigest)`.
///
/// The concatenation is unambiguous for well-formed warrants because the
/// repository ID is fixed-width and the warrant ID is a fixed-width digest.
/// [`KernelError::InvalidParams`] if either byte input is outside the warrant's
/// structural bounds.
pub fn compute_use_key(
    alg: HashAlgorithm,
    repository: &[u8],
    warrant_id: &[u8],
    proposal: &ObjectId,
) -> Result<ObjectId, KernelError> {
    if repository.len() != REPOSITORY_ID_LEN {
        return Err(KernelError::InvalidParams(
            "repository ID must be exactly 16 bytes",
        ));
    }
    if !is_digest_id(warrant_id) {
        return Err(KernelError::InvalidParams(
            "warrant ID must be a supported hash digest",
        ));
    }
    let mut input = Vec::with_capacity(
        repository
            .len()
            .saturating_add(warrant_id.len())
            .saturating_add(proposal.digest().len()),
    );
    input.extend_from_slice(repository);
    input.extend_from_slice(warrant_id);
    input.extend_from_slice(proposal.digest());
    Ok(ObjectId {
        alg,
        digest: alg.digest(&input),
    })
}

/// Signs `record` with the delegator's device key through the existing
/// [`SignedRecord`] machinery. No separate cryptographic provider or framing is
/// introduced. [`KernelError::InvalidParams`] if the signing key is not the
/// device key named by the warrant.
pub fn sign_warrant(
    record: &AgentChangeWarrant,
    key: &KeyPair,
    profile: Profile,
) -> Result<SignedRecord<AgentChangeWarrant>, KernelError> {
    if key.key_id() != record.delegator_key {
        return Err(KernelError::InvalidParams(
            "signing key does not match the warrant delegator key",
        ));
    }
    SignedRecord::sign(record, key, profile)
}

/// Decodes and verifies a warrant under the delegator's device public key and
/// the verifier's configured profile.
///
/// The device key must be the exact key named in the warrant body, after which
/// the existing profile-aware [`SignedRecord::verify`] checks the declared
/// profile, algorithm, component Key_IDs and signature.
pub fn verify_warrant_device_signature(
    signed: &SignedRecord<AgentChangeWarrant>,
    profile: Profile,
    device_key: &PublicKey,
) -> Result<(), KernelError> {
    let payload = signed.decode_payload()?;
    let parsed_key = ParsedVerifyKey::from_public_key(device_key);
    if parsed_key.key_id() != payload.record.delegator_key {
        return Err(SigError::KeyIdMismatch.into());
    }
    if payload.header.profile != profile {
        return Err(KernelError::ProfileMismatch {
            expected: profile,
            found: payload.header.profile.id().to_vec(),
        });
    }
    if payload.header.alg != signed.signature.alg() || signed.signature.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    if !parsed_key.matches_component_key_ids(&payload.header.component_key_ids) {
        return Err(SigError::KeyIdMismatch.into());
    }
    let mut scratch = VerifyScratch::new()?;
    parsed_key.verify_signature(&mut scratch, &signed.payload, &signed.signature)?;
    Ok(())
}

/// The warrant's object identifier: `alg` applied to the signed payload only.
///
/// This is the typed Object_ID form of [`SignedRecord::entry_id`]. Like other
/// signed-record identifiers in the kernel, signature bytes are excluded so a
/// fresh or malleated signature cannot change the warrant's identity.
pub fn warrant_object_id(
    warrant: &SignedRecord<AgentChangeWarrant>,
    alg: HashAlgorithm,
) -> ObjectId {
    ObjectId::of_encoded(alg, &warrant.payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeyPair, Profile};
    use crate::encoding::Canonical;
    use crate::record::Payload;
    use crate::test_helpers::strict_header;

    fn object(byte: u8) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
    }

    fn record(delegator: KeyId) -> AgentChangeWarrant {
        let proposal = object(9);
        let warrant_id = vec![7; 48];
        let repository = vec![17; 16];
        let use_key =
            compute_use_key(HashAlgorithm::Sha384, &repository, &warrant_id, &proposal).unwrap();
        AgentChangeWarrant {
            warrant_id,
            nonce: b"m5-public-test-nonce".to_vec(),
            repository,
            branch_or_target: b"refs/heads/main".to_vec(),
            run: b"public-test-run".to_vec(),
            delegation: vec![8; 48],
            agent_key: KeyId([3; 48]),
            delegator_key: delegator,
            action: ActionType::Land,
            paths: vec![b"docs/agent-note.md".to_vec(), b"src/main.rs".to_vec()],
            previous_revision: object(1),
            previous_tree: object(2),
            proposal,
            policy_digest: object(4),
            policy_epoch: 7,
            not_before: 10,
            expiry: 20,
            maximum_one_use_window: 5,
            use_key,
        }
    }

    fn payload(record: AgentChangeWarrant) -> Payload<AgentChangeWarrant> {
        Payload {
            header: strict_header(),
            record,
        }
    }

    fn write_fields_unchecked(e: &mut Encoder, record: &AgentChangeWarrant) {
        e.bytes(&record.warrant_id);
        e.bytes(&record.nonce);
        e.bytes(&record.repository);
        e.bytes(&record.branch_or_target);
        e.bytes(&record.run);
        e.bytes(&record.delegation);
        e.bytes(record.agent_key.as_bytes());
        e.bytes(record.delegator_key.as_bytes());
        e.u64(record.action.code());
        e.list(&record.paths, |e, path| e.bytes(path));
        record.previous_revision.encode_into(e);
        record.previous_tree.encode_into(e);
        record.proposal.encode_into(e);
        record.policy_digest.encode_into(e);
        e.u64(record.policy_epoch);
        e.u64(record.not_before);
        e.u64(record.expiry);
        e.u64(record.maximum_one_use_window);
        record.use_key.encode_into(e);
    }

    fn unchecked_payload(record: &AgentChangeWarrant) -> Vec<u8> {
        let mut e = Encoder::new(DomainTag::AGENT_CHANGE_WARRANT);
        strict_header().encode_into(&mut e);
        write_fields_unchecked(&mut e, record);
        e.finish().unwrap()
    }

    #[test]
    fn agent_change_warrant_round_trips_and_uses_the_required_tag() {
        let p = payload(record(KeyId([1; 48])));
        let encoded = p.encode().unwrap();
        assert!(encoded.starts_with(b"pqvcs/agent-change-warrant/v1\0"));
        assert_eq!(Payload::<AgentChangeWarrant>::decode(&encoded).unwrap(), p);
    }

    #[test]
    fn agent_change_warrant_nonce_boundaries_round_trip() {
        for len in [MIN_NONCE_LEN, MAX_NONCE_LEN] {
            let mut r = record(KeyId([1; 48]));
            r.nonce = vec![9; len];
            let p = payload(r);
            assert_eq!(
                Payload::<AgentChangeWarrant>::decode(&p.encode().unwrap()).unwrap(),
                p
            );
        }
    }

    #[test]
    fn agent_change_warrant_signs_and_verifies_under_each_profile() {
        for profile in Profile::ALL {
            let key = KeyPair::generate(profile).unwrap();
            let r = record(key.key_id());
            let signed = sign_warrant(&r, &key, profile).unwrap();
            verify_warrant_device_signature(&signed, profile, key.public()).unwrap();
            assert_eq!(signed.decode_record().unwrap(), r);
            assert_eq!(
                signed.payload,
                sign_warrant(&r, &key, profile).unwrap().payload
            );
        }
    }

    #[test]
    fn agent_change_warrant_rejects_wrong_device_key_and_wrong_profile() {
        let key = KeyPair::generate(Profile::Default).unwrap();
        let other = KeyPair::generate(Profile::Default).unwrap();
        let strict = KeyPair::generate(Profile::Strict).unwrap();
        let r = record(key.key_id());
        assert!(matches!(
            sign_warrant(&r, &other, Profile::Default),
            Err(KernelError::InvalidParams(_))
        ));
        let signed = sign_warrant(&r, &key, Profile::Default).unwrap();
        assert!(matches!(
            verify_warrant_device_signature(&signed, Profile::Default, other.public()),
            Err(KernelError::Signature(SigError::KeyIdMismatch))
        ));
        assert!(matches!(
            verify_warrant_device_signature(&signed, Profile::Strict, key.public()),
            Err(KernelError::ProfileMismatch { .. })
        ));
        assert!(matches!(
            sign_warrant(&r, &strict, Profile::Default),
            Err(KernelError::InvalidParams(_))
        ));
    }

    #[test]
    fn agent_change_warrant_decode_rejects_out_of_bound_fields() {
        let base = record(KeyId([1; 48]));
        let cases: Vec<(AgentChangeWarrant, &'static str)> = [Vec::new(), vec![7; 47], vec![7; 65]]
            .into_iter()
            .map(|warrant_id| {
                let mut r = base.clone();
                r.warrant_id = warrant_id;
                (r, "warrant id")
            })
            .chain([15, 65].into_iter().map(|len| {
                let mut r = base.clone();
                r.nonce = vec![9; len];
                (r, "nonce")
            }))
            .chain([15, 17].into_iter().map(|len| {
                let mut r = base.clone();
                r.repository = vec![1; len];
                (r, "repository")
            }))
            .chain([0, MAX_BRANCH_OR_TARGET_BYTES + 1].into_iter().map(|len| {
                let mut r = base.clone();
                r.branch_or_target = vec![b'a'; len];
                (r, "branch or target")
            }))
            .chain([0, MAX_RUN_BYTES + 1].into_iter().map(|len| {
                let mut r = base.clone();
                r.run = vec![b'r'; len];
                (r, "run")
            }))
            .chain([0, 47, 65].into_iter().map(|len| {
                let mut r = base.clone();
                r.delegation = vec![8; len];
                (r, "delegation")
            }))
            .collect();
        for (bad, field) in cases {
            assert!(matches!(
                payload(bad.clone()).encode(),
                Err(KernelError::InvalidParams(_))
            ));
            assert_eq!(
                Payload::<AgentChangeWarrant>::decode(&unchecked_payload(&bad)),
                Err(DecodeError::InvalidValue { field })
            );
        }
    }

    #[test]
    fn agent_change_warrant_rejects_noncanonical_or_invalid_paths() {
        let base = record(KeyId([1; 48]));
        let mut long_segment = vec![b'a'; MAX_WARRANT_PATH_SEGMENT_BYTES + 1];
        long_segment.insert(0, b'x');
        let long_path = vec![b'a'; MAX_WARRANT_PATH_BYTES + 1];
        let cases: Vec<(Vec<Vec<u8>>, &'static str)> = vec![
            (vec![b"src/z".to_vec(), b"src/a".to_vec()], "paths"),
            (vec![b"src/a".to_vec(), b"src/a".to_vec()], "paths"),
            (vec![b"src\\a".to_vec()], "path"),
            (vec![b".".to_vec()], "path"),
            (vec![b"..".to_vec()], "path"),
            (vec![b"src//a".to_vec()], "path"),
            (vec![b"src/\x80".to_vec()], "path"),
            (vec![Vec::new()], "path"),
            (vec![long_segment], "path"),
            (vec![long_path], "path"),
        ];
        for (paths, field) in cases {
            let mut bad = base.clone();
            bad.paths = paths;
            assert!(matches!(
                payload(bad.clone()).encode(),
                Err(KernelError::InvalidParams(_))
            ));
            assert_eq!(
                Payload::<AgentChangeWarrant>::decode(&unchecked_payload(&bad)),
                Err(DecodeError::InvalidValue { field })
            );
        }
    }

    #[test]
    fn agent_change_warrant_rejects_too_many_paths_before_allocation() {
        let r = record(KeyId([1; 48]));
        let mut e = Encoder::new(DomainTag::AGENT_CHANGE_WARRANT);
        strict_header().encode_into(&mut e);
        e.bytes(&r.warrant_id);
        e.bytes(&r.nonce);
        e.bytes(&r.repository);
        e.bytes(&r.branch_or_target);
        e.bytes(&r.run);
        e.bytes(&r.delegation);
        e.bytes(r.agent_key.as_bytes());
        e.bytes(r.delegator_key.as_bytes());
        e.u64(r.action.code());
        let mut bytes = e.finish().unwrap();
        bytes.extend_from_slice(&(MAX_WARRANT_PATHS as u32 + 1).to_be_bytes());
        assert_eq!(
            Payload::<AgentChangeWarrant>::decode(&bytes),
            Err(DecodeError::InvalidValue { field: "paths" })
        );
    }

    #[test]
    fn agent_change_warrant_use_key_and_object_id_are_deterministic() {
        let key = KeyPair::generate(Profile::Strict).unwrap();
        let r = record(key.key_id());
        let signed = sign_warrant(&r, &key, Profile::Strict).unwrap();
        for alg in HashAlgorithm::ALL {
            assert_eq!(
                warrant_object_id(&signed, alg),
                ObjectId::of_encoded(alg, &signed.payload)
            );
            assert_eq!(
                warrant_object_id(&signed, alg).digest(),
                signed.entry_id(alg).as_slice()
            );
        }
        let expected_input = [
            r.repository.as_slice(),
            r.warrant_id.as_slice(),
            r.proposal.digest(),
        ]
        .concat();
        assert_eq!(
            r.use_key.digest(),
            HashAlgorithm::Sha384.digest(&expected_input)
        );
        assert!(
            compute_use_key(HashAlgorithm::Sha384, &[1; 15], &r.warrant_id, &r.proposal).is_err()
        );
    }

    #[test]
    fn agent_change_warrant_decode_preserves_typed_wire_errors() {
        let p = payload(record(KeyId([1; 48])));
        let encoded = p.encode().unwrap();
        assert_eq!(
            Payload::<AgentChangeWarrant>::decode(&encoded[..encoded.len() - 1]),
            Err(DecodeError::LengthExceedsInput)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            Payload::<AgentChangeWarrant>::decode(&trailing),
            Err(DecodeError::TrailingBytes)
        );
        assert!(matches!(
            Payload::<AgentChangeWarrant>::decode(b"pqvcs/action/v1\0"),
            Err(DecodeError::UnknownRecord { .. })
        ));
    }
}
