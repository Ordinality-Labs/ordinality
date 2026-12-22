//! Signed payloads: the signed header, [`SignedRecord`] and the binding checks
//! (Requirements 7 and 8.3, 8.4).
//!
//! Every signed record's payload is:
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | H1 | domain tag | raw tag bytes (not length-prefixed) |
//! | H2 | profile ID | bytes |
//! | H3 | algorithm ID | bytes |
//! | H4 | component Key_IDs | list<bytes> (ML-DSA first, then ECDSA for composite) |
//!
//! followed by the record type's own fields in their fixed order. The
//! Entry_ID is the hash of the payload alone; signature bytes are never part
//! of it (Requirement 8.3).

use std::fmt;
use std::marker::PhantomData;

pub mod action;
pub mod agent_change_warrant;
pub mod delegation;
pub mod hosted_policy;
pub mod identity;
pub mod localop;
pub mod stored;
pub mod warrant_enforcement;

pub use action::{ActionRecord, ActionScope, ActionType, Base};
pub use agent_change_warrant::{
    compute_use_key, sign_warrant, verify_warrant_device_signature, warrant_object_id,
    AgentChangeWarrant,
};
pub use delegation::{DelegationRecord, DelegationScope};
pub use hosted_policy::{
    HostedPolicyDecision, HostedPolicyRelease, HOSTED_POLICY_DIGEST_LEN,
    HOSTED_POLICY_REPOSITORY_LEN, MAX_HOSTED_POLICY_BYTES, MAX_HOSTED_POLICY_DECISION_FRAMES,
    MAX_HOSTED_POLICY_DECISION_FRAME_BYTES, MAX_HOSTED_POLICY_TARGET_BYTES,
};
pub use identity::{ApprovalRecord, ApproverRole, IdentityChange, IdentityRecord};
pub use localop::{op_id, op_type, previous_operation_hash, LocalOperationRecord};
pub use stored::{PublicKeyFile, StoredRecord};
pub use warrant_enforcement::{
    enforce_warrant, AcceptedWarrantUse, WarrantContext, WarrantEnforcementError,
    WarrantEnforcementResult, WarrantUseState,
};

use crate::crypto::{
    verify_signature, KeyId, KeyPair, Profile, PublicKey, SigAlgorithm, Signature,
};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError, SigError};
use crate::hash::HashAlgorithm;

/// A record type that is signed: a domain tag and fields that follow the signed header.
pub trait Signable: Sized {
    /// The record type's domain tag.
    const TAG: DomainTag;

    /// Writes the record's fields, in their fixed order, after the header.
    fn encode_fields(&self, e: &mut Encoder);

    /// Reads the fields written by [`encode_fields`](Self::encode_fields).
    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError>;

    /// Checks the decoded record against its signed header. Called by
    /// [`Payload::decode`] after the fields are read. For example, a typed
    /// public key must belong to the header's profile (design.md, "Typed
    /// public keys").
    fn check_header(&self, _header: &SignedHeader) -> Result<(), DecodeError> {
        Ok(())
    }
}

/// The signed header (fields H2 to H4) of a payload.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SignedHeader {
    /// The declared profile.
    pub profile: Profile,
    /// The declared signature algorithm.
    pub alg: SigAlgorithm,
    /// The signing key's component Key_IDs, ML-DSA-87 first.
    pub component_key_ids: Vec<KeyId>,
}

impl SignedHeader {
    /// The header for a signature by `pk`: its profile, algorithm and component Key_IDs.
    pub fn for_key(pk: &PublicKey) -> Self {
        Self {
            profile: pk.profile(),
            alg: pk.alg(),
            component_key_ids: pk
                .component_key_ids()
                .into_iter()
                .map(|(_, id)| id)
                .collect(),
        }
    }

    /// Writes H2 to H4.
    pub fn encode_into(&self, e: &mut Encoder) {
        e.bytes(self.profile.id());
        e.bytes(self.alg.id());
        e.list(&self.component_key_ids, |e, id| e.bytes(id.as_bytes()));
    }

    /// Reads H2 to H4.
    ///
    /// [`DecodeError::InvalidValue`] for an unknown profile or algorithm ID, an
    /// algorithm of another profile, a Key_ID that is not 48 bytes, or the
    /// wrong number of Key_IDs for the algorithm.
    pub fn decode_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let profile = Profile::from_id(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "profile id",
        })?;
        Self::decode_after_profile(profile, d)
    }

    /// Reads H3 and H4 after H2 (`profile`) has already been read and checked.
    pub(crate) fn decode_after_profile(
        profile: Profile,
        d: &mut Decoder<'_>,
    ) -> Result<Self, DecodeError> {
        let alg = SigAlgorithm::from_id(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "algorithm id",
        })?;
        if alg.profile() != profile {
            return Err(DecodeError::InvalidValue {
                field: "algorithm id",
            });
        }
        let component_key_ids = d.list(Decoder::MIN_BYTES_LEN, |d| {
            KeyId::from_slice(d.bytes()?).ok_or(DecodeError::InvalidValue { field: "key id" })
        })?;
        let expected = if alg.is_composite() { 2 } else { 1 };
        if component_key_ids.len() != expected {
            return Err(DecodeError::InvalidValue {
                field: "component key ids",
            });
        }
        Ok(Self {
            profile,
            alg,
            component_key_ids,
        })
    }
}

/// A complete signed payload: the header and the record. Its canonical
/// encoding is exactly the bytes that are signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload<T> {
    /// The signed header.
    pub header: SignedHeader,
    /// The record.
    pub record: T,
}

impl<T: Signable> Canonical for Payload<T> {
    const TAG: DomainTag = T::TAG;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(T::TAG);
        self.header.encode_into(&mut e);
        self.record.encode_fields(&mut e);
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, T::TAG)?;
        let header = SignedHeader::decode_from(&mut d)?;
        let record = T::decode_fields(&mut d)?;
        d.finish()?;
        record.check_header(&header)?;
        Ok(Self { header, record })
    }
}

/// A signed record as stored: the payload bytes and the signature.
pub struct SignedRecord<T> {
    /// The canonical payload bytes that were signed.
    pub payload: Vec<u8>,
    /// The signature over [`payload`](Self::payload).
    pub signature: Signature,
    _t: PhantomData<fn() -> T>,
}

impl<T> fmt::Debug for SignedRecord<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRecord")
            .field("payload_len", &self.payload.len())
            .field("signature_alg", &self.signature.alg())
            .field("signature_len", &self.signature.bytes().len())
            .finish()
    }
}

impl<T> Clone for SignedRecord<T> {
    fn clone(&self) -> Self {
        Self::from_parts(self.payload.clone(), self.signature.clone())
    }
}

impl<T> PartialEq for SignedRecord<T> {
    fn eq(&self, other: &Self) -> bool {
        self.payload == other.payload && self.signature == other.signature
    }
}

impl<T> Eq for SignedRecord<T> {}

impl<T> SignedRecord<T> {
    /// A signed record read from storage. Nothing is checked until
    /// [`verify`](Self::verify) or [`decode_record`](Self::decode_record).
    pub fn from_parts(payload: Vec<u8>, signature: Signature) -> Self {
        Self {
            payload,
            signature,
            _t: PhantomData,
        }
    }

    /// The Entry_ID: `alg` applied to the payload bytes only (Requirements 8.3, 8.4).
    pub fn entry_id(&self, alg: HashAlgorithm) -> Vec<u8> {
        alg.digest(&self.payload)
    }
}

impl<T: Signable> SignedRecord<T> {
    /// Signs `record` with `key` under `profile`.
    ///
    /// The header declares `profile`, the key's algorithm and its component
    /// Key_IDs (Requirement 7.1). [`KernelError::ProfileMismatch`] if the key
    /// belongs to the other profile.
    pub fn sign(record: &T, key: &KeyPair, profile: Profile) -> Result<Self, KernelError> {
        if key.profile() != profile {
            return Err(KernelError::ProfileMismatch {
                expected: profile,
                found: key.profile().id().to_vec(),
            });
        }
        let payload = encode_payload(&SignedHeader::for_key(key.public()), record)?;
        let signature = key.sign(&payload)?;
        Ok(Self::from_parts(payload, signature))
    }

    /// Decodes the payload into its record.
    pub fn decode_record(&self) -> Result<T, DecodeError> {
        self.decode_payload().map(|p| p.record)
    }

    /// Decodes the payload into its header and record.
    pub fn decode_payload(&self) -> Result<Payload<T>, DecodeError> {
        Payload::<T>::decode(&self.payload)
    }

    /// Verifies this record under a Verifier configured for `profile`; see [`verify_payload`].
    pub fn verify(&self, profile: Profile, pk: &PublicKey) -> Result<(), KernelError> {
        verify_payload(T::TAG, profile, pk, &self.payload, &self.signature)
    }
}

/// The payload bytes for `record` under `header`, without cloning the record.
fn encode_payload<T: Signable>(header: &SignedHeader, record: &T) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::new(T::TAG);
    header.encode_into(&mut e);
    record.encode_fields(&mut e);
    e.finish()
}

/// Checks a signed payload of record type `tag` for a Verifier configured for
/// `profile`. The header is checked first, in this order:
///
/// 1. the tag is `tag` ([`DecodeError::UnknownRecord`] otherwise);
/// 2. the declared profile ID is `profile`'s ([`KernelError::ProfileMismatch`],
///    Requirements 7.5, 7.6);
/// 3. the declared algorithm is the signature's ([`SigError::AlgorithmMismatch`]);
/// 4. the declared component Key_IDs are `pk`'s ([`SigError::KeyIdMismatch`],
///    Requirement 7.3).
///
/// Only then is the signature verified (Requirements 6.8, 7.2, 7.4, 7.7).
pub fn verify_payload(
    tag: DomainTag,
    profile: Profile,
    pk: &PublicKey,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), KernelError> {
    let mut d = Decoder::new(payload, tag)?;
    let declared_profile = d.bytes()?;
    if declared_profile != profile.id() {
        return Err(KernelError::ProfileMismatch {
            expected: profile,
            found: declared_profile.to_vec(),
        });
    }
    let declared_alg = d.bytes()?;
    if declared_alg != sig.alg().id() || sig.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    let declared_ids = d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes())?;
    let expected_ids = pk.component_key_ids();
    if declared_ids.len() != expected_ids.len()
        || declared_ids
            .iter()
            .zip(&expected_ids)
            .any(|(declared, (_, id))| *declared != id.as_bytes().as_slice())
    {
        return Err(SigError::KeyIdMismatch.into());
    }
    verify_signature(pk, payload, sig)?;
    Ok(())
}

/// Like [`verify_payload`], but reuses a pre-parsed [`ParsedVerifyKey`] and
/// per-worker [`VerifyScratch`] instead of re-parsing the public key and
/// recomputing component Key_IDs.
pub(crate) fn verify_payload_with_parsed_key(
    tag: DomainTag,
    profile: Profile,
    parsed_key: &crate::crypto::sign::ParsedVerifyKey,
    scratch: &mut crate::crypto::sign::VerifyScratch,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), KernelError> {
    let mut d = Decoder::new(payload, tag)?;
    let declared_profile = d.bytes()?;
    if declared_profile != profile.id() {
        return Err(KernelError::ProfileMismatch {
            expected: profile,
            found: declared_profile.to_vec(),
        });
    }
    let declared_alg = d.bytes()?;
    if declared_alg != sig.alg().id() || sig.alg().profile() != profile {
        return Err(SigError::AlgorithmMismatch.into());
    }
    let declared_ids = d.list(Decoder::MIN_BYTES_LEN, |d| d.bytes())?;
    if !parsed_key.matches_declared_key_ids(&declared_ids) {
        return Err(SigError::KeyIdMismatch.into());
    }
    parsed_key.verify_signature(scratch, payload, sig)?;
    Ok(())
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::crypto::{default_composite_algorithm, MLDSA87_SIGNATURE_LEN};

    /// A minimal signed record for these tests.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Note {
        text: Vec<u8>,
        n: u64,
    }

    impl Signable for Note {
        const TAG: DomainTag = DomainTag::ACTION;
        fn encode_fields(&self, e: &mut Encoder) {
            e.bytes(&self.text);
            e.u64(self.n);
        }
        fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
            Ok(Self {
                text: d.bytes()?.to_vec(),
                n: d.u64()?,
            })
        }
    }

    fn note() -> Note {
        Note {
            text: b"hello".to_vec(),
            n: 7,
        }
    }

    #[test]
    fn header_layout() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
        let ids = k.public().component_key_ids();
        let alg = default_composite_algorithm();
        let mut expected = b"pqvcs/action/v1\0".to_vec();
        for b in [Profile::Default.id(), alg.id()] {
            expected.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
            expected.extend_from_slice(b);
        }
        expected.extend_from_slice(&[0, 0, 0, 2]);
        for (_, id) in &ids {
            expected.extend_from_slice(&[0, 0, 0, 48]);
            expected.extend_from_slice(id.as_bytes());
        }
        expected.extend_from_slice(&[0, 0, 0, 5]);
        expected.extend_from_slice(b"hello");
        expected.extend_from_slice(&7u64.to_be_bytes());
        assert_eq!(r.payload, expected);

        let p = r.decode_payload().unwrap();
        assert_eq!(p.header, SignedHeader::for_key(k.public()));
        assert_eq!(p.record, note());
        assert_eq!(Payload::<Note>::decode(&p.encode().unwrap()).unwrap(), p);
    }

    #[test]
    fn sign_verify_and_entry_id() {
        for profile in Profile::ALL {
            let k = KeyPair::generate(profile).unwrap();
            let a = SignedRecord::sign(&note(), &k, profile).unwrap();
            a.verify(profile, k.public()).unwrap();
            let b = SignedRecord::sign(&note(), &k, profile).unwrap();
            assert_eq!(a.payload, b.payload);
            for alg in HashAlgorithm::ALL {
                assert_eq!(a.entry_id(alg), alg.digest(&a.payload));
                assert_eq!(a.entry_id(alg), b.entry_id(alg));
            }
        }
    }

    #[test]
    fn signing_with_a_key_of_the_other_profile_is_refused() {
        let k = KeyPair::generate(Profile::Strict).unwrap();
        assert!(matches!(
            SignedRecord::sign(&note(), &k, Profile::Default),
            Err(KernelError::ProfileMismatch { .. })
        ));
    }

    #[test]
    fn verifier_profile_must_match_the_declared_profile() {
        for (signed, configured) in [
            (Profile::Default, Profile::Strict),
            (Profile::Strict, Profile::Default),
        ] {
            let k = KeyPair::generate(signed).unwrap();
            let r = SignedRecord::sign(&note(), &k, signed).unwrap();
            match r.verify(configured, k.public()) {
                Err(KernelError::ProfileMismatch { expected, found }) => {
                    assert_eq!(expected, configured);
                    assert_eq!(found, signed.id());
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn declared_key_ids_must_match_the_supplied_key() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let other = KeyPair::generate(Profile::Default).unwrap();
        let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
        assert!(matches!(
            r.verify(Profile::Default, other.public()),
            Err(KernelError::Signature(SigError::KeyIdMismatch))
        ));
    }

    #[test]
    fn declared_algorithm_must_match_the_signature() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
        for alg in SigAlgorithm::ALL {
            if alg == r.signature.alg() {
                continue;
            }
            let relabeled: SignedRecord<Note> = SignedRecord::from_parts(
                r.payload.clone(),
                Signature::new(alg, r.signature.bytes().to_vec()),
            );
            assert!(matches!(
                relabeled.verify(Profile::Default, k.public()),
                Err(KernelError::Signature(SigError::AlgorithmMismatch))
            ));
        }
    }

    #[test]
    fn other_record_types_and_bad_headers_are_rejected() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
        assert!(matches!(
            verify_payload(
                DomainTag::IDENTITY,
                Profile::Default,
                k.public(),
                &r.payload,
                &r.signature
            ),
            Err(KernelError::Decode(DecodeError::UnknownRecord { .. }))
        ));
        assert!(matches!(
            verify_payload(
                DomainTag::ACTION,
                Profile::Default,
                k.public(),
                b"pqvcs/action/v1\0",
                &r.signature
            ),
            Err(KernelError::Decode(DecodeError::Truncated))
        ));
    }

    #[test]
    fn stripped_ecdsa_half_is_rejected() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let r = SignedRecord::sign(&note(), &k, Profile::Default).unwrap();
        let stripped: SignedRecord<Note> = SignedRecord::from_parts(
            r.payload.clone(),
            Signature::new(
                r.signature.alg(),
                r.signature.bytes()[..MLDSA87_SIGNATURE_LEN].to_vec(),
            ),
        );
        assert!(matches!(
            stripped.verify(Profile::Default, k.public()),
            Err(KernelError::Signature(SigError::Malformed))
        ));
    }

    #[test]
    fn header_decoding_rejects_inconsistent_headers() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let ids = SignedHeader::for_key(k.public()).component_key_ids;
        let cases = [
            (Profile::Default, SigAlgorithm::MlDsa87, ids.clone()),
            (Profile::Strict, default_composite_algorithm(), ids.clone()),
            (
                Profile::Default,
                default_composite_algorithm(),
                ids[..1].to_vec(),
            ),
            (Profile::Strict, SigAlgorithm::MlDsa87, ids.clone()),
        ];
        for (profile, alg, component_key_ids) in cases {
            let p = Payload {
                header: SignedHeader {
                    profile,
                    alg,
                    component_key_ids,
                },
                record: note(),
            };
            assert!(matches!(
                Payload::<Note>::decode(&p.encode().unwrap()),
                Err(DecodeError::InvalidValue { .. })
            ));
        }
        let mut e = Encoder::new(DomainTag::ACTION);
        e.bytes(b"pqvcs-profile-other");
        let bytes = e.finish().unwrap();
        assert_eq!(
            Payload::<Note>::decode(&bytes),
            Err(DecodeError::InvalidValue {
                field: "profile id"
            })
        );
    }

    #[test]
    fn debug_shows_sizes_only() {
        let k = KeyPair::generate(Profile::Strict).unwrap();
        let r = SignedRecord::sign(&note(), &k, Profile::Strict).unwrap();
        assert_eq!(
            format!("{r:?}"),
            format!(
                "SignedRecord {{ payload_len: {}, signature_alg: MlDsa87, signature_len: 4627 }}",
                r.payload.len()
            )
        );
    }
}
