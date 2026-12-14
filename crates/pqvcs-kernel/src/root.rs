//! The root signer interface and Log_Key_Certificates (Requirements 13 and 10.10).
//!
//! A [`RootSigner`] holds a root or release key behind four operations: return
//! the public key, sign a digest, report how many signatures remain, and
//! attest its state. It has no operation that returns a private key or
//! private state (Requirement 13.2), so an HSM-backed signer can replace
//! [`TestRootSigner`] without changing any caller.
//!
//! A [`LogKeyCertificate`] names a Log_Key's Key_ID, Profile and validity
//! period. [`issue_log_key_certificate`] has a root sign it:
//!
//! ```text
//! digest = SHA-384(ROOT_DIGEST tag || enc_bytes(canonical certificate))
//! ```
//!
//! and passes `digest` to [`RootSigner::sign`]. The certificate itself is
//! encoded under `pqvcs/logkeycert/v1`:
//!
//! | # | Field | Type |
//! | --- | --- | --- |
//! | 1 | log Key_ID | bytes (48) |
//! | 2 | log public key | Typed_Public_Key: algorithm ID (bytes), then key (bytes) |
//! | 3 | profile ID | bytes |
//! | 4 | not-before | u64 |
//! | 5 | not-after | u64 |
//! | 6 | root Key_ID | bytes (48) |
//!
//! The decoder rebuilds the log key with the binding its algorithm ID names,
//! never another one, and rejects the certificate unless that key has the
//! stated log Key_ID and belongs to the stated profile (Requirements 5.9, 5.10).
#[cfg(all(debug_assertions, any(test, feature = "test-utils")))]
use std::fmt;

#[cfg(all(debug_assertions, any(test, feature = "test-utils")))]
use crate::crypto::KeyPair;
use crate::crypto::{KeyId, Profile, PublicKey, Signature};
use crate::encoding::{Canonical, Decoder, DomainTag, Encoder};
use crate::error::{DecodeError, KernelError};
use crate::hash::HashAlgorithm;

/// How many more signatures a root signer can make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remaining {
    /// There is no limit.
    Unlimited,
    /// Exactly this many signatures are left, for example a stateful hash-based key.
    Count(u64),
}

/// A root signature, with the one-time key index when the signer's scheme has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSignature {
    /// The signature over the digest.
    pub signature: Signature,
    /// The one-time key index used, for stateful schemes. `None` for stateless ones.
    pub one_time_index: Option<u64>,
}

/// A signer's account of its own state. It holds no private key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateAttestation {
    /// What kind of signer made this attestation.
    pub kind: &'static str,
    /// Signatures remaining.
    pub remaining: Remaining,
    /// Signer-specific public detail.
    pub detail: Vec<u8>,
}

/// The interface for root and release keys (Requirement 13.1).
///
/// There is deliberately no method that exports a private key or private
/// state (Requirement 13.2).
pub trait RootSigner {
    /// The root public key.
    fn public_key(&self) -> &PublicKey;
    /// Signs a digest.
    fn sign(&self, digest: &[u8]) -> Result<RootSignature, KernelError>;
    /// How many signatures remain.
    fn remaining_signatures(&self) -> Remaining;
    /// The signer's state attestation.
    fn attest_state(&self) -> StateAttestation;
}

/// A software root signer for tests only: a Default_Profile composite key held
/// in memory (Requirements 13.3 to 13.5).
#[cfg(all(debug_assertions, any(test, feature = "test-utils")))]
pub struct TestRootSigner {
    key: KeyPair,
}

#[cfg(all(debug_assertions, any(test, feature = "test-utils")))]
impl fmt::Debug for TestRootSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `KeyPair`'s Debug prints its Key_ID only (Requirement 14.3).
        f.debug_struct("TestRootSigner")
            .field("key", &self.key)
            .finish()
    }
}

#[cfg(all(debug_assertions, any(test, feature = "test-utils")))]
impl TestRootSigner {
    /// A signer with a fresh Default_Profile composite key.
    ///
    /// `production` is the caller's production flag. [`KernelError::ProductionProfile`]
    /// if it is set: this signer must never run in production (Requirement 13.5).
    pub fn new(production: bool) -> Result<Self, KernelError> {
        if production {
            return Err(KernelError::ProductionProfile);
        }
        Ok(Self {
            key: KeyPair::generate(Profile::Default)?,
        })
    }
}

#[cfg(all(debug_assertions, any(test, feature = "test-utils")))]
impl RootSigner for TestRootSigner {
    fn public_key(&self) -> &PublicKey {
        self.key.public()
    }

    /// Signs `digest` with the composite key (Requirement 13.3).
    fn sign(&self, digest: &[u8]) -> Result<RootSignature, KernelError> {
        Ok(RootSignature {
            signature: self.key.sign(digest)?,
            one_time_index: None,
        })
    }

    /// Always [`Remaining::Unlimited`] (Requirement 13.4).
    fn remaining_signatures(&self) -> Remaining {
        Remaining::Unlimited
    }

    fn attest_state(&self) -> StateAttestation {
        StateAttestation {
            kind: "test-software-root",
            remaining: self.remaining_signatures(),
            detail: Vec::new(),
        }
    }
}

/// A root-signed statement that a key may sign checkpoints for a period.
///
/// The Key_ID and profile are derived from the public key, so a certificate
/// can't name one key and carry another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogKeyCertificate {
    /// The Log_Key's public key.
    pub log_public_key: PublicKey,
    /// Start of the validity period, in milliseconds since the Unix epoch.
    pub not_before: u64,
    /// End of the validity period, in milliseconds since the Unix epoch.
    pub not_after: u64,
    /// The Key_ID of the root key that signs the certificate.
    pub root_key_id: KeyId,
}

impl LogKeyCertificate {
    /// The Log_Key's Key_ID.
    pub fn log_key_id(&self) -> KeyId {
        self.log_public_key.key_id()
    }

    /// The Log_Key's profile.
    pub fn profile(&self) -> Profile {
        self.log_public_key.profile()
    }
}

impl Canonical for LogKeyCertificate {
    const TAG: DomainTag = DomainTag::LOG_KEY_CERT;

    fn encode(&self) -> Result<Vec<u8>, KernelError> {
        let mut e = Encoder::new(Self::TAG);
        e.bytes(self.log_key_id().as_bytes());
        self.log_public_key.encode_typed_into(&mut e);
        e.bytes(self.profile().id());
        e.u64(self.not_before);
        e.u64(self.not_after);
        e.bytes(self.root_key_id.as_bytes());
        e.finish()
    }

    /// [`DecodeError::InvalidValue`] for a Key_ID that isn't 48 bytes, an
    /// unknown profile, a typed log key with an unknown algorithm or the wrong
    /// length for it, a log key of another profile than the stated one, or a
    /// log key whose Key_ID isn't the stated log Key_ID. The typed key is
    /// checked as it is read; the other values after the whole record is read.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Decoder::new(bytes, Self::TAG)?;
        let log_key_id = d.bytes()?;
        let log_public_key = PublicKey::decode_typed_from(&mut d)?;
        let profile = d.bytes()?;
        let not_before = d.u64()?;
        let not_after = d.u64()?;
        let root_key_id = d.bytes()?;
        d.finish()?;
        let invalid = |field| DecodeError::InvalidValue { field };
        let log_key_id = KeyId::from_slice(log_key_id).ok_or(invalid("log key id"))?;
        let profile = Profile::from_id(profile).ok_or(invalid("profile id"))?;
        let root_key_id = KeyId::from_slice(root_key_id).ok_or(invalid("root key id"))?;
        if log_public_key.profile() != profile {
            return Err(invalid("public key profile"));
        }
        if log_public_key.key_id() != log_key_id {
            return Err(invalid("log public key"));
        }
        Ok(Self {
            log_public_key,
            not_before,
            not_after,
            root_key_id,
        })
    }
}

/// The digest a root signs for a certificate: SHA-384 of the `ROOT_DIGEST`-tagged
/// encoding, which is the tag followed by the certificate's canonical bytes as
/// one byte string.
pub fn log_key_certificate_digest(certificate: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::new(DomainTag::ROOT_DIGEST);
    e.bytes(certificate);
    Ok(HashAlgorithm::Sha384.digest(&e.finish()?))
}

/// A certificate as issued: its canonical bytes and the root's signature.
///
/// The bytes are kept as signed, so a verifier checks exactly what was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLogKeyCertificate {
    /// The canonical `pqvcs/logkeycert/v1` bytes.
    pub certificate: Vec<u8>,
    /// The root's signature over [`digest`](Self::digest).
    pub signature: RootSignature,
}

impl SignedLogKeyCertificate {
    /// The digest the root signed.
    pub fn digest(&self) -> Result<Vec<u8>, KernelError> {
        log_key_certificate_digest(&self.certificate)
    }

    /// Decodes the certificate. This does not check the signature.
    pub fn decode_certificate(&self) -> Result<LogKeyCertificate, DecodeError> {
        LogKeyCertificate::decode(&self.certificate)
    }
}

/// Has `root` sign `cert` (Requirement 13.6).
///
/// [`KernelError::Certificate`] if `cert.root_key_id` is not `root`'s Key_ID or
/// the validity period ends before it starts.
pub fn issue_log_key_certificate(
    root: &dyn RootSigner,
    cert: &LogKeyCertificate,
) -> Result<SignedLogKeyCertificate, KernelError> {
    if cert.root_key_id != root.public_key().key_id() {
        return Err(KernelError::Certificate(
            "certificate does not name the signing root key",
        ));
    }
    if cert.not_before > cert.not_after {
        return Err(KernelError::Certificate(
            "validity period ends before it starts",
        ));
    }
    let certificate = cert.encode()?;
    let signature = root.sign(&log_key_certificate_digest(&certificate)?)?;
    Ok(SignedLogKeyCertificate {
        certificate,
        signature,
    })
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::crypto::{default_composite_algorithm, verify_signature, SigAlgorithm};

    fn log_key(profile: Profile) -> PublicKey {
        KeyPair::generate(profile).unwrap().public().clone()
    }

    fn cert_for(root: &TestRootSigner, log_pk: PublicKey) -> LogKeyCertificate {
        LogKeyCertificate {
            log_public_key: log_pk,
            not_before: 1_000,
            not_after: 2_000,
            root_key_id: root.public_key().key_id(),
        }
    }

    #[test]
    fn production_flag_is_refused() {
        assert!(matches!(
            TestRootSigner::new(true),
            Err(KernelError::ProductionProfile)
        ));
        assert!(TestRootSigner::new(false).is_ok());
    }

    #[test]
    fn signs_digests_with_a_default_profile_composite_key() {
        let root = TestRootSigner::new(false).unwrap();
        let pk = root.public_key();
        assert_eq!(pk.profile(), Profile::Default);
        assert_eq!(pk.alg(), default_composite_algorithm());
        assert!(pk.alg().is_composite());
        let digest = HashAlgorithm::Sha384.digest(b"digest");
        let signed = root.sign(&digest).unwrap();
        assert_eq!(signed.one_time_index, None);
        assert_eq!(signed.signature.alg(), pk.alg());
        verify_signature(pk, &digest, &signed.signature).unwrap();
        let other = HashAlgorithm::Sha384.digest(b"other");
        assert!(verify_signature(pk, &other, &signed.signature).is_err());
    }

    #[test]
    fn remaining_signatures_are_unlimited() {
        let root = TestRootSigner::new(false).unwrap();
        assert_eq!(root.remaining_signatures(), Remaining::Unlimited);
        // Signing doesn't use anything up.
        root.sign(b"a").unwrap();
        root.sign(b"b").unwrap();
        assert_eq!(root.remaining_signatures(), Remaining::Unlimited);
    }

    #[test]
    fn attestation_reports_the_test_signer_and_no_private_state() {
        let root = TestRootSigner::new(false).unwrap();
        let a = root.attest_state();
        assert_eq!(a.kind, "test-software-root");
        assert_eq!(a.remaining, Remaining::Unlimited);
        assert!(a.detail.is_empty());
    }

    #[test]
    fn debug_prints_only_the_key_id() {
        let root = TestRootSigner::new(false).unwrap();
        let text = format!("{root:?}");
        assert!(text.contains(&hex::encode(root.public_key().key_id().as_bytes())));
        assert!(text.len() < 300, "{text}");
    }

    #[test]
    fn the_trait_object_signs_like_the_signer() {
        let root = TestRootSigner::new(false).unwrap();
        let dynamic: &dyn RootSigner = &root;
        let sig = dynamic.sign(b"d").unwrap();
        verify_signature(dynamic.public_key(), b"d", &sig.signature).unwrap();
    }

    #[test]
    fn certificate_layout() {
        let pk = PublicKey::strict(&[7; 2592]).unwrap();
        let cert = LogKeyCertificate {
            log_public_key: pk.clone(),
            not_before: 5,
            not_after: 9,
            root_key_id: KeyId([3; 48]),
        };
        let mut expected = b"pqvcs/logkeycert/v1\0".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 48]);
        expected.extend_from_slice(pk.key_id().as_bytes());
        expected.extend_from_slice(&[0, 0, 0, 9]);
        expected.extend_from_slice(b"ML-DSA-87");
        expected.extend_from_slice(&[0, 0, 0x0a, 0x20]);
        expected.extend_from_slice(&[7; 2592]);
        expected.extend_from_slice(&[0, 0, 0, 23]);
        expected.extend_from_slice(b"pqvcs-profile-strict-v1");
        expected.extend_from_slice(&5u64.to_be_bytes());
        expected.extend_from_slice(&9u64.to_be_bytes());
        expected.extend_from_slice(&[0, 0, 0, 48]);
        expected.extend_from_slice(&[3; 48]);
        assert_eq!(cert.encode().unwrap(), expected);
        assert_eq!(LogKeyCertificate::decode(&expected).unwrap(), cert);
        assert_eq!(cert.log_key_id(), pk.key_id());
        assert_eq!(cert.profile(), Profile::Strict);
    }

    #[test]
    fn certificates_round_trip_for_every_key_binding() {
        let mut keys = vec![
            log_key(Profile::Default),
            log_key(Profile::Strict),
            KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384)
                .unwrap()
                .public()
                .clone(),
        ];
        if default_composite_algorithm() == SigAlgorithm::CompositeMlDsa87EcdsaP384 {
            keys.push(
                KeyPair::generate_composite(SigAlgorithm::CompositeMlDsa87EcdsaP384)
                    .unwrap()
                    .public()
                    .clone(),
            );
        }
        for pk in keys {
            let cert = LogKeyCertificate {
                log_public_key: pk,
                not_before: 0,
                not_after: u64::MAX,
                root_key_id: KeyId([9; 48]),
            };
            let decoded = LogKeyCertificate::decode(&cert.encode().unwrap()).unwrap();
            assert_eq!(decoded, cert);
            assert_eq!(decoded.log_public_key.alg(), cert.log_public_key.alg());
        }
    }

    /// A certificate written field by field, with the typed key as given.
    fn raw_cert(id: &[u8], alg: &[u8], key: &[u8], profile: &[u8], root: &[u8]) -> Vec<u8> {
        let mut e = Encoder::new(DomainTag::LOG_KEY_CERT);
        e.bytes(id);
        e.bytes(alg);
        e.bytes(key);
        e.bytes(profile);
        e.u64(1);
        e.u64(2);
        e.bytes(root);
        e.finish().unwrap()
    }

    #[test]
    fn decoding_rejects_inconsistent_certificates() {
        let pk = log_key(Profile::Default);
        let id = pk.key_id();
        let (alg, key) = (pk.alg().id(), pk.encode());
        let default = Profile::Default.id();
        let invalid = |field| Err(DecodeError::InvalidValue { field });
        let decode = |b: Vec<u8>| LogKeyCertificate::decode(&b);
        assert!(decode(raw_cert(id.as_bytes(), alg, &key, default, &[1; 48])).is_ok());

        // The stated Key_ID is not the key's.
        let mut other_id = *id.as_bytes();
        other_id[0] ^= 1;
        assert_eq!(
            decode(raw_cert(&other_id, alg, &key, default, &[1; 48])),
            invalid("log public key")
        );
        // Another profile's ID for a composite key.
        assert_eq!(
            decode(raw_cert(
                id.as_bytes(),
                alg,
                &key,
                Profile::Strict.id(),
                &[1; 48]
            )),
            invalid("public key profile")
        );
        // An unknown profile, and Key_IDs of the wrong length.
        assert_eq!(
            decode(raw_cert(
                id.as_bytes(),
                alg,
                &key,
                b"pqvcs-profile-other",
                &[1; 48]
            )),
            invalid("profile id")
        );
        assert_eq!(
            decode(raw_cert(&[0; 47], alg, &key, default, &[1; 48])),
            invalid("log key id")
        );
        assert_eq!(
            decode(raw_cert(id.as_bytes(), alg, &key, default, &[1; 49])),
            invalid("root key id")
        );
        // An unknown algorithm, and a key of the wrong length for its algorithm.
        for bad_alg in [&b"ML-DSA-65"[..], b""] {
            assert_eq!(
                decode(raw_cert(id.as_bytes(), bad_alg, &key, default, &[1; 48])),
                invalid("public key algorithm")
            );
        }
        assert_eq!(
            decode(raw_cert(
                id.as_bytes(),
                alg,
                &key[..key.len() - 1],
                default,
                &[1; 48]
            )),
            invalid("public key")
        );
        assert_eq!(
            decode(raw_cert(
                id.as_bytes(),
                SigAlgorithm::MlDsa87.id(),
                &key,
                default,
                &[1; 48]
            )),
            invalid("public key")
        );

        // Trailing bytes and every strict prefix of a good certificate.
        let good = LogKeyCertificate {
            log_public_key: pk.clone(),
            not_before: 1,
            not_after: 2,
            root_key_id: KeyId([1; 48]),
        }
        .encode()
        .unwrap();
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(
            LogKeyCertificate::decode(&longer),
            Err(DecodeError::TrailingBytes)
        );
        for n in 0..good.len() {
            assert!(
                matches!(
                    LogKeyCertificate::decode(&good[..n]),
                    Err(DecodeError::Truncated
                        | DecodeError::LengthExceedsInput
                        | DecodeError::CountExceedsInput)
                ),
                "prefix of {n} bytes"
            );
        }
    }

    #[test]
    fn the_binding_is_taken_from_the_certificate_not_guessed() {
        // The same key bytes under the interim ID, with the RFC-bound Key_ID:
        // rejected, although the other binding would match the Key_ID.
        let ecdsa = crate::crypto::keys::test_ecdsa_point(5);
        let rfc = PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, &[5; 2592], &ecdsa)
            .unwrap();
        let interim = SigAlgorithm::InterimMlDsa87EcdsaP384;
        let bytes = raw_cert(
            rfc.key_id().as_bytes(),
            interim.id(),
            &rfc.encode(),
            Profile::Default.id(),
            &[1; 48],
        );
        assert_eq!(
            LogKeyCertificate::decode(&bytes),
            Err(DecodeError::InvalidValue {
                field: "log public key"
            })
        );
        // Named with its own binding, it decodes to that binding.
        let bytes = raw_cert(
            rfc.key_id().as_bytes(),
            rfc.alg().id(),
            &rfc.encode(),
            Profile::Default.id(),
            &[1; 48],
        );
        assert_eq!(
            LogKeyCertificate::decode(&bytes).unwrap().log_public_key,
            rfc
        );
    }

    #[test]
    fn root_digest_is_sha384_of_the_tagged_encoding() {
        let digest = log_key_certificate_digest(b"abc").unwrap();
        let mut expected = b"pqvcs/rootdigest/v1\0".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 3]);
        expected.extend_from_slice(b"abc");
        assert_eq!(digest, HashAlgorithm::Sha384.digest(&expected));
        assert_eq!(digest.len(), 48);
    }

    #[test]
    fn issued_certificates_carry_the_roots_signature_over_the_root_digest() {
        let root = TestRootSigner::new(false).unwrap();
        let cert = cert_for(&root, log_key(Profile::Default));
        let issued = issue_log_key_certificate(&root, &cert).unwrap();
        assert_eq!(issued.certificate, cert.encode().unwrap());
        assert_eq!(issued.decode_certificate().unwrap(), cert);
        let digest = issued.digest().unwrap();
        assert_eq!(
            digest,
            log_key_certificate_digest(&cert.encode().unwrap()).unwrap()
        );
        verify_signature(root.public_key(), &digest, &issued.signature.signature).unwrap();
        // The signature is over the digest, not over the certificate bytes.
        assert!(verify_signature(
            root.public_key(),
            &issued.certificate,
            &issued.signature.signature
        )
        .is_err());
        // Another certificate's digest doesn't verify.
        let mut other = cert.clone();
        other.not_after += 1;
        let other_digest = log_key_certificate_digest(&other.encode().unwrap()).unwrap();
        assert!(verify_signature(
            root.public_key(),
            &other_digest,
            &issued.signature.signature
        )
        .is_err());
    }

    #[test]
    fn issuing_refuses_a_certificate_that_names_another_root() {
        let root = TestRootSigner::new(false).unwrap();
        let other = TestRootSigner::new(false).unwrap();
        let cert = cert_for(&other, log_key(Profile::Strict));
        assert!(matches!(
            issue_log_key_certificate(&root, &cert),
            Err(KernelError::Certificate(_))
        ));
    }

    #[test]
    fn issuing_refuses_an_inverted_validity_period() {
        let root = TestRootSigner::new(false).unwrap();
        let mut cert = cert_for(&root, log_key(Profile::Default));
        cert.not_before = 3;
        cert.not_after = 2;
        assert!(matches!(
            issue_log_key_certificate(&root, &cert),
            Err(KernelError::Certificate(_))
        ));
        // A single instant is a valid period.
        cert.not_after = 3;
        issue_log_key_certificate(&root, &cert).unwrap();
    }
}
