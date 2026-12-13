//! Composite and strict signatures (Requirement 6), following RFC 10073
//! sections 3.2 and 3.3 for the composite algorithm.
//!
//! ```text
//! PREFIX = "CompositeAlgorithmSignatures2025"          (32 ASCII bytes)
//! LABEL  = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
//! M'     = PREFIX || LABEL || 0x00 || SHA-512(payload)  (empty application context)
//! mldsa  = ML-DSA-87.Sign(sk, M', ctx = LABEL)          RFC algorithm
//!        | ML-DSA-87.Sign(sk, M', ctx = empty)          interim algorithm
//! ecdsa  = ECDSA-P384-SHA384.Sign(sk, M')               DER
//! sig    = mldsa (4,627 bytes) || ecdsa (DER, at most 104 bytes)
//! ```
//!
//! Strict signatures are `ML-DSA-87.Sign(sk, payload, ctx = empty)`.
//!
//! Verification fails closed: a composite signature passes only if both halves
//! verify over the same `M'`. Errors name the failing half for debugging only.
//!
//! **Strict DER (Requirement 6.9).** AWS-LC's `ECDSA_P384_SHA384_ASN1`
//! verifier rejects every non-DER encoding (long-form lengths, extra or
//! missing leading zeros, trailing bytes), so no re-encoding is needed here.
//! `tests/integration/backend_malleability.rs` checks this directly against AWS-LC and fails if an
//! upgrade relaxes it. High-S values are accepted on purpose (design.md,
//! "Signature-bytes rule"): the RFC 10073 vectors themselves are high-S.

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_ASN1};

use super::backend::{backend_of, default_backend, MlDsaBackend, MLDSA87_SIGNATURE_LEN};
use super::keys::{KeyPair, PublicKey, SigAlgorithm};
use crate::error::{KernelError, SigError};

/// RFC 10073 section 3.2 prefix.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for `id-MLDSA87-ECDSA-P384-SHA512`, also the ML-DSA context.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
/// Largest DER ECDSA P-384 signature: `30 66 02 31 <49> 02 31 <49>`.
pub const MAX_ECDSA_P384_DER_LEN: usize = 104;

/// A signature and the algorithm it was made under.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    alg: SigAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    /// A signature read from storage or the network. Not checked until verified.
    pub fn new(alg: SigAlgorithm, bytes: Vec<u8>) -> Self {
        Self { alg, bytes }
    }

    /// The algorithm the signature claims.
    pub fn alg(&self) -> SigAlgorithm {
        self.alg
    }

    /// The signature bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The RFC 10073 composite message `M'` for `payload`, with an empty application context.
pub fn composite_message(payload: &[u8]) -> Vec<u8> {
    let hash = digest::digest(&digest::SHA512, payload);
    let mut m = Vec::with_capacity(
        COMPOSITE_PREFIX
            .len()
            .saturating_add(COMPOSITE_LABEL.len())
            .saturating_add(1)
            .saturating_add(hash.as_ref().len()),
    );
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(0); // length of the empty application context
    m.extend_from_slice(hash.as_ref());
    m
}

/// The ML-DSA context string for a composite algorithm: the label for the
/// RFC algorithm, empty for the interim one.
fn mldsa_context(alg: SigAlgorithm) -> &'static [u8] {
    match alg {
        SigAlgorithm::CompositeMlDsa87EcdsaP384 => COMPOSITE_LABEL,
        SigAlgorithm::InterimMlDsa87EcdsaP384 | SigAlgorithm::MlDsa87 => b"",
    }
}

impl KeyPair {
    /// Signs `payload` under the algorithm this key is bound to.
    pub fn sign(&self, payload: &[u8]) -> Result<Signature, KernelError> {
        self.sign_as(self.alg(), payload)
    }

    /// Signs `payload` under `alg`, which must be the algorithm this key is
    /// bound to; otherwise [`SigError::AlgorithmMismatch`] (Requirement 5.8).
    pub fn sign_as(&self, alg: SigAlgorithm, payload: &[u8]) -> Result<Signature, KernelError> {
        self.check_algorithm(alg)?;
        let mldsa_sk = self.mldsa_private();
        let backend = backend_of(mldsa_sk);
        let bytes = if alg.is_composite() {
            let ecdsa_sk = self.ecdsa_private().ok_or(KernelError::InvalidParams(
                "composite key has no ECDSA half",
            ))?;
            let m = composite_message(payload);
            // A backend without context support refuses the RFC label, so an
            // interim signature is never produced under the RFC ID (Requirement 6.6).
            let mut sig = backend.sign(mldsa_sk, &m, mldsa_context(alg))?;
            let ecdsa = ecdsa_sk
                .key()
                .sign(&SystemRandom::new(), &m)
                .map_err(|_| KernelError::InvalidParams("ECDSA P-384 signing failed"))?;
            sig.extend_from_slice(ecdsa.as_ref());
            sig
        } else {
            backend.sign(mldsa_sk, payload, b"")?
        };
        Ok(Signature { alg, bytes })
    }
}

/// Verifies `sig` over `payload` with `pk`, using this build's ML-DSA backend.
///
/// - [`SigError::AlgorithmMismatch`] if the signature's algorithm is not the
///   one the key is bound to.
/// - [`SigError::Malformed`] if the signature can't be split into a 4,627-byte
///   ML-DSA-87 half and a 1 to 104-byte DER ECDSA half (composite), or is not
///   4,627 bytes (strict).
/// - [`SigError::MlDsaFailed`], [`SigError::EcdsaFailed`] or
///   [`SigError::StrictFailed`] if a check fails.
pub fn verify_signature(pk: &PublicKey, payload: &[u8], sig: &Signature) -> Result<(), SigError> {
    verify_with(default_backend(), pk, payload, sig)
}

/// [`verify_signature`] with an explicit ML-DSA backend.
pub fn verify_with(
    backend: &dyn MlDsaBackend,
    pk: &PublicKey,
    payload: &[u8],
    sig: &Signature,
) -> Result<(), SigError> {
    if sig.alg != pk.alg() {
        return Err(SigError::AlgorithmMismatch);
    }
    if sig.alg.is_composite() {
        let ecdsa_pk = pk.ecdsa().ok_or(SigError::Malformed)?;
        let (mldsa_sig, ecdsa_sig) = sig
            .bytes
            .split_at_checked(MLDSA87_SIGNATURE_LEN)
            .ok_or(SigError::Malformed)?;
        if ecdsa_sig.is_empty() || ecdsa_sig.len() > MAX_ECDSA_P384_DER_LEN {
            return Err(SigError::Malformed);
        }
        let m = composite_message(payload);
        backend.verify(pk.mldsa(), &m, mldsa_sig, mldsa_context(sig.alg))?;
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa_pk)
            .verify(&m, ecdsa_sig)
            .map_err(|_| SigError::EcdsaFailed)
    } else {
        match backend.verify(pk.mldsa(), payload, &sig.bytes, b"") {
            Ok(()) => Ok(()),
            Err(SigError::MlDsaFailed) => Err(SigError::StrictFailed),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::crypto::backend::AwsLcRsBackend;
    use crate::crypto::keys::{
        composite_algorithm_for, default_composite_algorithm, EcdsaPrivate, MlDsaPrivate, Profile,
        MLDSA_SEED_LEN,
    };

    fn field(text: &str, name: &str) -> Vec<u8> {
        let line = text
            .lines()
            .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
            .unwrap();
        hex::decode(line.split_once(" = ").unwrap().1).unwrap()
    }

    const COMPOSITE: &str = include_str!("../../vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");
    const MLDSA87: &str = include_str!("../../vectors/rfc10073/id-ml-dsa-87.txt");

    fn rfc_key_pair(alg: SigAlgorithm) -> KeyPair {
        let sk = field(COMPOSITE, "sk");
        let (seed, ec_der) = sk.split_at(MLDSA_SEED_LEN);
        let mldsa = MlDsaPrivate::from_seed(seed.try_into().unwrap()).unwrap();
        let ecdsa = EcdsaPrivate::from_private_key_der(ec_der).unwrap();
        KeyPair::from_parts(alg, mldsa, Some(ecdsa)).unwrap()
    }

    #[test]
    fn composite_message_layout() {
        let m = composite_message(b"payload");
        assert_eq!(m.len(), 32 + 33 + 1 + 64);
        assert_eq!(&m[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&m[32..65], b"COMPSIG-MLDSA87-ECDSA-P384-SHA512");
        assert_eq!(m[65], 0);
        assert_eq!(
            &m[66..],
            digest::digest(&digest::SHA512, b"payload").as_ref()
        );
    }

    #[test]
    fn algorithm_id_selection_per_backend() {
        assert_eq!(
            composite_algorithm_for(&AwsLcRsBackend),
            SigAlgorithm::InterimMlDsa87EcdsaP384
        );
        #[cfg(feature = "mldsa-context")]
        assert_eq!(
            composite_algorithm_for(&crate::crypto::backend::AwsLcSysContextBackend),
            SigAlgorithm::CompositeMlDsa87EcdsaP384
        );
        assert_eq!(
            default_composite_algorithm(),
            composite_algorithm_for(default_backend())
        );
        let k = KeyPair::generate(Profile::Default).unwrap();
        let sig = k.sign(b"p").unwrap();
        assert_eq!(sig.alg(), default_composite_algorithm());
        if default_backend().supports_context() {
            assert_eq!(sig.alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
        } else {
            assert_eq!(sig.alg(), SigAlgorithm::InterimMlDsa87EcdsaP384);
        }
    }

    #[test]
    fn sign_and_verify_round_trip_for_every_algorithm_this_build_can_sign() {
        let mut keys = vec![
            KeyPair::generate(Profile::Default).unwrap(),
            KeyPair::generate(Profile::Strict).unwrap(),
            KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384).unwrap(),
        ];
        if default_backend().supports_context() {
            keys.push(
                KeyPair::generate_composite(SigAlgorithm::CompositeMlDsa87EcdsaP384).unwrap(),
            );
        }
        for k in &keys {
            let sig = k.sign(b"payload").unwrap();
            assert_eq!(sig.alg(), k.alg());
            if k.alg().is_composite() {
                assert!(sig.bytes().len() > MLDSA87_SIGNATURE_LEN);
                assert!(sig.bytes().len() <= MLDSA87_SIGNATURE_LEN + MAX_ECDSA_P384_DER_LEN);
                assert_eq!(sig.bytes()[MLDSA87_SIGNATURE_LEN], 0x30, "DER sequence");
            } else {
                assert_eq!(sig.bytes().len(), MLDSA87_SIGNATURE_LEN);
            }
            verify_signature(k.public(), b"payload", &sig).unwrap();
            assert!(verify_signature(k.public(), b"payloaD", &sig).is_err());
        }
    }

    #[test]
    fn signing_under_another_algorithm_is_refused() {
        let k = KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384).unwrap();
        for other in [
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
            SigAlgorithm::MlDsa87,
        ] {
            assert!(matches!(
                k.sign_as(other, b"p"),
                Err(KernelError::Signature(SigError::AlgorithmMismatch))
            ));
        }
        let s = KeyPair::generate(Profile::Strict).unwrap();
        assert!(matches!(
            s.sign_as(SigAlgorithm::InterimMlDsa87EcdsaP384, b"p"),
            Err(KernelError::Signature(SigError::AlgorithmMismatch))
        ));
    }

    #[test]
    fn signature_algorithm_must_match_the_key_binding() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let sig = k.sign(b"p").unwrap();
        for other in SigAlgorithm::ALL {
            if other != sig.alg() {
                let relabeled = Signature::new(other, sig.bytes().to_vec());
                assert_eq!(
                    verify_signature(k.public(), b"p", &relabeled),
                    Err(SigError::AlgorithmMismatch)
                );
            }
        }
    }

    #[test]
    fn interim_signature_labeled_with_the_rfc_id_is_rejected() {
        // The same component keys bound to each algorithm.
        let interim = rfc_key_pair(SigAlgorithm::InterimMlDsa87EcdsaP384);
        let rfc_pk = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384)
            .public()
            .clone();
        let sig = interim.sign(b"p").unwrap();
        verify_signature(interim.public(), b"p", &sig).unwrap();
        let relabeled = Signature::new(
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
            sig.bytes().to_vec(),
        );
        assert_eq!(
            verify_signature(&rfc_pk, b"p", &relabeled),
            Err(SigError::MlDsaFailed)
        );
    }

    #[test]
    fn both_halves_are_required() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let sig = k.sign(b"p").unwrap();
        let (mldsa, ecdsa) = sig.bytes().split_at(MLDSA87_SIGNATURE_LEN);
        let alg = sig.alg();
        for bytes in [
            mldsa.to_vec(),
            ecdsa.to_vec(),
            Vec::new(),
            [mldsa, ecdsa, &[0]].concat(),
            [mldsa, &[0x30; MAX_ECDSA_P384_DER_LEN + 1][..]].concat(),
        ] {
            assert!(verify_signature(k.public(), b"p", &Signature::new(alg, bytes)).is_err());
        }
        let mut bad = sig.bytes().to_vec();
        bad[0] ^= 1;
        assert_eq!(
            verify_signature(k.public(), b"p", &Signature::new(alg, bad)),
            Err(SigError::MlDsaFailed)
        );
        let mut bad = sig.bytes().to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify_signature(k.public(), b"p", &Signature::new(alg, bad)),
            Err(SigError::EcdsaFailed)
        );
    }

    #[test]
    fn strict_failures_are_reported_as_strict() {
        let k = KeyPair::generate(Profile::Strict).unwrap();
        let sig = k.sign(b"p").unwrap();
        assert_eq!(
            verify_signature(k.public(), b"q", &sig),
            Err(SigError::StrictFailed)
        );
        let short = Signature::new(SigAlgorithm::MlDsa87, sig.bytes()[1..].to_vec());
        assert_eq!(
            verify_signature(k.public(), b"p", &short),
            Err(SigError::Malformed)
        );
    }

    #[test]
    fn strict_signature_is_pure_mldsa_over_the_payload() {
        // The standalone RFC 10073 ML-DSA-87 vector is pure ML-DSA-87 with an
        // empty context, which is exactly the Strict_Profile signature.
        let pk = PublicKey::strict(&field(MLDSA87, "pk")).unwrap();
        let m = field(MLDSA87, "m");
        let s = Signature::new(SigAlgorithm::MlDsa87, field(MLDSA87, "s"));
        verify_signature(&pk, &m, &s).unwrap();
        for b in [&AwsLcRsBackend as &dyn MlDsaBackend, default_backend()] {
            verify_with(b, &pk, &m, &s).unwrap();
        }
    }

    #[cfg(feature = "mldsa-context")]
    #[test]
    fn rfc_private_key_signs_and_the_rfc_vector_verifies_through_the_kernel() {
        // RFC 10073 Appendix E: verify `s`, then load `sk`, sign and verify.
        let k = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384);
        assert_eq!(k.public().encode(), field(COMPOSITE, "pk"));
        let m = field(COMPOSITE, "m");
        let s = Signature::new(
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
            field(COMPOSITE, "s"),
        );
        verify_signature(k.public(), &m, &s).unwrap();
        let fresh = k.sign(&m).unwrap();
        verify_signature(k.public(), &m, &fresh).unwrap();
    }

    #[test]
    fn a_backend_without_context_support_never_signs_under_the_rfc_id() {
        // A key generated by aws-lc-rs and bound to the RFC algorithm can't sign:
        // the backend refuses the label rather than producing an interim signature.
        let mldsa = AwsLcRsBackend.generate().unwrap();
        let ecdsa = EcdsaPrivate::generate().unwrap();
        let k = KeyPair::from_parts(SigAlgorithm::CompositeMlDsa87EcdsaP384, mldsa, Some(ecdsa))
            .unwrap();
        assert!(matches!(k.sign(b"p"), Err(KernelError::ContextUnavailable)));
    }
}
