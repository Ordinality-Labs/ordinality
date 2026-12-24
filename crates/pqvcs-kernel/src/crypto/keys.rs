//! Profiles, algorithm IDs, public keys, key pairs and Key_IDs (Requirement 5).
//!
//! **Key IDs** (design.md "Key IDs"), where `enc` is the canonical
//! length-prefixed byte string of Requirement 1.1:
//!
//! - component: `SHA-384(enc(component_alg) || enc(public_key))`, with
//!   `component_alg` either `ML-DSA-87` or `ECDSA-P384`;
//! - composite: `SHA-384(enc(bound_alg_id) || enc(mldsa_pk) || enc(ecdsa_pk))`,
//!   where `bound_alg_id` is the composite algorithm the key was generated for.
//!
//! A strict (ML-DSA-87 only) key is a single component key, so its Key_ID is
//! its ML-DSA-87 component Key_ID.
//!
//! **One key, one algorithm** (Requirements 5.7, 5.8): a composite key pair is
//! bound to exactly one composite algorithm when it is generated, and signing
//! under any other algorithm fails with [`SigError::AlgorithmMismatch`].

use std::fmt;

use aws_lc_rs::digest;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, ParsedPublicKey, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING,
};

use super::backend::{default_backend, MlDsaBackend};
use crate::encoding::{Decoder, Encoder};
use crate::error::{DecodeError, KernelError, SigError};

#[cfg(feature = "mldsa-context")]
use super::mldsa_ctx::MlDsa87CtxKey;

/// ML-DSA-87 public key length in bytes (FIPS 204, Table 2).
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// ECDSA P-384 uncompressed public point length in bytes (`0x04 || x || y`).
pub const ECDSA_P384_PUBLIC_KEY_LEN: usize = 97;
/// Composite public key length: ML-DSA-87 key followed by the ECDSA point (RFC 10073).
pub const COMPOSITE_PUBLIC_KEY_LEN: usize = MLDSA87_PUBLIC_KEY_LEN + ECDSA_P384_PUBLIC_KEY_LEN;
/// ML-DSA seed length in bytes (FIPS 204, Algorithm 1).
pub const MLDSA_SEED_LEN: usize = 32;

/// The signature policy an entry declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Composite ML-DSA-87 + ECDSA P-384.
    Default,
    /// ML-DSA-87 only.
    Strict,
}

impl Profile {
    /// Every profile.
    pub const ALL: [Self; 2] = [Self::Default, Self::Strict];

    /// The profile ID written in every signed header.
    pub fn id(&self) -> &'static [u8] {
        match self {
            Self::Default => b"pqvcs-profile-default-v1",
            Self::Strict => b"pqvcs-profile-strict-v1",
        }
    }

    /// The profile with exactly this ID.
    pub fn from_id(id: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.id() == id)
    }
}

/// A signature algorithm a signed header can declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigAlgorithm {
    /// RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` (OID 1.3.6.1.5.5.7.6.49).
    /// Needs the ML-DSA context-string capability.
    CompositeMlDsa87EcdsaP384,
    /// `pqvcs-interim-MLDSA87-ECDSA-P384-SHA512`: the RFC construction with an
    /// empty ML-DSA context. Not RFC 10073 compatible, so it has its own ID.
    InterimMlDsa87EcdsaP384,
    /// `ML-DSA-87`: pure ML-DSA-87, the Strict_Profile algorithm.
    MlDsa87,
}

impl SigAlgorithm {
    /// Every algorithm.
    pub const ALL: [Self; 3] = [
        Self::CompositeMlDsa87EcdsaP384,
        Self::InterimMlDsa87EcdsaP384,
        Self::MlDsa87,
    ];

    /// The algorithm ID written in signed headers and composite Key_IDs.
    pub fn id(&self) -> &'static [u8] {
        match self {
            Self::CompositeMlDsa87EcdsaP384 => b"id-MLDSA87-ECDSA-P384-SHA512",
            Self::InterimMlDsa87EcdsaP384 => b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512",
            Self::MlDsa87 => b"ML-DSA-87",
        }
    }

    /// The algorithm with exactly this ID.
    pub fn from_id(id: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.id() == id)
    }

    /// The profile this algorithm belongs to.
    pub fn profile(&self) -> Profile {
        match self {
            Self::CompositeMlDsa87EcdsaP384 | Self::InterimMlDsa87EcdsaP384 => Profile::Default,
            Self::MlDsa87 => Profile::Strict,
        }
    }

    /// Whether this is a composite (ML-DSA-87 + ECDSA P-384) algorithm.
    pub fn is_composite(&self) -> bool {
        self.profile() == Profile::Default
    }
}

/// One component of a key: ML-DSA-87 or ECDSA P-384.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigAlgorithmComponent {
    /// ML-DSA-87.
    MlDsa87,
    /// ECDSA P-384.
    EcdsaP384,
}

impl SigAlgorithmComponent {
    /// The component algorithm ID used in component Key_IDs.
    pub fn id(&self) -> &'static [u8] {
        match self {
            Self::MlDsa87 => b"ML-DSA-87",
            Self::EcdsaP384 => b"ECDSA-P384",
        }
    }
}

/// A Key_ID: always SHA-384, independent of the repository hash (Requirements 5.3, 5.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; 48]);

impl KeyId {
    /// Key_ID length in bytes.
    pub const LEN: usize = 48;

    /// A Key_ID from exactly 48 bytes.
    pub fn from_slice(b: &[u8]) -> Option<Self> {
        b.try_into().ok().map(Self)
    }

    /// The raw bytes.
    pub fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", hex::encode(self.0))
    }
}

/// Feeds `enc_bytes(b)` (4-byte big-endian length, then the bytes) into `ctx`.
///
/// Every input here is an algorithm ID or a validated public key, far below
/// `u32::MAX` bytes.
fn update_enc(ctx: &mut digest::Context, b: &[u8]) {
    let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
    ctx.update(&len.to_be_bytes());
    ctx.update(b);
}

fn finish_key_id(ctx: digest::Context) -> KeyId {
    let d = ctx.finish();
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    KeyId(out)
}

/// The component Key_ID of one component public key (Requirement 5.3).
pub fn component_key_id(component: SigAlgorithmComponent, public_key: &[u8]) -> KeyId {
    let mut ctx = digest::Context::new(&digest::SHA384);
    update_enc(&mut ctx, component.id());
    update_enc(&mut ctx, public_key);
    finish_key_id(ctx)
}

/// The composite Key_ID of a key bound to `alg` (Requirement 5.4).
fn composite_key_id(alg: SigAlgorithm, mldsa: &[u8], ecdsa: &[u8]) -> KeyId {
    let mut ctx = digest::Context::new(&digest::SHA384);
    update_enc(&mut ctx, alg.id());
    update_enc(&mut ctx, mldsa);
    update_enc(&mut ctx, ecdsa);
    finish_key_id(ctx)
}

/// A public key, bound to one signature algorithm.
///
/// Composite keys hold an ML-DSA-87 key (2,592 bytes) and an uncompressed
/// ECDSA P-384 point (97 bytes). Strict keys hold the ML-DSA-87 key only.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    alg: SigAlgorithm,
    mldsa: Vec<u8>,
    /// Empty for strict keys.
    ecdsa: Vec<u8>,
    key_id: KeyId,
    mldsa_key_id: KeyId,
    ecdsa_key_id: Option<KeyId>,
}

impl PublicKey {
    /// A composite public key bound to the composite algorithm `alg`.
    ///
    /// [`SigError::Malformed`] if `alg` is not composite, the ML-DSA key is
    /// not 2,592 bytes, or the ECDSA key is not a 97-byte uncompressed point
    /// on P-384 (Requirement 5.11). AWS-LC checks the point: both coordinates
    /// below the field prime, and on the curve.
    pub fn composite(alg: SigAlgorithm, mldsa: &[u8], ecdsa: &[u8]) -> Result<Self, SigError> {
        if !alg.is_composite()
            || mldsa.len() != MLDSA87_PUBLIC_KEY_LEN
            || ecdsa.len() != ECDSA_P384_PUBLIC_KEY_LEN
            || ecdsa.first() != Some(&0x04)
        {
            return Err(SigError::Malformed);
        }
        // The 0x04 prefix rules out the DER (0x30) form AWS-LC would also take.
        ParsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa).map_err(|_| SigError::Malformed)?;
        let key_id = composite_key_id(alg, mldsa, ecdsa);
        let mldsa_key_id = component_key_id(SigAlgorithmComponent::MlDsa87, mldsa);
        let ecdsa_key_id = Some(component_key_id(SigAlgorithmComponent::EcdsaP384, ecdsa));
        Ok(Self {
            alg,
            mldsa: mldsa.to_vec(),
            ecdsa: ecdsa.to_vec(),
            key_id,
            mldsa_key_id,
            ecdsa_key_id,
        })
    }

    /// A strict (ML-DSA-87 only) public key. [`SigError::Malformed`] unless 2,592 bytes.
    pub fn strict(mldsa: &[u8]) -> Result<Self, SigError> {
        if mldsa.len() != MLDSA87_PUBLIC_KEY_LEN {
            return Err(SigError::Malformed);
        }
        let mldsa_key_id = component_key_id(SigAlgorithmComponent::MlDsa87, mldsa);
        Ok(Self {
            alg: SigAlgorithm::MlDsa87,
            mldsa: mldsa.to_vec(),
            ecdsa: Vec::new(),
            key_id: mldsa_key_id,
            mldsa_key_id,
            ecdsa_key_id: None,
        })
    }

    /// Parses the [`encode`](Self::encode) form of a key bound to `alg`.
    pub fn from_encoded(alg: SigAlgorithm, bytes: &[u8]) -> Result<Self, SigError> {
        if alg.is_composite() {
            let (mldsa, ecdsa) = bytes
                .split_at_checked(MLDSA87_PUBLIC_KEY_LEN)
                .ok_or(SigError::Malformed)?;
            Self::composite(alg, mldsa, ecdsa)
        } else {
            Self::strict(bytes)
        }
    }

    /// The algorithm this key is bound to.
    pub fn alg(&self) -> SigAlgorithm {
        self.alg
    }

    /// The key's profile.
    pub fn profile(&self) -> Profile {
        self.alg.profile()
    }

    /// The ML-DSA-87 public key (2,592 bytes).
    pub fn mldsa(&self) -> &[u8] {
        &self.mldsa
    }

    /// The ECDSA P-384 uncompressed point (97 bytes), for composite keys.
    pub fn ecdsa(&self) -> Option<&[u8]> {
        if self.alg.is_composite() {
            Some(&self.ecdsa)
        } else {
            None
        }
    }

    /// The encoded public key: composite keys are the ML-DSA-87 key followed
    /// by the ECDSA point, 2,689 bytes (Requirement 5.5); strict keys are the
    /// ML-DSA-87 key.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.mldsa.len().saturating_add(self.ecdsa.len()));
        out.extend_from_slice(&self.mldsa);
        out.extend_from_slice(&self.ecdsa);
        out
    }

    /// The key's Key_ID: the composite Key_ID for composite keys, the ML-DSA-87
    /// component Key_ID for strict keys.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The component Key_IDs, ML-DSA-87 first, then ECDSA P-384 for composite keys.
    pub fn component_key_ids(&self) -> Vec<(SigAlgorithmComponent, KeyId)> {
        let mut out = Vec::with_capacity(if self.ecdsa_key_id.is_some() { 2 } else { 1 });
        out.push((SigAlgorithmComponent::MlDsa87, self.mldsa_key_id));
        if let Some(ecdsa) = self.ecdsa_key_id {
            out.push((SigAlgorithmComponent::EcdsaP384, ecdsa));
        }
        out
    }

    /// The precomputed component Key_IDs without allocating.
    pub(crate) fn component_key_id_pair(&self) -> (KeyId, Option<KeyId>) {
        (self.mldsa_key_id, self.ecdsa_key_id)
    }
}

/// **Typed public keys** (Requirements 5.9, 5.10): a key carried inside a
/// record is two byte strings, the algorithm ID it is bound to, then its
/// [`encode`](PublicKey::encode) form. Decoding rebuilds the key with exactly
/// that binding; it never tries another one.
impl PublicKey {
    /// Writes the Typed_Public_Key form: algorithm ID (bytes), then key encoding (bytes).
    pub fn encode_typed_into(&self, e: &mut Encoder) {
        e.bytes(self.alg.id());
        e.bytes_concat(&self.mldsa, &self.ecdsa);
    }

    /// Reads a Typed_Public_Key.
    ///
    /// [`DecodeError::InvalidValue`] if the algorithm ID is unknown or the key
    /// has the wrong length or form for that algorithm.
    pub fn decode_typed_from(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let alg = SigAlgorithm::from_id(d.bytes()?).ok_or(DecodeError::InvalidValue {
            field: "public key algorithm",
        })?;
        let key = d.bytes()?;
        Self::from_encoded(alg, key).map_err(|_| DecodeError::InvalidValue {
            field: "public key",
        })
    }

    /// Writes an optional Typed_Public_Key: two empty byte strings when absent.
    pub fn encode_optional_typed_into(pk: Option<&Self>, e: &mut Encoder) {
        match pk {
            Some(pk) => pk.encode_typed_into(e),
            None => {
                e.absent();
                e.absent();
            }
        }
    }

    /// Reads an optional Typed_Public_Key: `None` if both byte strings are empty.
    pub fn decode_optional_typed_from(d: &mut Decoder<'_>) -> Result<Option<Self>, DecodeError> {
        let alg_id = d.bytes()?;
        let key = d.bytes()?;
        if alg_id.is_empty() && key.is_empty() {
            return Ok(None);
        }
        let alg = SigAlgorithm::from_id(alg_id).ok_or(DecodeError::InvalidValue {
            field: "public key algorithm",
        })?;
        Self::from_encoded(alg, key)
            .map(Some)
            .map_err(|_| DecodeError::InvalidValue {
                field: "public key",
            })
    }
}

/// The composite algorithm new Default_Profile keys are bound to in this build:
/// the RFC 10073 ID when the ML-DSA context-string capability is available,
/// otherwise the interim ID (Requirements 6.5, 6.6).
pub fn default_composite_algorithm() -> SigAlgorithm {
    composite_algorithm_for(default_backend())
}

/// The composite algorithm a backend can sign under: the RFC 10073 ID only
/// with context-string support, otherwise the interim ID (Requirements 6.5, 6.6).
pub fn composite_algorithm_for(backend: &dyn MlDsaBackend) -> SigAlgorithm {
    if backend.supports_context() {
        SigAlgorithm::CompositeMlDsa87EcdsaP384
    } else {
        SigAlgorithm::InterimMlDsa87EcdsaP384
    }
}

pub(crate) enum MlDsaInner {
    /// Generated by `aws-lc-rs`; empty-context signing only.
    AwsLcRs(aws_lc_rs::signature::PqdsaKeyPair),
    /// Generated and held inside AWS-LC through `aws-lc-sys`; any context.
    #[cfg(feature = "mldsa-context")]
    Context(MlDsa87CtxKey),
}

/// An ML-DSA-87 private key. Private bytes are never exported: only keys made
/// by [`KeyPair::generate_exportable`] keep their seed, and only inside a
/// [`SecretKey`](super::secret::SecretKey).
pub struct MlDsaPrivate {
    inner: MlDsaInner,
    key_id: KeyId,
}

impl fmt::Debug for MlDsaPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The public component Key_ID only (Requirement 14.3).
        f.debug_struct("MlDsaPrivate")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl MlDsaPrivate {
    pub(crate) fn from_inner(inner: MlDsaInner) -> Result<Self, KernelError> {
        let public = match &inner {
            MlDsaInner::AwsLcRs(k) => k.public_key().as_ref(),
            #[cfg(feature = "mldsa-context")]
            MlDsaInner::Context(k) => k.public_key(),
        };
        if public.len() != MLDSA87_PUBLIC_KEY_LEN {
            return Err(KernelError::InvalidParams(
                "ML-DSA-87 public key has the wrong length",
            ));
        }
        let key_id = component_key_id(SigAlgorithmComponent::MlDsa87, public);
        Ok(Self { inner, key_id })
    }

    /// The backend-specific key.
    pub(crate) fn inner(&self) -> &MlDsaInner {
        &self.inner
    }

    /// Rebuilds a key from its FIPS 204 seed with this build's default backend:
    /// exportable keys and known-answer tests.
    pub(crate) fn from_seed(seed: &[u8; MLDSA_SEED_LEN]) -> Result<Self, KernelError> {
        default_backend().from_seed(seed)
    }

    /// The raw ML-DSA-87 public key.
    pub(crate) fn public_key(&self) -> &[u8] {
        match &self.inner {
            MlDsaInner::AwsLcRs(k) => k.public_key().as_ref(),
            #[cfg(feature = "mldsa-context")]
            MlDsaInner::Context(k) => k.public_key(),
        }
    }
}

/// An ECDSA P-384 private key. Private bytes are never exported: only keys made
/// by [`KeyPair::generate_exportable`] keep their scalar, and only inside a
/// [`SecretKey`](super::secret::SecretKey).
pub struct EcdsaPrivate {
    key: EcdsaKeyPair,
    key_id: KeyId,
}

impl fmt::Debug for EcdsaPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The public component Key_ID only (Requirement 14.3).
        f.debug_struct("EcdsaPrivate")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl EcdsaPrivate {
    pub(crate) fn from_key(key: EcdsaKeyPair) -> Result<Self, KernelError> {
        let public = key.public_key().as_ref();
        if public.len() != ECDSA_P384_PUBLIC_KEY_LEN {
            return Err(KernelError::InvalidParams(
                "ECDSA P-384 public key has the wrong length",
            ));
        }
        let key_id = component_key_id(SigAlgorithmComponent::EcdsaP384, public);
        Ok(Self { key, key_id })
    }

    pub(crate) fn generate() -> Result<Self, KernelError> {
        let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING)
            .map_err(|_| KernelError::InvalidParams("ECDSA P-384 key generation failed"))?;
        Self::from_key(key)
    }

    /// Loads an RFC 5915 `ECPrivateKey`. AWS-LC also accepts other forms
    /// (`docs/spike-onramp-keys.md`, finding 5), so a caller loading untrusted
    /// bytes checks the exact form first, as `SecretKey` does.
    pub(crate) fn from_private_key_der(der: &[u8]) -> Result<Self, KernelError> {
        let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, der)
            .map_err(|_| KernelError::InvalidParams("ECDSA P-384 private key rejected"))?;
        Self::from_key(key)
    }

    /// The uncompressed public point.
    pub(crate) fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    /// The `aws-lc-rs` key, for signing.
    pub(crate) fn key(&self) -> &EcdsaKeyPair {
        &self.key
    }
}

/// The uncompressed P-384 point `n·G` for `n` from 1 to 255 (tests only): a
/// valid public point, deterministic and without key generation.
#[cfg(test)]
pub(crate) fn test_ecdsa_point(n: u8) -> Vec<u8> {
    assert_ne!(n, 0);
    // RFC 5915 ECPrivateKey: version 1, the 48-byte scalar, curve secp384r1.
    let mut der = vec![0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
    der.extend_from_slice(&[0; 47]);
    der.push(n);
    der.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    EcdsaPrivate::from_private_key_der(&der)
        .unwrap()
        .public_key()
        .to_vec()
}

/// A key pair held in memory. It has no export method: only
/// [`KeyPair::generate_exportable`] returns the private key, as a
/// [`SecretKey`](super::secret::SecretKey) next to the pair, and keys from
/// [`generate`](Self::generate) and [`generate_composite`](Self::generate_composite)
/// can never be exported (on-ramp Requirement 2.10). `Debug` prints only its
/// Key_ID (Requirement 14.3).
pub struct KeyPair {
    public: PublicKey,
    key_id: KeyId,
    mldsa: MlDsaPrivate,
    /// Present exactly for composite keys.
    ecdsa: Option<EcdsaPrivate>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl KeyPair {
    /// Generates a fresh key pair for `profile` (Requirements 5.1, 5.2).
    ///
    /// Default_Profile keys are bound to [`default_composite_algorithm`].
    pub fn generate(profile: Profile) -> Result<Self, KernelError> {
        match profile {
            Profile::Default => Self::generate_composite(default_composite_algorithm()),
            Profile::Strict => {
                Self::from_parts(SigAlgorithm::MlDsa87, default_backend().generate()?, None)
            }
        }
    }

    /// Generates a fresh composite key pair bound to `alg` (Requirement 5.7).
    ///
    /// - [`KernelError::InvalidParams`] if `alg` is not composite.
    /// - [`KernelError::ContextUnavailable`] for the RFC 10073 algorithm in a
    ///   build without the ML-DSA context-string capability, which could
    ///   never sign under it.
    pub fn generate_composite(alg: SigAlgorithm) -> Result<Self, KernelError> {
        if !alg.is_composite() {
            return Err(KernelError::InvalidParams(
                "composite key requested for a non-composite algorithm",
            ));
        }
        if alg == SigAlgorithm::CompositeMlDsa87EcdsaP384 && !default_backend().supports_context() {
            return Err(KernelError::ContextUnavailable);
        }
        Self::from_parts(
            alg,
            default_backend().generate()?,
            Some(EcdsaPrivate::generate()?),
        )
    }

    /// Assembles a key pair. `ecdsa` must be present exactly when `alg` is composite.
    pub(crate) fn from_parts(
        alg: SigAlgorithm,
        mldsa: MlDsaPrivate,
        ecdsa: Option<EcdsaPrivate>,
    ) -> Result<Self, KernelError> {
        let public = match &ecdsa {
            Some(e) if alg.is_composite() => {
                PublicKey::composite(alg, mldsa.public_key(), e.public_key())?
            }
            None if !alg.is_composite() => PublicKey::strict(mldsa.public_key())?,
            _ => {
                return Err(KernelError::InvalidParams(
                    "key components do not match the algorithm",
                ))
            }
        };
        let key_id = public.key_id();
        Ok(Self {
            public,
            key_id,
            mldsa,
            ecdsa,
        })
    }

    /// The public key.
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The Key_ID.
    pub fn key_id(&self) -> KeyId {
        self.key_id
    }

    /// The algorithm the key is bound to.
    pub fn alg(&self) -> SigAlgorithm {
        self.public.alg()
    }

    /// The key's profile.
    pub fn profile(&self) -> Profile {
        self.public.profile()
    }

    /// Checks that this key may sign under `alg`: it must be the algorithm the
    /// key is bound to, otherwise [`SigError::AlgorithmMismatch`] (Requirement 5.8).
    pub fn check_algorithm(&self, alg: SigAlgorithm) -> Result<(), SigError> {
        if alg == self.alg() {
            Ok(())
        } else {
            Err(SigError::AlgorithmMismatch)
        }
    }

    /// The ML-DSA-87 private half.
    pub(crate) fn mldsa_private(&self) -> &MlDsaPrivate {
        &self.mldsa
    }

    /// The ECDSA P-384 private half, for composite keys.
    pub(crate) fn ecdsa_private(&self) -> Option<&EcdsaPrivate> {
        self.ecdsa.as_ref()
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;

    /// RFC 10073 Appendix E, `id-MLDSA87-ECDSA-P384-SHA512`: `pk` and `sk`.
    fn rfc_composite() -> (Vec<u8>, Vec<u8>) {
        let text = include_str!("../../vectors/rfc10073/id-mldsa87-ecdsa-p384-sha512.txt");
        let field = |name: &str| {
            let line = text
                .lines()
                .find(|l| l.split_once(" = ").map(|(k, _)| k) == Some(name))
                .unwrap();
            hex::decode(line.split_once(" = ").unwrap().1).unwrap()
        };
        (field("pk"), field("sk"))
    }

    fn rfc_key_pair(alg: SigAlgorithm) -> (KeyPair, Vec<u8>) {
        let (_, sk) = rfc_composite();
        let (seed, ec_der) = sk.split_at(MLDSA_SEED_LEN);
        let mldsa = MlDsaPrivate::from_seed(seed.try_into().unwrap()).unwrap();
        let ecdsa = EcdsaPrivate::from_private_key_der(ec_der).unwrap();
        (KeyPair::from_parts(alg, mldsa, Some(ecdsa)).unwrap(), sk)
    }

    #[test]
    fn profile_and_algorithm_ids() {
        assert_eq!(Profile::Default.id(), b"pqvcs-profile-default-v1");
        assert_eq!(Profile::Strict.id(), b"pqvcs-profile-strict-v1");
        assert_eq!(
            SigAlgorithm::CompositeMlDsa87EcdsaP384.id(),
            b"id-MLDSA87-ECDSA-P384-SHA512"
        );
        assert_eq!(
            SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
            b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512"
        );
        assert_eq!(SigAlgorithm::MlDsa87.id(), b"ML-DSA-87");
        assert_eq!(SigAlgorithmComponent::MlDsa87.id(), b"ML-DSA-87");
        assert_eq!(SigAlgorithmComponent::EcdsaP384.id(), b"ECDSA-P384");
        for p in Profile::ALL {
            assert_eq!(Profile::from_id(p.id()), Some(p));
        }
        for a in SigAlgorithm::ALL {
            assert_eq!(SigAlgorithm::from_id(a.id()), Some(a));
        }
        assert_eq!(Profile::from_id(b"pqvcs-profile-default-v2"), None);
        assert_eq!(SigAlgorithm::from_id(b"id-mldsa87-ecdsa-p384-sha512"), None);
    }

    #[test]
    fn default_build_binds_the_spike_choice() {
        let expected = if cfg!(feature = "mldsa-context") {
            SigAlgorithm::CompositeMlDsa87EcdsaP384
        } else {
            SigAlgorithm::InterimMlDsa87EcdsaP384
        };
        assert_eq!(default_composite_algorithm(), expected);
        assert_eq!(KeyPair::generate(Profile::Default).unwrap().alg(), expected);
    }

    #[test]
    fn key_and_public_key_sizes() {
        let k = KeyPair::generate(Profile::Default).unwrap();
        let pk = k.public();
        assert_eq!(pk.mldsa().len(), 2592);
        assert_eq!(pk.ecdsa().unwrap().len(), 97);
        assert_eq!(pk.ecdsa().unwrap()[0], 0x04);
        assert_eq!(pk.encode().len(), 2689);
        assert_eq!(&pk.encode()[..2592], pk.mldsa());
        assert_eq!(&pk.encode()[2592..], pk.ecdsa().unwrap());
        assert_eq!(k.key_id(), pk.key_id());
        assert_eq!(pk.component_key_ids().len(), 2);

        let s = KeyPair::generate(Profile::Strict).unwrap();
        assert_eq!(s.alg(), SigAlgorithm::MlDsa87);
        assert_eq!(s.public().mldsa().len(), 2592);
        assert_eq!(s.public().ecdsa(), None);
        assert_eq!(s.public().encode().len(), 2592);
        let comps = s.public().component_key_ids();
        assert_eq!(comps, vec![(SigAlgorithmComponent::MlDsa87, s.key_id())]);
    }

    #[test]
    fn fresh_keys_differ() {
        let a = KeyPair::generate(Profile::Default).unwrap();
        let b = KeyPair::generate(Profile::Default).unwrap();
        assert_ne!(a.public(), b.public());
        assert_ne!(a.key_id(), b.key_id());
    }

    #[test]
    fn same_public_keys_bound_to_two_algorithms_have_different_key_ids() {
        let (pk, _) = rfc_composite();
        let (m, e) = pk.split_at(2592);
        let rfc = PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, m, e).unwrap();
        let interim = PublicKey::composite(SigAlgorithm::InterimMlDsa87EcdsaP384, m, e).unwrap();
        assert_eq!(rfc.encode(), interim.encode());
        assert_ne!(rfc.key_id(), interim.key_id());
        // The component Key_IDs don't depend on the binding.
        assert_eq!(rfc.component_key_ids(), interim.component_key_ids());
    }

    #[test]
    fn key_signs_only_under_its_bound_algorithm() {
        for alg in [
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
            SigAlgorithm::InterimMlDsa87EcdsaP384,
        ] {
            let (k, _) = rfc_key_pair(alg);
            assert_eq!(k.alg(), alg);
            for other in SigAlgorithm::ALL {
                let r = k.check_algorithm(other);
                if other == alg {
                    assert_eq!(r, Ok(()));
                } else {
                    assert_eq!(r, Err(SigError::AlgorithmMismatch));
                }
            }
        }
        let s = KeyPair::generate(Profile::Strict).unwrap();
        assert_eq!(s.check_algorithm(SigAlgorithm::MlDsa87), Ok(()));
        assert_eq!(
            s.check_algorithm(SigAlgorithm::InterimMlDsa87EcdsaP384),
            Err(SigError::AlgorithmMismatch)
        );
    }

    #[test]
    fn generate_composite_checks_the_algorithm() {
        assert!(matches!(
            KeyPair::generate_composite(SigAlgorithm::MlDsa87),
            Err(KernelError::InvalidParams(_))
        ));
        let interim = KeyPair::generate_composite(SigAlgorithm::InterimMlDsa87EcdsaP384).unwrap();
        assert_eq!(interim.alg(), SigAlgorithm::InterimMlDsa87EcdsaP384);
        let rfc = KeyPair::generate_composite(SigAlgorithm::CompositeMlDsa87EcdsaP384);
        if cfg!(feature = "mldsa-context") {
            assert_eq!(rfc.unwrap().alg(), SigAlgorithm::CompositeMlDsa87EcdsaP384);
        } else {
            assert!(matches!(rfc, Err(KernelError::ContextUnavailable)));
        }
    }

    #[test]
    fn rfc_private_key_reproduces_rfc_public_key() {
        let (pk, _) = rfc_composite();
        let (k, _) = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384);
        assert_eq!(k.public().encode(), pk);
    }

    #[test]
    fn public_key_constructors_validate() {
        let m = vec![1u8; 2592];
        let e = test_ecdsa_point(2);
        let alg = SigAlgorithm::InterimMlDsa87EcdsaP384;
        assert!(PublicKey::composite(alg, &m, &e).is_ok());
        assert_eq!(
            PublicKey::composite(SigAlgorithm::MlDsa87, &m, &e),
            Err(SigError::Malformed)
        );
        assert_eq!(
            PublicKey::composite(alg, &m[1..], &e),
            Err(SigError::Malformed)
        );
        assert_eq!(
            PublicKey::composite(alg, &m, &e[1..]),
            Err(SigError::Malformed)
        );
        let mut compressed = e.clone();
        compressed[0] = 2;
        assert_eq!(
            PublicKey::composite(alg, &m, &compressed),
            Err(SigError::Malformed)
        );
        assert!(PublicKey::strict(&m).is_ok());
        assert_eq!(PublicKey::strict(&m[1..]), Err(SigError::Malformed));

        let pk = PublicKey::composite(alg, &m, &e).unwrap();
        assert_eq!(PublicKey::from_encoded(alg, &pk.encode()), Ok(pk.clone()));
        assert_eq!(
            PublicKey::from_encoded(alg, &pk.encode()[..100]),
            Err(SigError::Malformed)
        );
        let s = PublicKey::strict(&m).unwrap();
        assert_eq!(PublicKey::from_encoded(SigAlgorithm::MlDsa87, &m), Ok(s));
        assert_eq!(
            PublicKey::from_encoded(SigAlgorithm::MlDsa87, &pk.encode()),
            Err(SigError::Malformed)
        );
    }

    #[test]
    fn ecdsa_points_are_validated_at_decode() {
        let (pk, _) = rfc_composite();
        let (m, e) = pk.split_at(2592);
        let alg = SigAlgorithm::CompositeMlDsa87EcdsaP384;
        assert!(PublicKey::composite(alg, m, e).is_ok());
        for n in [1, 2, 255] {
            assert!(PublicKey::composite(alg, m, &test_ecdsa_point(n)).is_ok());
        }
        // y changed by one: off the curve.
        let mut off = e.to_vec();
        *off.last_mut().unwrap() ^= 1;
        // x equal to the field prime p: not a field element.
        let p = hex::decode(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
             ffffffff0000000000000000ffffffff",
        )
        .unwrap();
        let mut x_is_p = e.to_vec();
        x_is_p[1..49].copy_from_slice(&p);
        // All-zero coordinates (not the point at infinity, which has no 0x04 form).
        let mut zeros = vec![0u8; 97];
        zeros[0] = 4;
        for bad in [off, x_is_p, zeros] {
            for a in [alg, SigAlgorithm::InterimMlDsa87EcdsaP384] {
                assert_eq!(PublicKey::composite(a, m, &bad), Err(SigError::Malformed));
                assert_eq!(
                    PublicKey::from_encoded(a, &[m, &bad].concat()),
                    Err(SigError::Malformed)
                );
                assert_eq!(
                    decode_typed(&typed_bytes(a.id(), &[m, &bad].concat())),
                    Err(DecodeError::InvalidValue {
                        field: "public key"
                    })
                );
            }
        }
    }

    fn typed_bytes(alg_id: &[u8], key: &[u8]) -> Vec<u8> {
        let mut e = Encoder::new(crate::encoding::DomainTag::IDENTITY);
        e.bytes(alg_id);
        e.bytes(key);
        e.finish().unwrap()
    }

    fn decode_typed(bytes: &[u8]) -> Result<PublicKey, DecodeError> {
        let mut d = Decoder::new(bytes, crate::encoding::DomainTag::IDENTITY).unwrap();
        let pk = PublicKey::decode_typed_from(&mut d)?;
        d.finish()?;
        Ok(pk)
    }

    #[test]
    fn typed_keys_round_trip_with_their_binding() {
        let (pk, _) = rfc_composite();
        let (m, e) = pk.split_at(2592);
        let keys = [
            PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, m, e).unwrap(),
            PublicKey::composite(SigAlgorithm::InterimMlDsa87EcdsaP384, m, e).unwrap(),
            PublicKey::strict(m).unwrap(),
        ];
        for k in &keys {
            let mut enc = Encoder::new(crate::encoding::DomainTag::IDENTITY);
            k.encode_typed_into(&mut enc);
            let bytes = enc.finish().unwrap();
            assert_eq!(bytes, typed_bytes(k.alg().id(), &k.encode()));
            let back = decode_typed(&bytes).unwrap();
            assert_eq!(&back, k);
            assert_eq!(back.key_id(), k.key_id());
        }
        // The same key bytes under the two composite IDs decode to two keys.
        assert_ne!(keys[0].key_id(), keys[1].key_id());

        let mut enc = Encoder::new(crate::encoding::DomainTag::IDENTITY);
        PublicKey::encode_optional_typed_into(None, &mut enc);
        let bytes = enc.finish().unwrap();
        assert_eq!(bytes, typed_bytes(b"", b""));
        let mut d = Decoder::new(&bytes, crate::encoding::DomainTag::IDENTITY).unwrap();
        assert_eq!(PublicKey::decode_optional_typed_from(&mut d), Ok(None));
    }

    #[test]
    fn typed_keys_with_unknown_algorithms_or_wrong_lengths_are_rejected() {
        let (pk, _) = rfc_composite();
        let alg_err = Err(DecodeError::InvalidValue {
            field: "public key algorithm",
        });
        let key_err = Err(DecodeError::InvalidValue {
            field: "public key",
        });
        for bad_alg in [
            &b"ML-DSA-65"[..],
            b"id-mldsa87-ecdsa-p384-sha512",
            b"ECDSA-P384",
        ] {
            assert_eq!(decode_typed(&typed_bytes(bad_alg, &pk)), alg_err);
        }
        // An empty algorithm with a key present is not "absent".
        let bytes = typed_bytes(b"", &pk);
        let mut d = Decoder::new(&bytes, crate::encoding::DomainTag::IDENTITY).unwrap();
        assert_eq!(
            PublicKey::decode_optional_typed_from(&mut d),
            alg_err.map(Some)
        );
        for (alg, key) in [
            (SigAlgorithm::CompositeMlDsa87EcdsaP384, &pk[..2592]),
            (SigAlgorithm::CompositeMlDsa87EcdsaP384, &pk[..2688]),
            (
                SigAlgorithm::InterimMlDsa87EcdsaP384,
                &[pk.as_slice(), &[0]].concat()[..],
            ),
            (SigAlgorithm::MlDsa87, &pk[..]),
            (SigAlgorithm::MlDsa87, &pk[..2591]),
            (SigAlgorithm::MlDsa87, &[][..]),
        ] {
            assert_eq!(
                decode_typed(&typed_bytes(alg.id(), key)),
                key_err,
                "{alg:?}"
            );
        }
        // A composite key whose ECDSA point is not uncompressed.
        let mut compressed = pk.clone();
        compressed[2592] = 0x02;
        assert_eq!(
            decode_typed(&typed_bytes(
                SigAlgorithm::InterimMlDsa87EcdsaP384.id(),
                &compressed
            )),
            key_err
        );
    }

    /// Every rendering of `bytes` a careless Debug impl might print.
    fn renderings(bytes: &[u8]) -> Vec<String> {
        let window = &bytes[..bytes.len().min(16)];
        vec![
            hex::encode(window),
            hex::encode_upper(window),
            format!("{window:?}"),
            format!("{window:x?}"),
            window.iter().map(|b| format!("{b}, ")).collect::<String>(),
        ]
    }

    #[test]
    fn debug_prints_only_key_ids() {
        let (k, sk) = rfc_key_pair(SigAlgorithm::CompositeMlDsa87EcdsaP384);
        let (seed, ec_der) = sk.split_at(MLDSA_SEED_LEN);
        // RFC 5915 ECPrivateKey: 30 3e 02 01 01 04 30 <48-byte scalar> ...
        let scalar = &ec_der[7..7 + 48];
        assert_eq!(&ec_der[5..7], &[0x04, 0x30]);

        let comps = k.public().component_key_ids();
        let shown = [
            (
                format!("{k:?}"),
                format!("KeyPair {{ key_id: {:?} }}", k.key_id()),
            ),
            (
                format!("{:?}", k.mldsa_private()),
                format!("MlDsaPrivate {{ key_id: {:?} }}", comps[0].1),
            ),
            (
                format!("{:?}", k.ecdsa_private().unwrap()),
                format!("EcdsaPrivate {{ key_id: {:?} }}", comps[1].1),
            ),
        ];
        for (actual, expected) in &shown {
            assert_eq!(actual, expected);
        }
        let pretty = [
            format!("{k:#?}"),
            format!("{:#?}", k.mldsa_private()),
            format!("{:#?}", k.ecdsa_private().unwrap()),
        ];
        for out in shown.iter().map(|(a, _)| a).chain(&pretty) {
            for secret in [seed, scalar, ec_der] {
                for r in renderings(secret) {
                    assert!(!out.contains(&r), "{out} contains {r}");
                }
            }
        }

        let strict = KeyPair::generate(Profile::Strict).unwrap();
        assert_eq!(
            format!("{strict:?}"),
            format!("KeyPair {{ key_id: {:?} }}", strict.key_id())
        );
    }

    #[test]
    fn public_key_encode_preallocates_exact_capacity() {
        let (pk_bytes, _) = rfc_composite();
        let (m, e) = pk_bytes.split_at(MLDSA87_PUBLIC_KEY_LEN);
        let composite =
            PublicKey::composite(SigAlgorithm::CompositeMlDsa87EcdsaP384, m, e).unwrap();
        let encoded = composite.encode();
        assert_eq!(encoded.len(), COMPOSITE_PUBLIC_KEY_LEN);
        assert_eq!(encoded.capacity(), COMPOSITE_PUBLIC_KEY_LEN);

        let strict = PublicKey::strict(m).unwrap();
        let strict_encoded = strict.encode();
        assert_eq!(strict_encoded.len(), MLDSA87_PUBLIC_KEY_LEN);
        assert_eq!(strict_encoded.capacity(), MLDSA87_PUBLIC_KEY_LEN);
    }

    #[test]
    fn streaming_key_ids_match_single_buffer_sha384() {
        fn ref_enc(parts: &[&[u8]]) -> KeyId {
            let mut buf = Vec::new();
            for p in parts {
                buf.extend_from_slice(&u32::try_from(p.len()).unwrap().to_be_bytes());
                buf.extend_from_slice(p);
            }
            let d = digest::digest(&digest::SHA384, &buf);
            KeyId::from_slice(d.as_ref()).unwrap()
        }

        let (pk_bytes, _) = rfc_composite();
        let (m, e) = pk_bytes.split_at(MLDSA87_PUBLIC_KEY_LEN);
        assert_eq!(
            component_key_id(SigAlgorithmComponent::MlDsa87, m),
            ref_enc(&[b"ML-DSA-87", m])
        );
        assert_eq!(
            component_key_id(SigAlgorithmComponent::EcdsaP384, e),
            ref_enc(&[b"ECDSA-P384", e])
        );
        for alg in [
            SigAlgorithm::CompositeMlDsa87EcdsaP384,
            SigAlgorithm::InterimMlDsa87EcdsaP384,
        ] {
            let pk = PublicKey::composite(alg, m, e).unwrap();
            assert_eq!(pk.key_id(), ref_enc(&[alg.id(), m, e]));
        }
    }
}
