//! Default-profile composite root signer (M4 task 4.4).
//!
//! The adapter is deliberately fallible and fail-closed. It starts without an
//! approved root configuration, signs only root purposes after configuration,
//! verifies every produced composite signature before returning it, and never
//! exposes the secret key it imported. The stable `aws-lc-rs` backend available
//! to this crate signs ML-DSA with an empty context, so it implements the
//! explicitly labelled interim composite algorithm only. RFC-labelled secret
//! material is refused at import, and an RFC-labelled pin remains refused at
//! configuration, instead of being mis-signed under the wrong algorithm.

use std::fmt;

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ECDSA_P384_SHA384_ASN1,
    ECDSA_P384_SHA384_ASN1_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};

use crate::root_operation_recovery::{
    RootOperationError, RootOperationOutcome, RootOperationRecovery,
};
use pqvcs_server_error::error::{
    BackendError, BackendErrorKind, DomainError, RefusalReason, SignFailure,
};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC};
use pqvcs_server_identity::certificate_lifecycle::{CompositeCertificateVerifier, RootPin};
use pqvcs_server_identity::logkeycert_v2::CertPackage;
use pqvcs_server_identity::sign::{
    IdempotentRootSigner, ProvisionedCompositeRootSecret, Remaining, RootKeyType,
    RootSignerBackend, RootSignerV2, SignPurpose, VerifiedPackage, VerifiedPackageParts,
    DEFAULT_SIGN_JOURNAL_CAPACITY,
};
use pqvcs_server_proofs_custody::floor_custody::FloorStorageFs;

/// ML-DSA-87 public-key length.
pub(crate) const COMPOSITE_MLDSA87_PUBLIC_KEY_LEN: usize = 2_592;
/// ECDSA P-384 uncompressed-point length.
pub(crate) const COMPOSITE_ECDSA_P384_PUBLIC_KEY_LEN: usize = 97;
/// Concatenated composite public-key length.
pub const COMPOSITE_PUBLIC_KEY_LEN: usize =
    COMPOSITE_MLDSA87_PUBLIC_KEY_LEN + COMPOSITE_ECDSA_P384_PUBLIC_KEY_LEN;
/// ML-DSA-87 signature length.
pub const COMPOSITE_MLDSA87_SIGNATURE_LEN: usize = 4_627;
/// Maximum DER ECDSA P-384 signature length.
pub(crate) const MAX_COMPOSITE_ECDSA_DER_LEN: usize = 104;
/// RFC 10073 composite prefix.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for this composite pair.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

const MLDSA_SEED_LEN: usize = 32;
const ECDSA_FORM_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const ECDSA_FORM_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const ECDSA_SCALAR_LEN: usize = 48;
const P384_ORDER: [u8; ECDSA_SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

fn backend_protocol() -> BackendError {
    BackendError::new(BackendErrorKind::ProtocolViolation)
}

fn invalid_config() -> DomainError {
    DomainError::refused(RefusalReason::MalformedInput)
}

/// Builds the RFC 10073 composite message `M'` for `payload`.
///
/// The interim algorithm uses this same message but signs it with an empty
/// ML-DSA context. The distinct algorithm identifier prevents confusing it
/// with the RFC-labelled signature.
pub(crate) fn composite_message(payload: &[u8]) -> Vec<u8> {
    let hash = digest::digest(&digest::SHA512, payload);
    let mut out = Vec::with_capacity(
        COMPOSITE_PREFIX
            .len()
            .saturating_add(COMPOSITE_LABEL.len())
            .saturating_add(1)
            .saturating_add(hash.as_ref().len()),
    );
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(COMPOSITE_LABEL);
    out.push(0);
    out.extend_from_slice(hash.as_ref());
    out
}

/// Composite verification failure classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompositeVerifyError {
    /// Public key or signature bytes do not have the composite shape.
    Malformed,
    /// The ML-DSA-87 half did not verify.
    MlDsaFailed,
    /// The ECDSA P-384 half did not verify.
    EcdsaFailed,
}

impl CompositeVerifyError {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "ERR_COMPOSITE_SIGNATURE_MALFORMED",
            Self::MlDsaFailed => "ERR_COMPOSITE_MLDSA_FAILED",
            Self::EcdsaFailed => "ERR_COMPOSITE_ECDSA_FAILED",
        }
    }
}

impl fmt::Display for CompositeVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for CompositeVerifyError {}

/// Verifies an interim composite signature over `payload`.
///
/// Verification is total and fail-closed: both the ML-DSA-87 half and the
/// ECDSA P-384 half must verify over the same composite message. The signature
/// layout is the 4,627-byte ML-DSA signature followed by DER ECDSA bytes.
pub fn verify_interim_composite_signature(
    public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), CompositeVerifyError> {
    if public_key.len() != COMPOSITE_PUBLIC_KEY_LEN
        || signature.len() <= COMPOSITE_MLDSA87_SIGNATURE_LEN
    {
        return Err(CompositeVerifyError::Malformed);
    }
    let Some((mldsa_public, ecdsa_public)) =
        public_key.split_at_checked(COMPOSITE_MLDSA87_PUBLIC_KEY_LEN)
    else {
        return Err(CompositeVerifyError::Malformed);
    };
    let Some((mldsa_signature, ecdsa_signature)) =
        signature.split_at_checked(COMPOSITE_MLDSA87_SIGNATURE_LEN)
    else {
        return Err(CompositeVerifyError::Malformed);
    };
    if ecdsa_signature.is_empty() || ecdsa_signature.len() > MAX_COMPOSITE_ECDSA_DER_LEN {
        return Err(CompositeVerifyError::Malformed);
    }
    let message = composite_message(payload);
    UnparsedPublicKey::new(&ML_DSA_87, mldsa_public)
        .verify(&message, mldsa_signature)
        .map_err(|_| CompositeVerifyError::MlDsaFailed)?;
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, ecdsa_public)
        .verify(&message, ecdsa_signature)
        .map_err(|_| CompositeVerifyError::EcdsaFailed)
}

/// Computes the canonical composite Key_ID for an exact algorithm binding.
pub fn composite_root_key_id(algorithm: &[u8], public_key: &[u8]) -> Result<[u8; 48], DomainError> {
    if public_key.len() != COMPOSITE_PUBLIC_KEY_LEN
        || (algorithm != ALG_COMPOSITE_INTERIM && algorithm != ALG_COMPOSITE_RFC)
    {
        return Err(invalid_config());
    }
    let Some((mldsa, ecdsa)) = public_key.split_at_checked(COMPOSITE_MLDSA87_PUBLIC_KEY_LEN) else {
        return Err(invalid_config());
    };
    let mut input = Vec::new();
    let mut push = |bytes: &[u8]| -> Result<(), DomainError> {
        let len = u32::try_from(bytes.len()).map_err(|_| invalid_config())?;
        input.extend_from_slice(&len.to_be_bytes());
        input.extend_from_slice(bytes);
        Ok(())
    };
    push(algorithm)?;
    push(mldsa)?;
    push(ecdsa)?;
    let digest = digest::digest(&digest::SHA384, &input);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

fn validate_ecdsa_secret_form(form: &[u8]) -> Result<(), DomainError> {
    let scalar = form
        .strip_prefix(ECDSA_FORM_PREFIX.as_slice())
        .and_then(|rest| rest.strip_suffix(ECDSA_FORM_SUFFIX.as_slice()))
        .filter(|scalar| scalar.len() == ECDSA_SCALAR_LEN)
        .ok_or_else(|| DomainError::refused(RefusalReason::MalformedSecret))?;
    if scalar.iter().all(|byte| *byte == 0) || scalar >= P384_ORDER.as_slice() {
        return Err(DomainError::refused(RefusalReason::MalformedSecret));
    }
    Ok(())
}

#[cfg(debug_assertions)]
#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub enum CompositeSignatureCorruption {
    MlDsa,
    Ecdsa,
}

struct SoftwareCompositeKey {
    mldsa: PqdsaKeyPair,
    ecdsa: EcdsaKeyPair,
    public_key: Vec<u8>,
    algorithm: Vec<u8>,
    key_id: [u8; 48],
    #[cfg(debug_assertions)]
    corrupt_signature: Option<CompositeSignatureCorruption>,
}

impl SoftwareCompositeKey {
    fn import(provisioned: &ProvisionedCompositeRootSecret) -> Result<Self, DomainError> {
        if provisioned.algorithm() == ALG_COMPOSITE_RFC {
            return Err(DomainError::refused(RefusalReason::CapabilityUnavailable));
        }
        if provisioned.algorithm() != ALG_COMPOSITE_INTERIM {
            return Err(invalid_config());
        }
        let bytes = provisioned.secret().expose_secret();
        let Some((seed, ecdsa_form)) = bytes.split_at_checked(MLDSA_SEED_LEN) else {
            return Err(DomainError::refused(RefusalReason::MalformedSecret));
        };
        validate_ecdsa_secret_form(ecdsa_form)?;
        let seed: &[u8; MLDSA_SEED_LEN] = seed
            .try_into()
            .map_err(|_| DomainError::refused(RefusalReason::MalformedSecret))?;
        let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .map_err(|_| DomainError::refused(RefusalReason::MalformedSecret))?;
        let ecdsa = EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, ecdsa_form)
            .map_err(|_| DomainError::refused(RefusalReason::MalformedSecret))?;
        let mut public_key = Vec::with_capacity(COMPOSITE_PUBLIC_KEY_LEN);
        public_key.extend_from_slice(mldsa.public_key().as_ref());
        public_key.extend_from_slice(ecdsa.public_key().as_ref());
        if public_key.len() != COMPOSITE_PUBLIC_KEY_LEN {
            return Err(DomainError::refused(RefusalReason::MalformedSecret));
        }
        let key_id = composite_root_key_id(provisioned.algorithm(), &public_key)?;
        if &key_id != provisioned.key_id() {
            return Err(DomainError::refused(RefusalReason::MalformedSecret));
        }
        Ok(Self {
            mldsa,
            ecdsa,
            public_key,
            algorithm: provisioned.algorithm().to_vec(),
            key_id,
            #[cfg(debug_assertions)]
            corrupt_signature: None,
        })
    }

    fn sign_interim(&self, payload: &[u8]) -> Result<Vec<u8>, BackendError> {
        let message = composite_message(payload);
        let mut signature = vec![0u8; COMPOSITE_MLDSA87_SIGNATURE_LEN];
        let len = self
            .mldsa
            .sign(&message, &mut signature)
            .map_err(|_| backend_protocol())?;
        if len != COMPOSITE_MLDSA87_SIGNATURE_LEN {
            return Err(backend_protocol());
        }
        let ecdsa = self
            .ecdsa
            .sign(&SystemRandom::new(), &message)
            .map_err(|_| backend_protocol())?;
        signature.extend_from_slice(ecdsa.as_ref());
        #[cfg(debug_assertions)]
        if let Some(corruption) = self.corrupt_signature {
            match corruption {
                CompositeSignatureCorruption::MlDsa => {
                    if let Some(first) = signature.first_mut() {
                        *first ^= 1;
                    }
                }
                CompositeSignatureCorruption::Ecdsa => {
                    if let Some(last) = signature.last_mut() {
                        *last ^= 1;
                    }
                }
            }
        }
        Ok(signature)
    }
}

/// An approved default-profile root pin admitted as signer configuration.
///
/// Approval itself remains external (normally genesis or witnessed root
/// activation). This type only represents the exact pin after that approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedCompositeRootKey {
    pin: RootPin,
}

impl ApprovedCompositeRootKey {
    /// Admits a composite default-profile pin. RFC-labelled keys are not
    /// mis-signed by this empty-context backend; they fail closed here.
    pub fn new(pin: RootPin) -> Result<Self, DomainError> {
        if pin.profile != Profile::Default || pin.public_key.len() != COMPOSITE_PUBLIC_KEY_LEN {
            return Err(invalid_config());
        }
        if pin.algorithm == ALG_COMPOSITE_RFC {
            return Err(DomainError::refused(RefusalReason::CapabilityUnavailable));
        }
        if pin.algorithm != ALG_COMPOSITE_INTERIM {
            return Err(invalid_config());
        }
        let computed = composite_root_key_id(&pin.algorithm, &pin.public_key)?;
        if computed != pin.root_key_id {
            return Err(invalid_config());
        }
        Ok(Self { pin })
    }

    /// The admitted pin.
    pub const fn pin(&self) -> &RootPin {
        &self.pin
    }
}

struct DefaultCompositeBackend {
    key: SoftwareCompositeKey,
    approved: Option<ApprovedCompositeRootKey>,
    dispatch_count: u64,
}

impl fmt::Debug for DefaultCompositeBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultCompositeBackend")
            .field("configured", &self.approved.is_some())
            .field("dispatch_count", &self.dispatch_count)
            .finish_non_exhaustive()
    }
}

impl DefaultCompositeBackend {
    fn configure(&mut self, approved: ApprovedCompositeRootKey) -> Result<(), DomainError> {
        let pin = approved.pin();
        if pin.public_key != self.key.public_key
            || pin.algorithm.as_slice() != self.key.algorithm.as_slice()
            || pin.root_key_id != self.key.key_id
        {
            return Err(invalid_config());
        }
        if let Some(existing) = &self.approved {
            if existing == &approved {
                return Ok(());
            }
            return Err(invalid_config());
        }
        self.approved = Some(approved);
        Ok(())
    }
}

impl SeamAdapter for DefaultCompositeBackend {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

impl RootSignerBackend for DefaultCompositeBackend {
    fn key_type(&self) -> RootKeyType {
        RootKeyType::Composite
    }

    fn remaining(&self) -> Remaining {
        Remaining::Unlimited
    }

    fn dispatch_sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        self.dispatch_count = self.dispatch_count.saturating_add(1);
        if self.approved.is_none() {
            return Err(SignFailure::PolicyDenied(
                RefusalReason::UnconfiguredAdapter,
            ));
        }
        let signature = self
            .key
            .sign_interim(digest48.as_bytes())
            .map_err(SignFailure::BackendError)?;
        // Post-verification is part of production, not a test-only assertion:
        // no bytes leave this adapter until both composite halves verify.
        if verify_interim_composite_signature(&self.key.public_key, digest48.as_bytes(), &signature)
            .is_err()
        {
            return Err(SignFailure::BackendError(backend_protocol()));
        }
        VerifiedPackage::new(VerifiedPackageParts {
            request_id,
            purpose,
            digest48,
            key_type: RootKeyType::Composite,
            signature,
            verification_key: self.key.public_key.clone(),
            one_time_index: None,
            remaining: Remaining::Unlimited,
        })
        .map_err(|_| SignFailure::BackendError(backend_protocol()))
    }
}

/// Default-profile composite root signer.
///
/// The signer consumes a [`ProvisionedCompositeRootSecret`] at construction,
/// rebuilds its public key and Key_ID under the provisioned algorithm binding,
/// and rejects any mismatch before use. It has no method returning the secret,
/// does not clone it, and redacts it from debug output. Signing remains
/// impossible until an exact approved public root pin matching that independent
/// binding is configured.
pub struct DefaultRootSigner {
    inner: IdempotentRootSigner<DefaultCompositeBackend>,
}

impl fmt::Debug for DefaultRootSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultRootSigner")
            .field("configured", &self.is_configured())
            .field("journal_len", &self.journal_len())
            .finish_non_exhaustive()
    }
}

impl DefaultRootSigner {
    /// Imports provisioned composite secret material and returns an unconfigured signer.
    pub fn new(secret: ProvisionedCompositeRootSecret) -> Result<Self, DomainError> {
        Self::with_journal_capacity(secret, DEFAULT_SIGN_JOURNAL_CAPACITY)
    }

    /// Imports provisioned composite secret material with an explicit bounded
    /// local idempotency journal capacity.
    pub fn with_journal_capacity(
        secret: ProvisionedCompositeRootSecret,
        journal_capacity: usize,
    ) -> Result<Self, DomainError> {
        let key = SoftwareCompositeKey::import(&secret)?;
        drop(secret);
        Ok(Self {
            inner: IdempotentRootSigner::new(
                DefaultCompositeBackend {
                    key,
                    approved: None,
                    dispatch_count: 0,
                },
                journal_capacity,
            )?,
        })
    }

    /// Configures the exact externally approved root public key once.
    ///
    /// Repeating the identical configuration is idempotent. A conflicting
    /// public key or a different approved binding is refused before mutation.
    pub fn configure(&mut self, approved: ApprovedCompositeRootKey) -> Result<(), DomainError> {
        self.inner.backend_mut().configure(approved)
    }

    /// Whether an approved key has been configured.
    pub fn is_configured(&self) -> bool {
        self.inner.backend().approved.is_some()
    }

    /// Number of backend signing dispatches admitted by this adapter.
    pub fn dispatch_count(&self) -> u64 {
        self.inner.backend().dispatch_count
    }

    /// Number of idempotency journal entries.
    pub fn journal_len(&self) -> usize {
        self.inner.journal_len()
    }

    /// Retires bounded in-memory journal entries only after the durable root
    /// operation ledger for this exact key contains their terminal outcome.
    ///
    /// Successful packages must match exactly. Definitive backend failures must
    /// have no detail the durable ledger cannot replay. `UnknownOutcome`,
    /// policy denials, exhausted-key outcomes and entries absent from the
    /// durable ledger stay in memory: uncertainty is never retired by this
    /// handoff. After retirement the durable ledger is the idempotency
    /// authority for those request IDs, so callers must continue routing
    /// begin/replay/conflict checks through it before invoking this signer.
    /// Returns the number of entries retired.
    pub fn retire_durable_entries<S: FloorStorageFs>(
        &mut self,
        recovery: &mut RootOperationRecovery<S>,
    ) -> Result<usize, RootOperationError> {
        let Some(pin) = self.approved_pin() else {
            return Err(RootOperationError::KeyMismatch);
        };
        if pin.root_key_id != *recovery.root() {
            return Err(RootOperationError::KeyMismatch);
        }
        let mut retired = 0usize;
        for request_id in self.inner.journal_request_ids() {
            let Some((purpose, digest48, local_outcome)) = self.inner.journal_entry(request_id)
            else {
                continue;
            };
            let Some(durable_outcome) =
                recovery.durable_outcome_for_operation(request_id, purpose, digest48)?
            else {
                continue;
            };
            let can_retire = match (&local_outcome, &durable_outcome) {
                (Ok(package), RootOperationOutcome::Success(durable_package)) => {
                    package == durable_package.as_ref()
                }
                (
                    Err(SignFailure::BackendError(error)),
                    RootOperationOutcome::BackendError(kind),
                ) => error.kind() == *kind && error.detail().is_none(),
                _ => false,
            };
            if can_retire
                && self
                    .inner
                    .retire_journal_entry(request_id, purpose, digest48)
            {
                retired = retired.saturating_add(1);
            }
        }
        Ok(retired)
    }

    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn inject_signature_corruption_for_test(
        &mut self,
        corruption: CompositeSignatureCorruption,
    ) {
        self.inner.backend_mut().key.corrupt_signature = Some(corruption);
    }

    /// The configured approved pin, when present.
    pub fn approved_pin(&self) -> Option<&RootPin> {
        self.inner
            .backend()
            .approved
            .as_ref()
            .map(|approved| approved.pin())
    }
}

impl SeamAdapter for DefaultRootSigner {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
}

impl RootSignerV2 for DefaultRootSigner {
    fn key_type(&self) -> RootKeyType {
        RootKeyType::Composite
    }

    fn remaining(&self) -> Remaining {
        Remaining::Unlimited
    }

    fn sign(
        &mut self,
        request_id: SignRequestId,
        purpose: SignPurpose,
        digest48: Digest48,
    ) -> Result<VerifiedPackage, SignFailure> {
        if !self.is_configured() {
            return Err(SignFailure::PolicyDenied(
                RefusalReason::UnconfiguredAdapter,
            ));
        }
        self.inner.sign(request_id, purpose, digest48)
    }
}

/// Verification-only composite root certificate verifier for interim packages.
///
/// This implements the verifier seam introduced with certificate lifecycle
/// verification. RFC-labelled packages are refused rather than verified with
/// the wrong ML-DSA context.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultCompositeCertificateVerifier;

impl CompositeCertificateVerifier for DefaultCompositeCertificateVerifier {
    fn verify_certificate(
        &self,
        package: &CertPackage,
        digest48: &[u8; 48],
        root: &RootPin,
    ) -> Result<(), pqvcs_server_identity::certificate_lifecycle::ExternalVerificationRefusal> {
        let refuse = || pqvcs_server_identity::certificate_lifecycle::ExternalVerificationRefusal;
        if root.profile != Profile::Default
            || package.q.is_some()
            || package.cert.root != root.root_key_id
            || package.root_algorithm != root.algorithm
            || root.algorithm != ALG_COMPOSITE_INTERIM
        {
            return Err(refuse());
        }
        verify_interim_composite_signature(&root.public_key, digest48, &package.root_signature)
            .map_err(|_| refuse())
    }
}
